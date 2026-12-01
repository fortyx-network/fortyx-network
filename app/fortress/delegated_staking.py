"""FYX opt-in devnet validator delegation, fee-funded rewards and equivocation slashing.

Research-only. Delegation does NOT modify the fixed BFT validator committee
membership or replace a production staking/slashing governance protocol.
Since v1.4 (item 2), on a genesis marked ``voting_mode == 'stake-weighted-v1'``
(FYX genesis), delegation DOES determine BFT voting weight via
:func:`voting_weights`; legacy geneses keep equal-weight voting. All changes
must remain deterministic; no wall-clock, floating point, or network access.
"""
from __future__ import annotations
import copy
from .crypto import digest, address
from .core import Reject, MAX_AMOUNT, MIN_FEE, UNBONDING_BLOCKS

EPOCH_BLOCKS = 10
MAX_POSITIONS = 64
MAX_UNBONDINGS = 64

# v1.4 stake-weighted voting (research parameters, FYX units).
# A validator's own (self) delegation is its bond.  Third-party delegations
# only amplify a validator's weight once the validator's self-bond reaches
# MIN_VALIDATOR_SELF_STAKE; below that, only the self-bond itself counts.
# This keeps an unbonded validator from acquiring quorum power purely from
# other people's stake, while never reducing anyone below their own bond.
MIN_VALIDATOR_SELF_STAKE = 100


def validator_id(record: dict) -> str:
    if type(record) is not dict or set(record) != {'algorithm','public_key'}:
        raise Reject('invalid validator identifier')
    return digest(record)[:32]


def init_registry(validators: list[dict]) -> dict:
    return {'registry': {validator_id(v): dict(v) for v in validators},
            'delegations': {}, 'delegation_unbonding': {}, 'staking_rewards': {},
            'staking_distributions': [], 'staking_last_distribution': 0,
            'staking_evidence_used': []}


def _valid_int(value, *, positive=False):
    if type(value) is not int or not (1 if positive else 0) <= value <= MAX_AMOUNT:
        raise Reject('invalid staking amount')
    return value


def apply_staking(state: dict, tx: dict, *, block_height: int, genesis_hash: str | None) -> None:
    """Apply an owner-signed transaction atomically after core auth/nonce checks."""
    if 'registry' not in state or not state['registry']:
        raise Reject('delegation requires fresh FYX staking-v2 genesis')
    if type(block_height) is not int or block_height < 1:
        raise Reject('invalid staking height')
    if tx['recipient'] != tx['sender'] or type(tx['policy']) is not dict:
        raise Reject('staking transactions require signed self-recipient and policy object')
    sender = tx['sender']; kind = tx['kind']; amount = _valid_int(tx['amount'])
    balance = state['balances'].get(sender, 0)
    if balance < MIN_FEE or state['fee_pool'] >= MAX_AMOUNT:
        raise Reject('insufficient staking fee balance')
    draft = copy.deepcopy(state)
    reg = draft['registry']; p = tx['policy']
    d = draft['delegations'].setdefault(sender, {})
    queue = draft['delegation_unbonding'].setdefault(sender, [])
    if kind in ('delegate', 'undelegate'):
        if set(p) != {'validator_id'} or type(p['validator_id']) is not str or p['validator_id'] not in reg:
            raise Reject('unknown registered validator')
        vid = p['validator_id']
        if amount == 0:
            raise Reject('zero delegation')
        current = d.get(vid, 0)
        if kind == 'delegate':
            if amount + MIN_FEE > balance or current > MAX_AMOUNT-amount:
                raise Reject('insufficient delegation balance or overflow')
            if vid not in d and len(d) >= MAX_POSITIONS:
                raise Reject('delegation position cap')
            d[vid] = current+amount
            draft['balances'][sender] = balance - amount - MIN_FEE
        else:
            if current < amount or len(queue) >= MAX_UNBONDINGS:
                raise Reject('undelegation exceeds stake or queue limit')
            d[vid] = current-amount
            queue.append({'validator_id':vid, 'amount':amount,
                          'unlock_height':block_height+UNBONDING_BLOCKS})
            draft['balances'][sender] = balance-MIN_FEE
    elif kind == 'withdraw_delegated':
        if amount or p:
            raise Reject('withdraw delegated requires zero amount and empty policy')
        matured = [item for item in queue if item['unlock_height'] <= block_height]
        credit = sum(item['amount'] for item in matured)
        if not credit or credit > MAX_AMOUNT-balance+MIN_FEE:
            raise Reject('no mature delegation or balance overflow')
        draft['delegation_unbonding'][sender] = [item for item in queue if item['unlock_height'] > block_height]
        draft['balances'][sender] = balance + credit - MIN_FEE
    elif kind == 'distribute_staking_rewards':
        if amount or p:
            raise Reject('distribution requires zero amount and empty policy')
        if block_height - draft['staking_last_distribution'] < EPOCH_BLOCKS:
            raise Reject('staking reward epoch not reached')
        # No minting. Distribute at most half the *already collected* fee pool.
        total_stake = sum(sum(v.values()) for v in draft['delegations'].values())
        budget = min(draft['fee_pool']//2, 10_000)
        if not total_stake or budget <= 0:
            raise Reject('no funded reward epoch')
        allocations = {}
        for owner, positions in sorted(draft['delegations'].items()):
            staked = sum(positions.values())
            portion = (budget * staked) // total_stake
            if portion:
                allocations[owner] = portion
        paid = sum(allocations.values())
        if paid == 0:
            raise Reject('no distributable integer rewards')
        for owner, reward in allocations.items():
            existing = draft['staking_rewards'].get(owner, 0)
            if existing > MAX_AMOUNT-reward:
                raise Reject('reward position overflow')
            draft['staking_rewards'][owner] = existing+reward
        draft['fee_pool'] -= paid
        draft['staking_last_distribution'] = block_height
        draft['staking_distributions'].append({'height':block_height,'paid':paid,
                                                'total_staked':total_stake})
        # Bound chain state growth; cumulative rewards are not truncated.
        draft['staking_distributions'] = draft['staking_distributions'][-128:]
        draft['balances'][sender] = balance-MIN_FEE
    elif kind == 'claim_staking_rewards':
        if amount or p:
            raise Reject('claim reward requires zero amount and empty policy')
        credit = draft['staking_rewards'].get(sender, 0)
        if credit == 0 or credit > MAX_AMOUNT-balance+MIN_FEE:
            raise Reject('no claimable rewards or balance overflow')
        draft['staking_rewards'][sender] = 0
        draft['balances'][sender] = balance+credit-MIN_FEE
    elif kind == 'slash_equivocation':
        if amount or set(p) != {'evidence'}:
            raise Reject('slashing requires signed double-vote evidence')
        evidence = p['evidence']
        if type(evidence) is not dict or set(evidence) != {
                'vote_a','hash_a','vote_b','hash_b','height','round','phase','genesis_hash'}:
            raise Reject('invalid slashing evidence shape')
        if not genesis_hash or evidence['genesis_hash'] != genesis_hash:
            raise Reject('slashing evidence wrong genesis')
        if type(evidence['height']) is not int or not 1 <= evidence['height'] < block_height:
            raise Reject('slashing evidence future/invalid height')
        from .bft import prove_equivocation
        verified = prove_equivocation(evidence['vote_a'], evidence['hash_a'],
                                     evidence['vote_b'], evidence['hash_b'],
                                     list(reg.values()), genesis_hash,
                                     evidence['height'], evidence['round'], evidence['phase'])
        vid = validator_id(verified['validator'])
        eid = digest({'genesis':genesis_hash,'validator':vid,'height':evidence['height'],
                      'round':evidence['round'],'phase':evidence['phase'],
                      'hashes':verified['hashes']})
        if eid in draft['staking_evidence_used']:
            raise Reject('equivocation evidence already used')
        if len(draft['staking_evidence_used']) >= 1024:
            raise Reject('staking evidence registry full; chain upgrade needed')
        penalty = 0
        # Slash active delegations AND still-locked unbondings, to avoid easy evasion.
        for owner, positions in draft['delegations'].items():
            current = positions.get(vid, 0)
            if current:
                charge = max(1, (current+19)//20)  # 5% rounded up
                positions[vid] -= charge; penalty += charge
        for owner, items in draft['delegation_unbonding'].items():
            for entry in items:
                if entry['validator_id'] == vid and entry['amount']:
                    charge = max(1, (entry['amount']+19)//20)
                    entry['amount'] -= charge; penalty += charge
        if penalty == 0:
            raise Reject('no slashable delegation')
        if draft['fee_pool'] > MAX_AMOUNT-penalty:
            raise Reject('penalty fee pool overflow')
        draft['fee_pool'] += penalty
        draft['staking_evidence_used'].append(eid)
        draft['balances'][sender] = balance-MIN_FEE
    else:
        raise Reject('unknown delegation operation')
    # All paths charge the existing fixed protocol fee. Distribution/slashing
    # may consume or increase fee_pool, but supply must remain constant.
    draft['fee_pool'] += MIN_FEE
    if draft['fee_pool'] > MAX_AMOUNT:
        raise Reject('staking fee pool overflow')
    draft['nonces'][sender] = tx['nonce']
    state.clear(); state.update(draft)


def validator_address(record: dict) -> str:
    """The ledger address controlled by a validator identity record."""
    return address(record['algorithm'], record['public_key'])


def weighted_quorum(total_weight: int) -> int:
    """Smallest voting weight strictly greater than 2/3 of total_weight."""
    if type(total_weight) is not int or total_weight <= 0:
        raise Reject('invalid total voting weight')
    return (2 * total_weight) // 3 + 1


def voting_weights(state: dict, validators: list[dict]) -> dict | None:
    """Stake-derived BFT voting weights for the NEXT block, from current state.

    Returns a dict {(algorithm, public_key): weight} for the committee, or
    None when stake weighting does not apply: no staking registry in state,
    or the total effective weight is zero (bootstrap -- a fresh FYX network
    whose validators have not bonded yet uses equal weight until the first
    self-bond exists; this is a bootstrap rule, not a silent downgrade,
    because it can only occur while NO stake exists at all).

    Weight of validator v = self_delegation(v)
        + (delegations from others to v  if self_delegation(v)
           >= MIN_VALIDATOR_SELF_STAKE  else 0).
    Amounts in the unbonding queue do NOT count (undelegation removes weight
    immediately; the funds stay locked until their unlock height).  Slashing
    reduces delegations, so it reduces weight by construction.
    """
    if 'registry' not in state:
        return None
    delegations = state.get('delegations', {})
    weights: dict = {}
    for record in validators:
        vid = validator_id(record)
        own = validator_address(record)
        self_stake = delegations.get(own, {}).get(vid, 0)
        others = 0
        for owner, positions in delegations.items():
            if owner != own:
                others += positions.get(vid, 0)
        weights[(record['algorithm'], record['public_key'])] = (
            self_stake + (others if self_stake >= MIN_VALIDATOR_SELF_STAKE else 0))
    if sum(weights.values()) <= 0:
        return None
    return weights


def delegated_total(state: dict) -> int:
    return sum(sum(items.values()) for items in state.get('delegations', {}).values())


def delegation_unbonding_total(state: dict) -> int:
    return sum(x['amount'] for q in state.get('delegation_unbonding', {}).values() for x in q)


def illustrative_apr_apy(principal: int, assumed_yearly_reward: int) -> dict:
    """Off-chain calculator, not a forecast of on-chain FYX rewards.

    Annual percentage rate = assumed yearly reward / principal.
    Annual percentage yield assumes the hypothetical APR compounds daily.
    On-chain reward distribution uses ONLY actually collected transaction fees.
    """
    from decimal import Decimal, localcontext
    _valid_int(principal, positive=True)
    _valid_int(assumed_yearly_reward)
    with localcontext() as ctx:
        ctx.prec=38
        apr=Decimal(assumed_yearly_reward)/Decimal(principal)
        if apr > 100:
            raise Reject('illustrative annual rate too large')
        apy=(1+apr/365)**365-1
        return {'principal':principal,'assumed_yearly_reward':assumed_yearly_reward,
                'apr_percent':str(round(apr*100,4)),
                'apy_percent':str(round(apy*100,4)),
                'note':'pure assumption; NOT protocol APR or guaranteed staking rewards'}
