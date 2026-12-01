"""In-memory incremental verification of immutable, certified chain prefixes.

This cache is a PERFORMANCE optimization in the LOCAL coordinator only. The
first chain always undergoes full genesis-to-tip replay. Every subsequent
snapshot must contain the exact byte/data-equal trusted prefix; all new blocks
are run through core.commit (state transitions + quorum signatures), and the
full announced final state is checked. A rollback or fork FAILS CLOSED.
No cache is persisted across process restarts.
"""
from __future__ import annotations
import copy
from threading import RLock
from .core import commit, verify_chain, Reject

class VerifiedHistoryCache:
    def __init__(self):
        self._trusted = None
        self._lock = RLock()
        self.full_replays = 0
        self.incremental_blocks = 0

    def verify(self, received:dict) -> bool:
        with self._lock:
            cached = self._trusted
            if cached is None or cached['genesis']['hash'] != received['genesis']['hash']:
                verify_chain(received)
                self._trusted = copy.deepcopy(received)
                self.full_replays += 1
                return True
            if (received.get('genesis') != cached['genesis'] or
                received.get('origin') != cached['origin'] or
                received.get('total_supply') != cached['total_supply']):
                raise Reject('trusted history identity mismatch')
            old=cached['blocks']
            new=received.get('blocks')
            if not isinstance(new,list) or len(new)<len(old) or new[:len(old)]!=old:
                raise Reject('rollback or historical block mutation/fork')
            if not isinstance(received.get('state'),dict):
                raise Reject('missing final state')
            # Deep-copy only mutable state. Old block dictionaries are never
            # modified by commit(); its append deep-copies the new block.
            work={'genesis':cached['genesis'],'origin':cached['origin'],
                  'total_supply':cached['total_supply'],
                  'state':copy.deepcopy(cached['state']),'blocks':list(old)}
            added=0
            for b in new[len(old):]:
                commit(work,b)
                added += 1
            if work['state'] != received['state']:
                raise Reject('reported final state differs from verified transition')
            self._trusted = work
            self.incremental_blocks += added
            return True

    def synchronize(self, port:int, fetch) -> dict:
        """Fetch bounded, append-only history and return a defensive verified snapshot.

        `fetch(port,path)` must return strictly decoded, size-limited JSON.
        No caller-provided final state is trusted until every new block's
        signature, execution, state root and supply have been revalidated.
        """
        from .core import make_genesis
        with self._lock:
            summary=fetch(port,'/chain/summary')
            if type(summary) is not dict or set(summary)!={'genesis','origin','total_supply','height','latest_hash','state'}:
                raise Reject('invalid summary shape')
            height=summary['height']
            if type(height) is not int or not 0<=height<=10000000:
                raise Reject('invalid announced chain height')
            cached=self._trusted
            if cached is None or cached['genesis']['hash']!=summary['genesis']['hash']:
                origin=summary['origin']
                if type(origin) is not dict or set(origin)!={'initial_address','supply'} or origin['supply']!=summary['total_supply']:
                    raise Reject('invalid genesis origin')
                work=make_genesis(origin['initial_address'],summary['genesis']['validator_set'],summary['total_supply'],
                                  native_symbol=summary['genesis'].get('native_symbol'),
                                  tx_format=summary['genesis'].get('tx_format'),
                                  # v1.8.1: EVM-flag geneses (evm_mode) must be rebuilt with the flag.
                                  evm_mode=summary['genesis'].get('evm_mode'),
                                  # Stage 4 / ECDSA: flag geneses must be rebuilt with their flags.
                                  forte_resources=summary['genesis'].get('forte_resources'),
                                  ecdsa_mode=summary['genesis'].get('ecdsa_mode'))
                if work['genesis']!=summary['genesis']:
                    raise Reject('untrusted genesis commitment')
                work['origin']=copy.deepcopy(origin)
                reinitializing=True
            else:
                if (summary['genesis']!=cached['genesis'] or
                    summary['origin']!=cached['origin'] or
                    summary['total_supply']!=cached['total_supply'] or height<len(cached['blocks'])):
                    raise Reject('cached chain identity/height mismatch')
                # commit() never mutates the input state (proposal executes on
                # a deep copy and commit then REPLACES work['state']), so the
                # trusted state object can be shared here (perf 2026-11-17).
                work={'genesis':cached['genesis'],'origin':cached['origin'],
                      'total_supply':cached['total_supply'],
                      'state':cached['state'],'blocks':list(cached['blocks'])}
                reinitializing=False
            starting=len(work['blocks'])
            while len(work['blocks'])<height:
                start=len(work['blocks'])
                response=fetch(port,f'/chain/blocks/{start}/{min(8,height-start)}')
                if (type(response) is not dict or set(response)!={'from','blocks'} or
                    response['from']!=start or type(response['blocks']) is not list or
                    not 1<=len(response['blocks'])<=min(8,height-start)):
                    raise Reject('missing/malformed historical page')
                for block in response['blocks']:
                    commit(work,block)
            tip=work['blocks'][-1]['hash'] if work['blocks'] else work['genesis']['hash']
            if tip!=summary['latest_hash'] or work['state']!=summary['state']:
                raise Reject('head/claimed state inconsistent with verified history')
            self._trusted=work
            self.incremental_blocks += height-starting
            if reinitializing:self.full_replays += 1
            # Snapshot: fresh containers + deep-copied mutable state; historical
            # block dicts are shared read-only (commit() never mutates them).
            # Avoids an O(chain) deepcopy per call (perf 2026-11-17). Callers
            # must not mutate returned block dicts.
            # The state is shared read-only as well: every consensus consumer
            # (proposal/commit) deep-copies before executing. Callers MUST NOT
            # mutate the returned state or blocks in place.
            return {'genesis':copy.deepcopy(work['genesis']),'origin':copy.deepcopy(work['origin']),
                    'total_supply':work['total_supply'],'state':work['state'],
                    'blocks':list(work['blocks'])}

    def reset(self):
        with self._lock:self._trusted=None
