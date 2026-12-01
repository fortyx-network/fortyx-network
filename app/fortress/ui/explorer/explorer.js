/* FORTYX Dedicated Explorer — front end. Every number comes from the
   explorer service API; there is no demo data in this file. */
'use strict';

const I18N = window.FORTYX_I18N;
const t = (key, params) => I18N ? I18N.t(key, params) : key;

const view = document.getElementById('view');
const topStatus = document.getElementById('top-status');
let homeTimer = null;

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => (
    {'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
}
function fmt(n) {
  if (n === null || n === undefined) return '—';
  return Number(n).toLocaleString(I18N ? I18N.locale() : 'en-US');
}
function shortHash(h) {
  if (!h || h.length <= 18) return h || '—';
  return h.slice(0, 10) + '…' + h.slice(-6);
}
const KIND_LABEL = {transfer: () => t('ex.kind.transfer'), evm_raw_transfer: () => t('ex.kind.evm_raw_transfer'), evm_raw_contract: () => t('ex.kind.evm_raw_contract'), evm_envelope: () => t('ex.kind.evm_envelope'), evm_fund: () => t('ex.kind.evm_fund'), deploy_contract: () => t('ex.kind.deploy_contract'), function_call: () => t('ex.kind.function_call'), create_account: () => t('ex.kind.create_account'), delete_account: () => t('ex.kind.delete_account'), add_key: () => t('ex.kind.add_key'), delete_key: () => t('ex.kind.delete_key'), stake: () => t('ex.kind.stake'), delegate: () => t('ex.kind.delegate'), undelegate: () => t('ex.kind.undelegate'), withdraw_delegated: () => t('ex.kind.withdraw_delegated'), claim_staking_rewards: () => t('ex.kind.claim_staking_rewards'), distribute_staking_rewards: () => t('ex.kind.distribute_staking_rewards'), slash_equivocation: () => t('ex.kind.slash_equivocation'), bridge_lock: () => t('ex.kind.bridge_lock'), bridge_mint: () => t('ex.kind.bridge_mint'), bridge_burn: () => t('ex.kind.bridge_burn'), bridge_release: () => t('ex.kind.bridge_release'), amm_swap: () => t('ex.kind.amm_swap'), amm_create_pool: () => t('ex.kind.amm_create_pool'), amm_add_liquidity: () => t('ex.kind.amm_add_liquidity'), amm_remove_liquidity: () => t('ex.kind.amm_remove_liquidity'), stark_deposit: () => t('ex.kind.stark_deposit'), stark_spend: () => t('ex.kind.stark_spend'), stark_withdraw: () => t('ex.kind.stark_withdraw'), agent_transfer: () => t('ex.kind.agent_transfer'), agent_call_contract: () => t('ex.kind.agent_call_contract'), set_policy: () => t('ex.kind.set_policy')};
function kindLabel(k) { return KIND_LABEL[k] ? KIND_LABEL[k]() : (k || '—'); }
/* Signing-scheme labels follow the wallet UI policy: the quantum-resistant
   wording is used only for ML-DSA-65, and ECDSA always carries
   NOT POST-QUANTUM. The shared w.alg.* dictionary keys are reused so the
   wording matches the wallet exactly; unknown schemes show the raw name. */
function algLabel(alg) {
  if (alg === 'ML-DSA-65') return t('w.alg.pq');
  if (alg === 'ECDSA-secp256k1') return t('w.alg.ecdsa');
  return alg || '—';
}
function algTag(alg) {
  const cls = alg === 'ML-DSA-65' ? 'tag blue' : (alg === 'ECDSA-secp256k1' ? 'tag warn' : 'tag');
  return `<span class="${cls}">${esc(algLabel(alg))}</span>`;
}
function pubkeyCell(pk) {
  if (!pk) return '<span class="na">—</span>';
  const short = pk.length > 26 ? pk.slice(0, 16) + '…' + pk.slice(-8) : pk;
  return `<code title="${esc(pk)}">${esc(short)}</code>${copyBtn(pk)}`;
}
function copyBtn(v) { return v ? ` <button type="button" class="copy-btn" data-copy="${esc(v)}">${esc(t('dash.copy'))}</button>` : ''; }
function numCell(n) { return (n === null || n === undefined) ? '<span class="na">—</span>' : fmt(n); }
function addrCell(a) { return a ? `<a href="#/address/${esc(a)}" title="${esc(a)}"><code>${esc(shortHash(a))}</code></a>` : '<span class="na">—</span>'; }
async function api(path) {
  const res = await fetch(path, {headers: {'Accept': 'application/json'}});
  const body = await res.json().catch(() => ({error: 'invalid response'}));
  if (!res.ok) throw new Error(body.error || ('HTTP ' + res.status));
  return body;
}
function loading() {
  view.innerHTML = '<div class="loading"><div class="skl skl-lg"></div>' +
    '<div class="skl"></div><div class="skl"></div></div>';
}
function fail(err) {
  view.innerHTML = '<div class="panel error-box">' +
    esc(t('ex.loadFailed', {message: err.message})) + '</div>';
}
function pager(total, page, limit, base) {
  const pages = Math.max(1, Math.ceil(total / limit));
  const prev = page > 1 ? `<button data-go="${base}page=${page - 1}">${t('ex.pager.prev')}</button>` : `<button disabled>${t('ex.pager.prev')}</button>`;
  const next = page < pages ? `<button data-go="${base}page=${page + 1}">${t('ex.pager.next')}</button>` : `<button disabled>${t('ex.pager.next')}</button>`;
  return `<div class="pagination">${prev}<span class="info">${t('ex.pager.info', {page: fmt(page), pages: fmt(pages), total: fmt(total)})}</span>${next}</div>`;
}
function bindPager() {
  view.querySelectorAll('[data-go]').forEach(btn => {
    btn.addEventListener('click', () => { location.hash = btn.getAttribute('data-go'); });
  });
}
function txTable(items) {
  if (!items.length) return '<div class="empty">' + esc(t('ex.tx.empty')) + '</div>';
  const rows = items.map(tx => `<tr>
    <td class="c-hash"><a href="#/tx/${esc(tx.hash)}" title="${esc(tx.hash)}"><code>${esc(shortHash(tx.hash))}</code></a><span class="cell-sub"><a href="#/block/${tx.height}">#${fmt(tx.height)}</a> · ${esc(kindLabel(tx.kind))}</span></td>
    <td class="c-height"><a href="#/block/${tx.height}">${fmt(tx.height)}</a></td>
    <td class="c-kind"><span class="tag blue" title="${esc(tx.kind)}">${esc(kindLabel(tx.kind))}</span></td>
    <td class="c-addr">${addrCell(tx.sender)}</td>
    <td class="c-addr">${addrCell(tx.recipient)}</td>
    <td class="num c-amount">${numCell(tx.amount)}<span class="cell-sub fee-sub">${t('ex.th.fee')} ${numCell(tx.fee)}</span></td><td class="num c-fee">${numCell(tx.fee)}</td></tr>`).join('');
  return `<div class="table-wrap"><table class="tx-table"><thead><tr><th class="c-hash">${t('ex.th.hash')}</th><th class="c-height">${t('ex.th.height')}</th><th class="c-kind">${t('ex.th.kind')}</th>` +
    `<th class="c-addr">${t('ex.th.sender')}</th><th class="c-addr">${t('ex.th.recipient')}</th><th class="num c-amount">${t('ex.th.amount')}</th><th class="num c-fee">${t('ex.th.fee')}</th></tr></thead><tbody>${rows}</tbody></table></div>`;
}
function blockTable(items) {
  if (!items.length) return '<div class="empty">' + esc(t('ex.block.empty')) + '</div>';
  const rows = items.map(b => `<tr>
    <td class="c-height"><a href="#/block/${b.height}">${fmt(b.height)}</a></td>
    <td class="c-hash"><a href="#/block/${b.height}" title="${esc(b.hash)}"><code>${esc(shortHash(b.hash))}</code></a></td>
    <td class="num c-txcount">${fmt(b.transactions)}</td><td class="num c-signatures">${fmt(b.signatures)}</td>
    <td class="c-stateroot"><code title="${esc(b.state_root)}">${esc(shortHash(b.state_root))}</code></td></tr>`).join('');
  return `<div class="table-wrap"><table class="block-table"><thead><tr><th class="c-height">${t('ex.th.height')}</th><th class="c-hash">${t('ex.th.hash')}</th><th class="num c-txcount">${t('ex.th.txCount')}</th>` +
    `<th class="num c-signatures">${t('ex.th.signatures')}</th><th class="c-stateroot">${t('ex.th.stateRoot')}</th></tr></thead><tbody>${rows}</tbody></table></div>`;
}
function detailRows(pairs) {
  return pairs.map(([k, v]) => `<div class="detail-row"><div class="k">${esc(k)}</div><div class="v">${v}</div></div>`).join('');
}

/* ---------------- views ---------------- */

async function renderHome() {
  const s = await api('/api/stats');
  topStatus.innerHTML = '<span class="dot"></span>' + esc(t('ex.home.status', {height: fmt(s.height), mode: s.source_mode}));
  const latest = await api('/api/blocks?limit=10');
  const txs = await api('/api/txs?limit=10');
  view.innerHTML = `
    <h1>${t('ex.home.title')}</h1>
    <div class="cards">
      <div class="card"><div class="label">${t('ex.card.blockHeight')}</div><div class="value">${fmt(s.height)}</div><div class="sub">${esc(s.native_symbol || 'FYX')} · ${esc(s.signature_algorithm)}</div></div>
      <div class="card"><div class="label">${t('ex.card.totalTx')}</div><div class="value">${fmt(s.total_transactions)}</div><div class="sub">${t('ex.sub.confirmedOnly')}</div></div>
      <div class="card"><div class="label">${t('ex.card.totalSupply')}</div><div class="value">${fmt(s.total_supply)}</div><div class="sub">${t('ex.sub.feePool', {symbol: esc(s.native_symbol || 'FYX'), pool: fmt(s.fee_pool)})}</div></div>
      <div class="card"><div class="label">${t('ex.card.accounts')}</div><div class="value">${fmt(s.accounts)}</div><div class="sub">${t('ex.sub.contracts', {count: fmt(s.contracts)})}</div></div>
      <div class="card"><div class="label">${t('ex.card.validators')}</div><div class="value">${fmt(s.validators)}</div><div class="sub">${esc(s.signature_algorithm)} / ${esc(s.voting_mode)}</div></div>
    </div>
    <div class="chain-info"><span>${t('ex.chainInfo')}</span><span>chain <code>${esc(s.chain_id)}</code></span>
      <span>${t('ex.card.latestStateRoot')} <code title="${esc(s.state_root)}">${esc(shortHash(s.state_root))}</code></span>
      <span>genesis <code title="${esc(s.genesis_hash)}">${esc(shortHash(s.genesis_hash))}</code></span></div>
    <h2>${t('ex.home.latestBlocks')}</h2><div class="panel">${blockTable(latest.items)}</div>
    <h2>${t('ex.home.latestTxs')}</h2><div class="panel">${txTable(txs.items)}</div>`;
}

async function renderBlocks(q) {
  const page = Number(q.page || 1);
  const data = await api(`/api/blocks?limit=25&page=${page}`);
  view.innerHTML = `<h1>${t('ex.blocks.title')}</h1><div class="panel">${blockTable(data.items)}</div>` +
    pager(data.total, data.page, data.limit, '#/blocks?');
  bindPager();
}

async function renderBlock(id) {
  const b = await api('/api/block/' + encodeURIComponent(id));
  let tip = null;
  try { tip = (await api('/api/stats')).height; } catch (e) { tip = null; }
  const pairs = [
    [t('ex.row.hash'), `<code>${esc(b.hash)}</code>${copyBtn(b.hash)}`],
    [t('ex.row.parentHash'), b.height > 0 ? `<a href="#/block/${b.height - 1}"><code>${esc(b.parent_hash)}</code></a>` : `<code>${esc(b.parent_hash)}</code>`],
    [t('ex.row.txRoot'), `<code>${esc(b.tx_root)}</code>`],
    [t('ex.row.stateRoot'), `<code>${esc(b.state_root)}</code>${copyBtn(b.state_root)}`],
    [t('ex.row.signaturesCert'), fmt(b.signatures) + ' / ' + esc(b.certificate_mode)],
  ];
  if ((b.shard_roots || []).length) pairs.splice(4, 0, [t('ex.row.shardRoots'), b.shard_roots.map(r => `<code title="${esc(r)}">${esc(shortHash(r))}</code>`).join(' ')]);
  if (b.timestamp) pairs.push([t('ex.row.timestamp'), esc(new Date(b.timestamp * 1000).toLocaleString(I18N ? I18N.locale() : 'ja-JP'))]);
  if (b.proposer) pairs.push([t('ex.row.proposer'), `<code>${esc(b.proposer)}</code>`]);
  const prev = b.height > 0 ? `<a class="nav-btn" href="#/block/${b.height - 1}">${esc(t('ex.block.prev'))}</a>` : '<span></span>';
  const next = (tip === null || b.height < tip) ? `<a class="nav-btn" href="#/block/${b.height + 1}">${esc(t('ex.block.next'))}</a>` : '<span></span>';
  view.innerHTML = `<div class="page-head"><h1>${t('ex.block.title', {height: fmt(b.height)})}</h1><div class="prev-next">${prev}${next}</div></div>
  <div class="panel">${detailRows(pairs)}</div>
  <h2>${t('ex.block.txsHeading', {count: fmt(b.transactions)})}</h2><div class="panel">${txTable(b.txs)}</div>`;
}

async function renderTxs(q) {
  const page = Number(q.page || 1);
  const kind = q.kind || '';
  const address = q.address || '';
  let path = `/api/txs?limit=25&page=${page}`;
  if (kind) path += '&kind=' + encodeURIComponent(kind);
  if (address) path += '&address=' + encodeURIComponent(address);
  const data = await api(path);
  view.innerHTML = `<h1>${t('ex.txs.title')}</h1>
    <form class="filter-row" id="tx-filter">
      <input name="kind" placeholder="${esc(t('ex.filter.kindPlaceholder'))}" value="${esc(kind)}" aria-label="${esc(t('ex.filter.kindLabel'))}">
      <input name="address" placeholder="${esc(t('ex.filter.addressLabel'))}" value="${esc(address)}" size="34" aria-label="${esc(t('ex.filter.addressLabel'))}">
      <button type="submit">${t('ex.filter.submit')}</button>
    </form>
    <div class="panel">${txTable(data.items)}</div>` +
    pager(data.total, data.page, data.limit, `#/txs?kind=${encodeURIComponent(kind)}&address=${encodeURIComponent(address)}&`);
  bindPager();
  document.getElementById('tx-filter').addEventListener('submit', ev => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    location.hash = '#/txs?kind=' + encodeURIComponent(fd.get('kind') || '') +
      '&address=' + encodeURIComponent(fd.get('address') || '');
  });
}

async function renderTx(hash) {
  const tx = await api('/api/tx/' + encodeURIComponent(hash));
  view.innerHTML = `<h1>${t('ex.tx.title')}</h1><div class="panel">${detailRows([
    [t('ex.row.hash'), `<code>${esc(tx.hash)}</code>${copyBtn(tx.hash)}`],
    [t('ex.row.status'), '<span class="tag">' + esc(tx.status) + '</span>'],
    [t('ex.row.block'), `<a href="#/block/${tx.height}">#${fmt(tx.height)}</a> ` + t('ex.tx.blockCell', {hash: esc(shortHash(tx.block_hash || '')), index: fmt(tx.index)})],
    [t('ex.row.kind'), `<span class="tag blue">${esc(kindLabel(tx.kind))}</span> <code class="kind-raw">${esc(tx.kind)}</code>`],
    [t('ex.row.sender'), tx.sender ? `<a href="#/address/${esc(tx.sender)}"><code>${esc(tx.sender)}</code></a>${copyBtn(tx.sender)}` : '<span class="na">—</span>'],
    [t('ex.row.recipient'), tx.recipient ? `<a href="#/address/${esc(tx.recipient)}"><code>${esc(tx.recipient)}</code></a>${copyBtn(tx.recipient)}` : '<span class="na">—</span>'],
    [t('ex.row.amount'), fmt(tx.amount)], [t('ex.row.fee'), fmt(tx.fee)], ['nonce', fmt(tx.nonce)],
  ])}</div>
  <details class="raw-box"><summary>${esc(t('ex.tx.rawSummary'))}</summary><pre class="raw">${esc(JSON.stringify(tx.raw, null, 2))}</pre></details>`;
}

async function renderAddress(addr, q) {
  if (!addr) {
    view.innerHTML = `<h1>${t('ex.address.title')}</h1><div class="panel">
      <form class="filter-row" id="addr-form"><input name="address" placeholder="${esc(t('ex.address.inputPlaceholder'))}" size="48" aria-label="${esc(t('ex.address.title'))}">
      <button type="submit">${t('ex.address.open')}</button></form>
      <div class="empty">${t('ex.address.enterPrompt')}</div></div>`;
    document.getElementById('addr-form').addEventListener('submit', ev => {
      ev.preventDefault();
      const v = new FormData(ev.target).get('address');
      if (v) location.hash = '#/address/' + encodeURIComponent(String(v).trim());
    });
    return;
  }
  const page = Number(q.page || 1);
  const a = await api(`/api/address/${encodeURIComponent(addr)}?limit=25&page=${page}`);
  if (a.type === 'evm_account') {
    view.innerHTML = `<h1>${t('ex.address.evmTitle')}</h1><div class="panel">${detailRows([
      [t('ex.row.address'), `<code>${esc(a.address)}</code>`],
      [t('ex.row.type'), esc(t('ex.address.evmType', {chainId: fmt(a.evm_chain_id)}))],
      [t('ex.row.balance'), fmt(a.balance)], ['nonce', fmt(a.nonce)],
    ])}</div><p class="muted-note">${esc(a.note)}</p>`;
    return;
  }
  const pairs = [
    [t('ex.row.address'), `<code>${esc(a.address)}</code>${copyBtn(a.address)}`],
    [t('ex.row.type'), esc(a.type) + (a.is_validator ? t('ex.address.validatorMid') + '<code>' + esc(a.validator_id || '') + '</code>' : '')],
    [t('ex.row.balance'), fmt(a.balance)], ['nonce', fmt(a.nonce)],
    [t('ex.row.lockedStake'), fmt(a.locked_stake)],
    [t('ex.row.claimableRewards'), fmt(a.claimable_rewards)],
  ];
  if (a.key_registered) {
    pairs.splice(2, 0,
      [t('ex.row.scheme'), algTag(a.algorithm)],
      [t('ex.th.publicKey'), pubkeyCell(a.public_key)]);
  } else {
    pairs.splice(2, 0,
      [t('ex.row.scheme'), '<span class="na">' + esc(t('ex.keys.notRegistered')) + '</span>']);
  }
  if (a.contract) pairs.push([t('ex.row.contract'), esc(a.contract.name) + ' / owner ' + esc(a.contract.owner)]);
  let html = `<h1>${t('ex.address.title')}</h1><div class="panel">${detailRows(pairs)}</div>`;
  const del = Object.entries(a.delegations || {});
  if (del.length) {
    html += '<h2>' + esc(t('ex.address.delegations')) + '</h2><div class="panel"><div class="table-wrap"><table><thead><tr>' +
      '<th>' + esc(t('ex.th.validatorId')) + '</th><th>' + esc(t('ex.th.amount')) + '</th></tr></thead><tbody>' +
      del.map(([k, v]) => `<tr><td><code>${esc(k)}</code></td><td>${fmt(v)}</td></tr>`).join('') +
      '</tbody></table></div></div>';
  }
  const unb = a.unbonding || [];
  if (unb.length) {
    html += '<h2>' + esc(t('ex.address.unbonding')) + '</h2><div class="panel"><div class="table-wrap"><table><thead><tr>' +
      '<th>' + esc(t('ex.th.amount')) + '</th><th>' + esc(t('ex.th.unlockHeight')) + '</th></tr></thead><tbody>' +
      unb.map(x => `<tr><td>${fmt(x.amount)}</td><td>${fmt(x.unlock_height)}</td></tr>`).join('') +
      '</tbody></table></div></div>';
  }
  const dunb = a.delegation_unbonding || [];
  if (dunb.length) {
    html += '<h2>' + esc(t('ex.address.delegationUnbonding')) + '</h2><div class="panel"><div class="table-wrap"><table><thead><tr>' +
      '<th>' + esc(t('ex.th.validatorId')) + '</th><th>' + esc(t('ex.th.amount')) + '</th><th>' + esc(t('ex.th.unlockHeight')) + '</th></tr></thead><tbody>' +
      dunb.map(x => `<tr><td><code>${esc(x.validator_id)}</code></td><td>${fmt(x.amount)}</td><td>${fmt(x.unlock_height)}</td></tr>`).join('') +
      '</tbody></table></div></div>';
  }
  html += `<h2>${t('ex.address.history', {total: fmt(a.transactions.total)})}</h2><div class="panel">${txTable(a.transactions.items)}</div>` +
    pager(a.transactions.total, a.transactions.page, a.transactions.limit, `#/address/${encodeURIComponent(addr)}?`);
  view.innerHTML = html;
  bindPager();
}

async function renderValidators() {
  const v = await api('/api/validators');
  const rows = v.validators.map(x => `<tr>
    <td>${fmt(x.index)}</td>
    <td><a href="#/address/${esc(x.address)}"><code>${esc(shortHash(x.address))}</code></a></td>
    <td><code>${esc(shortHash(x.validator_id))}</code></td>
    <td>${esc(x.algorithm)}</td><td>${fmt(x.self_stake)}</td>
    <td>${fmt(x.delegated_by_others)}</td>
    <td>${x.weight === null ? '—' : fmt(x.weight)}</td>
    <td>${x.weight_share === null ? '—' : (x.weight_share * 100).toFixed(1) + '%'}</td>
    <td>${fmt(x.claimable_rewards)}</td></tr>`).join('');
  view.innerHTML = `<h1>${t('ex.validators.title')}</h1>
    <div class="cards">
      <div class="card"><div class="label">${t('ex.card.votingMode')}</div><div class="value value-sm">${esc(v.voting_mode)}</div><div class="sub">${t('ex.sub.weighting', {state: t(v.weighting_active ? 'ex.sub.weightingOn' : 'ex.sub.weightingOff')})}</div></div>
      <div class="card"><div class="label">${t('ex.card.totalWeight')}</div><div class="value">${fmt(v.total_weight)}</div><div class="sub">${t('ex.sub.quorum', {weight: fmt(v.quorum_weight), count: fmt(v.quorum_count)})}</div></div>
      <div class="card"><div class="label">${t('ex.card.totalDelegated')}</div><div class="value">${fmt(v.total_delegated)}</div><div class="sub">${t('ex.sub.unbonding', {amount: fmt(v.delegation_unbonding)})}</div></div>
      <div class="card"><div class="label">${t('ex.card.claimableTotal')}</div><div class="value">${fmt(v.claimable_rewards_total)}</div><div class="sub">${t('ex.sub.feeFundedOnly')}</div></div>
    </div>
    <div class="panel"><div class="table-wrap"><table><thead><tr><th>#</th><th>${t('ex.th.address')}</th><th>${t('ex.th.validatorId')}</th>
    <th>${t('ex.th.method')}</th><th>${t('ex.th.selfStake')}</th><th>${t('ex.th.delegatedByOthers')}</th><th>${t('ex.th.weight')}</th><th>${t('ex.th.weightShare')}</th><th>${t('ex.th.claimable')}</th></tr></thead>
    <tbody>${rows}</tbody></table></div></div>`;
}

async function renderBridge() {
  const [b, p, e] = await Promise.all([api('/api/bridge'), api('/api/stark-pool'), api('/api/evm')]);
  const statusTags = Object.entries(b.by_status).map(([k, v]) =>
    `<span class="tag gold">${esc(k)}: ${fmt(v)}</span>`).join(' ');
  const locks = b.recent_locks.length ? `<div class="table-wrap"><table><thead><tr>
    <th>${t('ex.th.lockId')}</th><th>${t('ex.th.owner')}</th><th>${t('ex.th.destEvm')}</th><th>${t('ex.th.amount')}</th><th>${t('ex.th.status')}</th><th>${t('ex.th.height')}</th></tr></thead><tbody>${
    b.recent_locks.map(l => `<tr><td><code>${esc(shortHash(l.id))}</code></td>
      <td><a href="#/address/${esc(l.owner)}"><code>${esc(shortHash(l.owner))}</code></a></td>
      <td><a href="#/address/${esc(l.dest_evm)}"><code>${esc(shortHash(l.dest_evm))}</code></a></td>
      <td>${fmt(l.amount)}</td><td><span class="tag gold">${esc(l.status)}</span></td><td>${fmt(l.height)}</td></tr>`).join('')
    }</tbody></table></div>` : '<div class="empty">' + esc(t('ex.bridge.noLocks')) + '</div>';
  let poolHtml;
  if (p.present) {
    poolHtml = detailRows([
      [t('ex.row.poolAddress'), `<a href="#/address/${esc(p.pool_address)}"><code>${esc(p.pool_address)}</code></a>`],
      [t('ex.row.treeDepth'), fmt(p.depth) + ' / ' + fmt(p.leaf_count)],
      [t('ex.row.currentRoot'), `<code>${esc(p.current_root || '')}</code>`],
      [t('ex.row.totalInOut'), fmt(p.total_in) + ' / ' + fmt(p.total_out)],
      [t('ex.row.feesAccum'), fmt(p.fees)],
      [t('ex.row.poolBalance'), fmt(p.pool_balance)],
      [t('ex.row.spentNullifiers'), fmt(p.spent_nullifiers)],
    ]);
  } else {
    poolHtml = '<div class="empty">' + esc(t('ex.bridge.poolAbsent')) + '</div>';
  }
  view.innerHTML = `<h1>${t('ex.bridge.title')}</h1>
    <p class="muted-note">${esc(b.scope)}</p>
    <div class="cards">
      <div class="card"><div class="label">${t('ex.card.escrow')}</div><div class="value">${fmt(b.escrow)}</div><div class="sub">${t('ex.sub.escrowNote')}</div></div>
      <div class="card"><div class="label">${t('ex.card.wrapped')}</div><div class="value">${fmt(b.wrapped)}</div><div class="sub">${t('ex.sub.wrappedNote')}</div></div>
      <div class="card"><div class="label">${t('ex.card.netBacking')}</div><div class="value">${fmt(b.net_backing)}</div><div class="sub">escrow − wrapped</div></div>
      <div class="card"><div class="label">${t('ex.card.locksTotal')}</div><div class="value">${fmt(b.locks_total)}</div><div class="sub">${statusTags}</div></div>
    </div>
    <h2>${t('ex.bridge.recentLocks')}</h2><div class="panel">${locks}</div>
    <h2>${t('ex.bridge.poolHeading')}</h2><div class="panel">${poolHtml}</div>
    <h2>${t('ex.bridge.evmHeading', {chainId: fmt(e.chain_id)})}</h2><div class="panel">${detailRows([
      [t('ex.row.evmAccounts'), fmt(e.accounts)], [t('ex.row.evmTotalBalance'), fmt(e.total_balance)],
      [t('ex.row.evmNonces'), fmt(e.nonces_tracked)], [t('ex.row.evmBridgeWrapped'), fmt(e.bridge_wrapped)],
    ])}</div>`;
}

/* ---------------- router ---------------- */

function parseHash() {
  const raw = location.hash.replace(/^#/, '') || '/';
  const [pathPart, queryPart] = raw.split('?');
  const q = {};
  if (queryPart) new URLSearchParams(queryPart).forEach((v, k) => { q[k] = v; });
  const seg = pathPart.split('/').filter(Boolean).map(decodeURIComponent);
  return {seg, q};
}

function setActive(route) {
  document.querySelectorAll('.nav-item').forEach(a =>
    a.classList.toggle('active', a.getAttribute('data-route') === route));
}

async function route() {
  if (homeTimer) { clearInterval(homeTimer); homeTimer = null; }
  const {seg, q} = parseHash();
  loading();
  try {
    if (seg.length === 0) {
      setActive('home');
      await renderHome();
      homeTimer = setInterval(() => { renderHome().catch(() => {}); }, 20000);
    } else if (seg[0] === 'blocks') { setActive('blocks'); await renderBlocks(q); }
    else if (seg[0] === 'block' && seg[1]) { setActive('blocks'); await renderBlock(seg[1]); }
    else if (seg[0] === 'txs') { setActive('txs'); await renderTxs(q); }
    else if (seg[0] === 'tx' && seg[1]) { setActive('txs'); await renderTx(seg[1]); }
    else if (seg[0] === 'address') { setActive('address'); await renderAddress(seg[1] || '', q); }
    else if (seg[0] === 'validators') { setActive('validators'); await renderValidators(); }
    else if (seg[0] === 'bridge') { setActive('bridge'); await renderBridge(); }
    else { view.innerHTML = '<div class="panel empty">' + esc(t('ex.notFound')) + '</div>'; }
  } catch (err) { fail(err); }
  document.getElementById('sidebar').classList.remove('open');
  document.getElementById('scrim').hidden = true;
  document.getElementById('hamburger').setAttribute('aria-expanded', 'false');
}

document.getElementById('search-form').addEventListener('submit', async ev => {
  ev.preventDefault();
  const term = document.getElementById('search-input').value.trim();
  if (!term) return;
  try {
    const r = await api('/api/search?q=' + encodeURIComponent(term));
    if (r.type === 'block') location.hash = '#/block/' + r.value;
    else if (r.type === 'transaction') location.hash = '#/tx/' + r.value;
    else location.hash = '#/address/' + encodeURIComponent(r.value);
  } catch (err) {
    view.innerHTML = '<div class="panel error-box">' + esc(t('ex.search.error', {term: term, message: err.message})) + '</div>';
  }
});
document.getElementById('hamburger').addEventListener('click', () => {
  const sb = document.getElementById('sidebar');
  const open = sb.classList.toggle('open');
  document.getElementById('scrim').hidden = !open;
  document.getElementById('hamburger').setAttribute('aria-expanded', String(open));
});
document.getElementById('scrim').addEventListener('click', () => {
  document.getElementById('sidebar').classList.remove('open');
  document.getElementById('scrim').hidden = true;
  document.getElementById('hamburger').setAttribute('aria-expanded', 'false');
});
const langSel = document.getElementById('lang-select');
if (langSel && I18N) { langSel.value = I18N.lang(); langSel.addEventListener('change', () => { I18N.setLang(langSel.value); location.reload(); }); }
view.addEventListener('click', ev => {
  const btn = ev.target.closest('[data-copy]');
  if (!btn) return;
  navigator.clipboard?.writeText(btn.getAttribute('data-copy')).then(() => { btn.textContent = t('dash.copied'); }).catch(() => {});
});
const publicBanner = document.querySelector('.fyx-public-readonly');
if (publicBanner) publicBanner.textContent = t('fx.public.banner');
document.getElementById('server-rendered-snapshot')?.remove();
if (!location.hash && /^\/(blocks|txs|block\/[^/]+|tx\/[^/]+|address\/[^/]+)$/.test(location.pathname)) {
  const qs = location.search.replace(/^\?/, '');
  history.replaceState(null, '', '/#' + location.pathname + (qs ? '?' + qs : ''));
}
api('/api/stats').then(s => { if (!topStatus.querySelector('.dot')) topStatus.innerHTML = '<span class="dot"></span>' + esc(t('ex.home.status', {height: fmt(s.height), mode: s.source_mode})); }).catch(() => {});
window.addEventListener('hashchange', route);
route();
