/* FORTYX dApp Hub (Stage 1: Faucet + Staking).
 *
 * Read-only rendering and page glue only. All signing, vault handling,
 * faucet claims and staking submissions are performed by the existing,
 * unmodified browser wallet (fyx_wallet_v13.js) through the element IDs
 * it already binds on the dashboard; this file never builds, signs or
 * submits a transaction itself. It only:
 *   - renders live read-only data from the public GET APIs
 *     (/api/services, /api/staking, /api/staking/{address}),
 *   - warns honestly about staking research status, the delegation
 *     weight transition and the native/EVM unit split,
 *   - offers the connected wallet address (observed from the wallet's
 *     own status line) as a fill-in shortcut for the forms,
 *   - points the wallet's faucet result link at the explorer that
 *     belongs to this deployment.
 */
(() => {
  'use strict';
  const $ = id => document.getElementById(id);
  const I18N = globalThis.FORTYX_I18N;
  const tr = (key, fallback, params) => {
    if (I18N && I18N.t) return I18N.t(key, params);
    let s = String(fallback);
    if (params) for (const k of Object.keys(params)) s = s.split('{' + k + '}').join(String(params[k]));
    return s;
  };
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const isAddress = s => /^fort1[0-9a-f]{40}$/.test(String(s));
  const fmt = n => new Intl.NumberFormat(I18N ? I18N.locale() : 'ja-JP').format(Number(n) || 0);
  const get = async path => {
    const r = await fetch(path, { cache: 'no-store' });
    const body = await r.json();
    if (!r.ok) throw Error(body.error || `HTTP ${r.status}`);
    return body;
  };

  let servicesData = null;
  let stakingData = null;
  let connectedAddress = null;

  // The wallet builds its faucet explorer link from this meta tag; the
  // dashboard file does not carry one, so derive the explorer base that
  // belongs to the current deployment (public workers.dev pair, or the
  // local explorer port). Unknown hosts leave the link hidden.
  function setupExplorerMeta() {
    let base = null;
    if (location.hostname === 'fortyx-dashboard.zerolayer-tools-01.workers.dev') {
      base = 'https://fortyx-explorer.zerolayer-tools-01.workers.dev';
    } else if (location.hostname === '127.0.0.1' || location.hostname === 'localhost') {
      base = location.protocol + '//' + location.hostname + ':8770';
    }
    if (!base) return;
    let meta = document.querySelector('meta[name="fyx-explorer"]');
    if (!meta) {
      meta = document.createElement('meta');
      meta.setAttribute('name', 'fyx-explorer');
      document.head.appendChild(meta);
    }
    meta.setAttribute('content', base);
  }

  function renderFaucetLimits() {
    const el = $('dapp-faucet-limits');
    if (!el) return;
    if (!servicesData) return;
    if (!servicesData.faucet_claims) {
      el.textContent = tr('dapp.faucet.disabled', '公開Faucetは現在無効です（運営設定）。');
      return;
    }
    const f = servicesData.public_faucet || {};
    el.textContent = tr('dapp.faucet.limits',
      '1回 {amount} FYX ／ 同じアドレスは {hours} 時間に1回 ／ 同じネットワーク（IP）も {hours} 時間に1回 ／ 全体で1日 {cap} 回まで',
      { amount: f.amount, hours: Math.round((f.per_address_seconds || 0) / 3600), cap: f.global_daily });
  }

  async function loadFaucetLimits() {
    try {
      servicesData = await get('/api/services');
      renderFaucetLimits();
    } catch (e) {
      const el = $('dapp-faucet-limits');
      if (el) el.textContent = tr('dapp.faucet.limitsUnavailable', '制限の実値を取得できませんでした。時間を置いて再読み込みしてください。');
    }
  }

  function renderStaking() {
    const d = stakingData;
    if (!d) return;
    const set = (id, v) => { const el = $(id); if (el) el.textContent = fmt(v); };
    set('dapp-m-total-staked', d.total_staked || 0);
    set('dapp-m-total-delegated', d.total_delegated || 0);
    set('dapp-m-claimable', d.claimable_rewards || 0);
    set('dapp-m-distributions', (d.fee_funded_distributions || []).length);
    const foot = $('dapp-staking-height');
    if (foot) foot.textContent = tr('dapp.staking.heightNote', 'チェーン高 {height} 時点の実値', { height: d.height });
    const weight = $('dapp-weight-note');
    if (weight) {
      weight.textContent = (d.total_delegated || 0) > 0
        ? tr('dapp.staking.weightOk', '現在はステーク加重モードで動作しています（委任が存在します）。委任先の集中度は下のバリデータ一覧で確認してください。')
        : tr('dapp.staking.weightWarning', '重み付けに関する重要な注意：現在、委任は0件で、チェーンは全バリデータが等しい重みを持つフォールバックで動作しています。委任が1件でも入るとステーク加重モードへ切り替わり、その委任先バリデータが投票力の100%を持ち得ます。委任はこの遷移を理解したうえで行ってください。');
    }
    const unbond = $('dapp-unbond-note');
    if (unbond) unbond.textContent = tr('dapp.staking.unbondNote', '解除申請から引き出し可能になるまでの待機は {blocks} ブロックです。', { blocks: d.unbonding_blocks });
    const tbody = $('dapp-validators-body');
    if (tbody) {
      tbody.innerHTML = (d.validator_registry || []).map(v =>
        `<tr><td class="mono">${esc(v.validator_id)}</td><td>${esc(v.algorithm)}</td><td>${esc(fmt(v.active_delegation))}</td></tr>`).join('');
    }
  }

  async function loadStaking() {
    try {
      stakingData = await get('/api/staking');
      renderStaking();
    } catch (e) {
      const el = $('dapp-staking-error');
      if (el) {
        el.hidden = false;
        el.textContent = tr('dapp.common.failed', '取得できませんでした: {message}', { message: e.message });
      }
    }
  }

  function positionLines(v) {
    const none = tr('w.position.none', 'なし');
    const unbTotal = (v.unbonding || []).reduce((sum, x) => sum + x.amount, 0);
    const delItems = Object.entries(v.delegations || {}).filter(([, x]) => x > 0)
      .map(([id, x]) => `${id}: ${x} FYX`).join(', ');
    const unbItems = (v.delegation_unbonding || [])
      .map(x => tr('w.position.unlockItem', '{amount} FYX（{height} ブロックで解放）', { amount: x.amount, height: x.unlock_height })).join(', ');
    return [
      tr('w.position.escrow', 'エスクロー: ロック {locked} FYX / 引出可能 {withdrawable} FYX / 解除待ち {unbonding} FYX',
        { locked: v.locked || 0, withdrawable: v.withdrawable || 0, unbonding: unbTotal }),
      tr('w.position.delegations', '委任: {items}', { items: delItems || none }),
      tr('w.position.delegationUnbonding', '委任解除待ち: {items}', { items: unbItems || none }),
      tr('w.position.claimable', '請求可能報酬: {amount} FYX', { amount: v.claimable_rewards || 0 })
    ].join('\n');
  }

  async function inspect(e) {
    e.preventDefault();
    const addr = $('dapp-inspect-address').value.trim();
    const out = $('dapp-inspect-result');
    if (!isAddress(addr)) {
      out.textContent = tr('dapp.common.invalidAddress', 'アドレスの形式が不正です（fort1 + 40文字の16進数）');
      return;
    }
    out.textContent = tr('dapp.common.loading', '読み込み中…');
    try {
      const v = await get('/api/staking/' + encodeURIComponent(addr));
      out.textContent = positionLines(v);
    } catch (err) {
      out.textContent = tr('dapp.common.failed', '取得できませんでした: {message}', { message: err.message });
    }
  }

  // Observe the wallet's own status line; when it shows a connected
  // address, remember it so the forms can offer it as a fill-in. The
  // wallet module intentionally exposes no programmatic API, and its
  // status text is its public surface on this page.
  function trackWalletAddress() {
    const status = $('fyx-browser-status');
    if (!status) return;
    const scan = () => {
      const m = String(status.textContent || '').match(/fort1[0-9a-f]{40}/);
      if (m) connectedAddress = m[0];
    };
    scan();
    if (typeof MutationObserver === 'function') {
      new MutationObserver(scan).observe(status, { childList: true, characterData: true, subtree: true });
    }
  }

  function fillAddress(inputId, noteId) {
    const note = $(noteId);
    if (!connectedAddress) {
      if (note) note.textContent = tr('dapp.faucet.needWallet', '接続中のウォレットが見つかりません。先に金庫を解錠するか、アドレスを直接入力してください。');
      return;
    }
    const input = $(inputId);
    if (input) input.value = connectedAddress;
    if (note) note.textContent = tr('dapp.faucet.filled', '接続中のアドレスを入力しました。');
  }

  function setup() {
    setupExplorerMeta();
    trackWalletAddress();
    $('dapp-inspect-form')?.addEventListener('submit', inspect);
    $('dapp-faucet-use-wallet')?.addEventListener('click', () => fillAddress('fyx-browser-faucet-address', 'dapp-faucet-fill-note'));
    $('dapp-inspect-use-wallet')?.addEventListener('click', () => fillAddress('dapp-inspect-address', 'dapp-inspect-result'));
    const sel = $('lang-select');
    if (sel && I18N) {
      sel.addEventListener('change', () => {
        I18N.setLang(sel.value);
        renderFaucetLimits();
        renderStaking();
      });
    }
    loadFaucetLimits();
    loadStaking();
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', setup);
  else setup();
})();
