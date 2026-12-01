/* FORTYX CONNECT — multi-wallet connection UX (Phase 1 + Phase 2).
 *
 * Standalone module (no build step). Load AFTER fyx_wallet_v13.js:
 *   <script defer src="/assets/fortyx_connect.js"></script>
 * Exposes: window.FORTYXConnect
 *
 * Design (see FORTYX_CONNECT_DESIGN_AND_PLAN.md):
 *   - Three independent connection slots — native / evm / solana — never
 *     merged into one "connected" flag. Each slot tracks its own wallet,
 *     address, status and whether it can actually transact, so the UI can
 *     distinguish "connected" from "can transact".
 *   - FORTYX Native is pinned first in the picker and is NOT replaced:
 *     this module only observes the built-in wallet through the read-only
 *     window.FORTYXNativeWallet state hook and opens the existing wallet
 *     view for unlock/create/lock actions.
 *   - EVM wallets connect through the existing wallet_connect.js module
 *     (FORTYXWalletConnect), which this module configures with the
 *     PUBLIC RPC URL before any connect path runs (owner approved EVM
 *     RPC publication 2026-11-30, superseding the 2026-11-29
 *     not-public decision). Connection, network add/switch (chain
 *     913702) and wallet-signed sending are enabled; the module's
 *     loopback RPC default is always overridden first.
 *   - Solana wallets are detected and connected through the Wallet
 *     Standard (with a legacy injected-provider fallback for Phantom /
 *     Solflare). Scope is connect / address display / disconnect ONLY:
 *     no signing, no transfers, no bridge or swap actions are requested
 *     or offered. Reconnect on revisit is silent-only (no popups).
 *   - WalletConnect stays disabled (Phase 4): enabling it needs a
 *     projectId configured by the site owner.
 *   - Auto-detection (2026-11-30): installed external wallets are
 *     detected via EIP-6963 (+ legacy window.ethereum flags in
 *     wallet_connect.js) and the Wallet Standard (+ legacy injected
 *     providers here), listed first in the picker with an "Installed"
 *     badge. When EXACTLY ONE external wallet is detected, the header
 *     Connect button goes straight into that wallet's connect flow
 *     (the wallet's own approval popup still appears; nothing is ever
 *     connected silently). FORTYX Native is excluded from detection
 *     and from the single-detect count: it stays pinned first.
 *   - Connecting never signs or sends anything. No key or seed material
 *     is ever requested, read or stored. The only persisted value is the
 *     last-used Solana wallet NAME (never an address).
 *   - ECDSA and Ed25519 are labelled NOT POST-QUANTUM everywhere they
 *     appear, matching the existing ECDSA UI wording policy; the
 *     post-quantum label is used for ML-DSA-65 only.
 */
(function () {
  'use strict';
  var root = typeof window !== 'undefined' ? window : this;

  /* ---------------- i18n ---------------- */
  var I18N = root.FORTYX_I18N;
  function tr(key, fallback, params) {
    if (I18N && typeof I18N.t === 'function') return I18N.t(key, params);
    var s = String(fallback);
    if (params) for (var k in params) s = s.split('{' + k + '}').join(String(params[k]));
    return s;
  }

  /* ---------------- tiny DOM helpers ---------------- */
  function $(id) { return document.getElementById(id); }
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function shortAddr(a, head, tail) {
    a = String(a || '');
    if (a.length <= head + tail + 1) return a;
    return a.slice(0, head) + '…' + a.slice(-tail);
  }

  /* ---------------- slot state ---------------- */
  var slots = {
    native: { context: 'native', status: 'unknown', address: null, algorithm: null, tradable: false },
    evm:    { context: 'evm', status: 'unavailable', address: null, walletName: null,
              chainId: null, isFortyxChain: false, balanceWei: null, tradable: false,
              lastError: null },
    solana: { context: 'solana', status: 'disconnected', entryId: null, walletName: null,
              address: null, tradable: false, lastError: null }
  };
  var listeners = [];
  function subscribe(fn) {
    listeners.push(fn);
    return function () { listeners = listeners.filter(function (f) { return f !== fn; }); };
  }
  function snapshot() {
    return JSON.parse(JSON.stringify(slots));
  }
  function changed() {
    renderHeader();
    if (menuOpen) renderMenu();
    if (pickerOpen) renderPicker();
    var s = snapshot();
    listeners.slice().forEach(function (fn) { try { fn(s); } catch (e) {} });
  }

  /* ---------------- native slot (observed, never driven) ---------------- */
  function syncNative(s) {
    s = s || (root.FORTYXNativeWallet && typeof root.FORTYXNativeWallet.getState === 'function'
      ? root.FORTYXNativeWallet.getState() : null);
    var n = slots.native;
    if (!s) { n.status = 'unknown'; n.tradable = false; }
    else if (s.connected) {
      n.status = 'connected'; n.address = s.address; n.algorithm = s.algorithm; n.tradable = true;
    } else if (s.hasVault) {
      n.status = 'locked'; n.address = null; n.algorithm = null; n.tradable = false;
    } else {
      n.status = 'no-wallet'; n.address = null; n.algorithm = null; n.tradable = false;
    }
  }
  document.addEventListener('fortyx:native-wallet-state', function (e) {
    syncNative(e.detail); changed();
  });

  function openWalletView() {
    closePicker(); closeMenu();
    var nav = document.querySelector('.side-nav [data-view="wallet"]') ||
              document.querySelector('[data-view="wallet"]');
    if (nav) { nav.click(); return; }
    var tmp = document.createElement('button');
    tmp.setAttribute('data-open-view', 'wallet');
    tmp.style.display = 'none';
    document.body.appendChild(tmp);
    tmp.click();
    tmp.remove();
  }
  function lockNativeWallet() {
    var lockBtn = $('fyx-vault-lock');
    if (lockBtn) { lockBtn.click(); }
    else { openWalletView(); }
  }

  /* ---------------- EVM detection (display only) ---------------- */
  var evmDetected = []; // [{info:{uuid,name,icon,rdns}, provider}]
  window.addEventListener('eip6963:announceProvider', function (event) {
    var d = event.detail;
    if (!d || !d.info || !d.info.uuid) return;
    for (var i = 0; i < evmDetected.length; i++) {
      if (evmDetected[i].info.uuid === d.info.uuid) return;
    }
    evmDetected.push(d);
    if (pickerOpen) renderPicker();
  });
  function requestEvmProviders() {
    try { window.dispatchEvent(new Event('eip6963:requestProvider')); } catch (e) {}
  }

  /* ---------------- EVM connection (via FORTYXWalletConnect) ---------------- */
  var PUBLIC_EVM_RPC_URL = 'https://fortyx-dashboard.zerolayer-tools-01.workers.dev/api/evm/rpc';
  function evmModule() { return root.FORTYXWalletConnect || null; }
  function syncEvm(s) {
    var e = slots.evm;
    if (!evmModule() || !s) {
      e.status = 'unavailable'; e.tradable = false;
      changed(); syncFaucetBlock();
      return;
    }
    e.address = s.account || null;
    e.chainId = (s.chainId === undefined ? null : s.chainId);
    e.isFortyxChain = !!s.isFortyxChain;
    e.balanceWei = s.balanceWei || null;
    e.lastError = s.lastError || null;
    e.walletName = null;
    if (s.wallets && s.activeUuid) {
      for (var i = 0; i < s.wallets.length; i++) {
        if (s.wallets[i].uuid === s.activeUuid) e.walletName = s.wallets[i].name;
      }
    }
    e.status = s.status || 'disconnected';
    e.tradable = e.status === 'connected' && e.isFortyxChain;
    changed();
    syncFaucetBlock();
  }
  function setupEvmModule() {
    var wc = evmModule();
    if (!wc) { slots.evm.status = 'unavailable'; return; }
    // The public RPC URL must replace the module's loopback default
    // before any connect / network-add path can run.
    try { wc.configure({ rpcUrl: PUBLIC_EVM_RPC_URL }); } catch (err) {}
    wc.subscribe(function (s) { syncEvm(s); });
    syncEvm(wc.getState());
  }
  function connectEvm(uuid) {
    var wc = evmModule();
    if (!wc) return Promise.reject(new Error('EVM module unavailable'));
    // On success with a foreign network the slot stays wrong-network;
    // the picker/menu offer the explicit switch action (no silent
    // network change beyond the wallet's own prompts).
    return wc.connect(uuid).then(function () { return snapshot(); });
  }
  function switchEvmNetwork() {
    var wc = evmModule();
    if (!wc) return Promise.reject(new Error('EVM module unavailable'));
    return wc.ensureFortyxNetwork();
  }
  function disconnectEvm() {
    var wc = evmModule();
    if (!wc) return Promise.resolve(snapshot());
    return wc.disconnect();
  }

  /* ---------------- Solana: Wallet Standard registry ---------------- */
  var solEntries = []; // unified entries, see solEntryFromStandard / legacySolanaEntries
  var solBoundWallets = {}; // wallet name -> events bound
  function solEntryFromStandard(wallet) {
    return { id: 'std:' + wallet.name, kind: 'standard', name: wallet.name,
             icon: wallet.icon || null, wallet: wallet };
  }
  function wsRegister(wallet) {
    try {
      if (!wallet || !wallet.features || !wallet.features['standard:connect']) return;
      var chains = wallet.chains || [];
      var isSolana = chains.some(function (c) { return String(c).indexOf('solana:') === 0; });
      if (!isSolana) return;
      for (var i = 0; i < solEntries.length; i++) {
        if (solEntries[i].kind === 'standard' && solEntries[i].wallet === wallet) return;
      }
      solEntries.push(solEntryFromStandard(wallet));
      // A legacy entry for the same wallet is superseded by the standard one.
      solEntries = solEntries.filter(function (e) {
        return !(e.kind === 'legacy' && e.name === wallet.name);
      });
      trySilentReconnect();
      if (pickerOpen) renderPicker();
    } catch (e) {}
  }
  window.addEventListener('wallet-standard:register-wallet', function (event) {
    var d = event.detail;
    try {
      if (typeof d === 'function') d({ registerWallet: wsRegister });
      else if (event.registerWallet) event.registerWallet(wsRegister);
      else if (d && d.features) wsRegister(d);
      else if (d && typeof d.registerWallet === 'function') d.registerWallet(wsRegister);
    } catch (e) {}
  });
  function announceAppReady() {
    var ev;
    try {
      ev = new CustomEvent('wallet-standard:app-ready', { detail: { registerWallet: wsRegister } });
    } catch (e) {
      ev = document.createEvent('Event');
      ev.initEvent('wallet-standard:app-ready', false, false);
      ev.detail = { registerWallet: wsRegister };
    }
    try { ev.registerWallet = wsRegister; } catch (e) {}
    window.dispatchEvent(ev);
  }
  function legacySolanaEntries() {
    var out = [];
    function hasStd(name) {
      return solEntries.some(function (e) { return e.kind === 'standard' && e.name === name; });
    }
    function seen(name) {
      return hasStd(name) || out.some(function (e) { return e.name === name; });
    }
    // Phantom: window.solana (isPhantom) or the namespaced
    // window.phantom.solana injection.
    var phantom = null;
    if (root.solana && root.solana.isPhantom) phantom = root.solana;
    else if (root.phantom && root.phantom.solana) phantom = root.phantom.solana;
    if (phantom && !seen('Phantom')) {
      out.push({ id: 'legacy:Phantom', kind: 'legacy', name: 'Phantom', icon: null, provider: phantom });
    }
    if (root.solflare && root.solflare.isSolflare && !seen('Solflare')) {
      out.push({ id: 'legacy:Solflare', kind: 'legacy', name: 'Solflare', icon: null, provider: root.solflare });
    }
    if (root.solana && root.solana.isSolflare && !seen('Solflare')) {
      out.push({ id: 'legacy:Solflare', kind: 'legacy', name: 'Solflare', icon: null, provider: root.solana });
    }
    // OKX injects its Solana provider under window.okxwallet.solana.
    if (root.okxwallet && root.okxwallet.solana && !seen('OKX Wallet')) {
      out.push({ id: 'legacy:OKX Wallet', kind: 'legacy', name: 'OKX Wallet', icon: null, provider: root.okxwallet.solana });
    }
    return out;
  }
  function allSolEntries() {
    var legacy = legacySolanaEntries().filter(function (l) {
      return !solEntries.some(function (e) { return e.id === l.id; });
    });
    return solEntries.concat(legacy);
  }
  function solEntryById(id) {
    var all = allSolEntries();
    for (var i = 0; i < all.length; i++) if (all[i].id === id) return all[i];
    return null;
  }

  /* ---------------- Solana connect / disconnect ---------------- */
  var LS_LAST_SOL = 'fortyx_connect_last_solana';
  function solErrorKind(err) {
    var msg = String((err && err.message) || err || '');
    if ((err && err.code === 4001) || /reject|cancel|declin/i.test(msg)) return 'rejected';
    return 'error';
  }
  function applySolanaConnected(entry, address) {
    var s = slots.solana;
    s.status = 'connected'; s.entryId = entry.id; s.walletName = entry.name;
    s.address = address; s.tradable = false; s.lastError = null;
    try { localStorage.setItem(LS_LAST_SOL, entry.name); } catch (e) {}
    changed();
  }
  function applySolanaDisconnected() {
    var s = slots.solana;
    s.status = 'disconnected'; s.entryId = null; s.walletName = null;
    s.address = null; s.tradable = false;
    changed();
  }
  function bindSolanaEvents(entry) {
    if (entry.kind !== 'standard' || solBoundWallets[entry.name]) return;
    var eventsFeature = entry.wallet.features['standard:events'];
    if (!eventsFeature || typeof eventsFeature.on !== 'function') return;
    solBoundWallets[entry.name] = true;
    try {
      eventsFeature.on('change', function (props) {
        if (slots.solana.entryId !== entry.id) return;
        if (props && props.accounts) {
          if (props.accounts.length && props.accounts[0].address) {
            var s = slots.solana;
            s.address = props.accounts[0].address;
            changed();
          } else if (props.accounts.length === 0) {
            applySolanaDisconnected();
          }
        }
      });
    } catch (e) {}
  }
  function connectSolana(entryId, opts) {
    opts = opts || {};
    var entry = solEntryById(entryId);
    if (!entry) return Promise.reject(new Error('wallet not found'));
    var s = slots.solana;
    s.status = 'connecting'; s.lastError = null;
    changed();
    var done;
    if (entry.kind === 'standard') {
      var feature = entry.wallet.features['standard:connect'];
      done = Promise.resolve()
        .then(function () { return feature.connect(opts.silent ? { silent: true } : undefined); })
        .then(function (res) {
          var accounts = (res && res.accounts) || [];
          if (!accounts.length || !accounts[0].address) {
            var err = new Error('no accounts');
            err.cxKind = 'noAccounts';
            throw err;
          }
          bindSolanaEvents(entry);
          applySolanaConnected(entry, accounts[0].address);
          return snapshot();
        });
    } else {
      var provider = entry.provider;
      done = Promise.resolve()
        .then(function () { return provider.connect(opts.silent ? { onlyIfTrusted: true } : undefined); })
        .then(function () {
          var addr = provider.publicKey ? provider.publicKey.toString() : null;
          if (!addr) {
            var err = new Error('no accounts');
            err.cxKind = 'noAccounts';
            throw err;
          }
          if (typeof provider.on === 'function' && !entry._bound) {
            entry._bound = true;
            provider.on('accountChanged', function (pk) {
              if (slots.solana.entryId !== entry.id) return;
              if (pk) { slots.solana.address = pk.toString(); changed(); }
              else applySolanaDisconnected();
            });
            provider.on('disconnect', function () {
              if (slots.solana.entryId === entry.id) applySolanaDisconnected();
            });
          }
          applySolanaConnected(entry, addr);
          return snapshot();
        });
    }
    return done.catch(function (err) {
      var kind = err && err.cxKind ? err.cxKind : solErrorKind(err);
      slots.solana.status = 'disconnected';
      slots.solana.lastError = { kind: kind, message: String((err && err.message) || err || '') };
      changed();
      throw err;
    });
  }
  function disconnectSolana() {
    var s = slots.solana;
    var entry = s.entryId ? solEntryById(s.entryId) : null;
    var finish = function () { applySolanaDisconnected(); };
    if (!entry) { finish(); return Promise.resolve(snapshot()); }
    try {
      if (entry.kind === 'standard') {
        var f = entry.wallet.features['standard:disconnect'];
        if (f && typeof f.disconnect === 'function') {
          return Promise.resolve().then(function () { return f.disconnect(); }).then(finish, finish)
            .then(function () { return snapshot(); });
        }
      } else if (entry.provider && typeof entry.provider.disconnect === 'function') {
        return Promise.resolve().then(function () { return entry.provider.disconnect(); }).then(finish, finish)
          .then(function () { return snapshot(); });
      }
    } catch (e) {}
    finish();
    return Promise.resolve(snapshot());
  }
  var silentTried = false;
  function trySilentReconnect() {
    if (silentTried || slots.solana.status === 'connected') return;
    var last = null;
    try { last = localStorage.getItem(LS_LAST_SOL); } catch (e) {}
    if (!last) return;
    var entry = null;
    var all = allSolEntries();
    for (var i = 0; i < all.length; i++) if (all[i].name === last) entry = all[i];
    if (!entry) return;
    silentTried = true;
    connectSolana(entry.id, { silent: true }).catch(function () {
      // Silent reconnect must never surface UI errors or popups.
      slots.solana.lastError = null;
      if (slots.solana.status === 'connecting') slots.solana.status = 'disconnected';
      changed();
    });
  }

  /* ---------------- shared display helpers ---------------- */
  function algBadge(algorithm) {
    if (algorithm === 'ML-DSA-65') {
      return '<span class="am-badge">' + esc(tr('cx.alg.pq', 'ML-DSA-65 (Post-Quantum)')) + '</span>';
    }
    if (algorithm === 'ECDSA-secp256k1') {
      return '<span class="am-badge npq">' + esc(tr('cx.alg.ecdsa', 'ECDSA-secp256k1 (NOT POST-QUANTUM)')) + '</span>';
    }
    return '<span class="am-badge npq">' + esc(tr('cx.alg.demo', 'Ed25519 (legacy dev key, NOT POST-QUANTUM)')) + '</span>';
  }
  function ed25519Badge() {
    return '<span class="am-badge npq">' + esc(tr('cx.alg.ed25519', 'Ed25519 (NOT POST-QUANTUM)')) + '</span>';
  }
  function ecdsaBadge() {
    return '<span class="am-badge npq">' + esc(tr('cx.alg.ecdsaShort', 'ECDSA (NOT POST-QUANTUM)')) + '</span>';
  }
  function statusText(slot) {
    if (slot.context === 'native') {
      if (slot.status === 'connected') return tr('cx.status.connected', 'Connected');
      if (slot.status === 'locked') return tr('cx.status.locked', 'Locked (unlock required)');
      if (slot.status === 'no-wallet') return tr('cx.native.noWallet', 'No wallet yet');
      return tr('cx.status.disconnected', 'Not connected');
    }
    if (slot.context === 'solana') {
      if (slot.status === 'connected') return tr('cx.status.connected', 'Connected') + ' · ' + tr('cx.status.connectOnly', 'Connection only (no transactions)');
      if (slot.status === 'connecting') return tr('cx.status.connecting', 'Connecting…');
      return tr('cx.status.disconnected', 'Not connected');
    }
    if (slot.context === 'evm') {
      if (slot.status === 'connected') return tr('cx.status.connected', 'Connected');
      if (slot.status === 'wrong-network') return tr('cx.evm.wrongNetwork', 'Connected, but on the wrong network. Switch to FORTYX EVM (chain 913702) to transact.');
      if (slot.status === 'connecting') return tr('cx.status.connecting', 'Connecting…');
      if (slot.status === 'unavailable') return tr('cx.status.unavailable', 'Unavailable');
      return tr('cx.status.disconnected', 'Not connected');
    }
    return tr('cx.status.unavailable', 'Unavailable');
  }
  function primarySlot() {
    if (slots.native.status === 'connected') return slots.native;
    if (slots.evm.address && (slots.evm.status === 'connected' || slots.evm.status === 'wrong-network')) return slots.evm;
    if (slots.solana.status === 'connected') return slots.solana;
    return null;
  }
  function anyConnected() { return !!primarySlot(); }

  /* ---------------- header button ---------------- */
  var menuOpen = false;
  var pickerOpen = false;
  function renderHeader() {
    var btn = $('wallet-open');
    if (!btn) return;
    var p = primarySlot();
    if (p) {
      var tag = p.context === 'solana' ? 'SOL' : p.context === 'evm' ? 'EVM' : 'FYX';
      btn.innerHTML =
        '<span class="conn-dot" aria-hidden="true"></span>' +
        '<span class="wc-ctx">' + tag + '</span>' +
        '<span class="wc-addr">' + esc(shortAddr(p.address, p.context === 'solana' ? 6 : 10, 5)) + '</span>' +
        '<span class="wc-chev" aria-hidden="true">▾</span>';
      btn.classList.add('is-connected');
      btn.setAttribute('aria-haspopup', 'menu');
    } else {
      btn.innerHTML =
        '<span class="wc-glyph" aria-hidden="true">▱</span>' +
        '<span class="wc-full">' + esc(tr('cx.btn.connect', 'Connect Wallet')) + '</span>' +
        '<span class="wc-short">' + esc(tr('cx.btn.connectShort', 'Connect')) + '</span>';
      btn.classList.remove('is-connected');
      btn.setAttribute('aria-haspopup', 'dialog');
    }
    btn.setAttribute('aria-expanded', menuOpen ? 'true' : 'false');
  }

  /* ---------------- account menu ---------------- */
  function featChip(label, on) {
    return '<span class="am-feat' + (on ? '' : ' off') + '">' + esc(label) + '</span>';
  }
  function copyButton(address) {
    return '<button type="button" class="am-copy" data-cx-copy="' + esc(address) + '">' +
      esc(tr('cx.btn.copy', 'Copy')) + '</button>';
  }
  function menuBlock(opts) {
    var rows = '';
    rows += '<div class="am-row"><span class="k">' + esc(tr('cx.menu.address', 'Address')) + '</span>' +
      '<span class="v">' + (opts.address
        ? '<span class="am-addr" title="' + esc(opts.address) + '">' + esc(shortAddr(opts.address, 12, 6)) + '</span> ' + copyButton(opts.address)
        : '—') + '</span></div>';
    rows += '<div class="am-row"><span class="k">' + esc(tr('cx.menu.network', 'Network')) + '</span>' +
      '<span class="v">' + opts.networkHtml + '</span></div>';
    rows += '<div class="am-row"><span class="k">' + esc(tr('cx.menu.status', 'Status')) + '</span>' +
      '<span class="v">' + esc(opts.status) + '</span></div>';
    rows += '<div class="am-row"><span class="k">' + esc(tr('cx.menu.features', 'Available features')) + '</span>' +
      '<span class="v am-feats">' + opts.featuresHtml + '</span></div>';
    return '<div class="am-block">' +
      '<div class="am-head"><span class="am-ico" aria-hidden="true">' + opts.icon + '</span>' +
      '<span><strong>' + esc(opts.name) + '</strong><br/>' + opts.badgeHtml + '</span></div>' +
      rows +
      (opts.note ? '<p class="am-note">' + esc(opts.note) + '</p>' : '') +
      (opts.actionsHtml || '') +
      '</div>';
  }
  function renderMenu() {
    var menu = $('cx-menu');
    if (!menu) return;
    var n = slots.native, s = slots.solana;
    var html = '';
    // Native block
    var nFeatures = featChip(tr('cx.feat.faucet', 'Faucet'), n.tradable) +
                    featChip(tr('cx.feat.transfer', 'Transfer'), n.tradable) +
                    featChip(tr('cx.feat.staking', 'Staking'), n.tradable) +
                    featChip(tr('cx.feat.evm', 'EVM'), false);
    var nActions = '';
    if (n.status === 'connected') {
      nActions = '<button type="button" class="am-disconnect" data-cx-action="lock-native">' +
        esc(tr('cx.btn.disconnect', 'Disconnect')) + '</button>';
    } else {
      nActions = '<button type="button" class="am-open" data-cx-action="open-wallet">' +
        esc(n.status === 'locked' ? tr('cx.native.unlock', 'Unlock') : tr('cx.btn.openWallet', 'Open wallet')) + '</button>';
    }
    html += menuBlock({
      icon: '▱', name: 'FORTYX Native',
      badgeHtml: n.status === 'connected' ? algBadge(n.algorithm) : '<span class="am-badge">ML-DSA-65</span>',
      address: n.address,
      networkHtml: 'FORTYX Native<br/><small>fortress-local-devnet-10</small>',
      status: statusText(n),
      featuresHtml: nFeatures,
      note: n.status === 'connected' ? '' : tr('cx.native.menuNote', 'Open the wallet view to unlock or create the built-in wallet.'),
      actionsHtml: nActions
    });
    // Solana block
    var sFeatures = featChip(tr('cx.feat.address', 'Address display'), s.status === 'connected') +
                    featChip(tr('cx.feat.bridge', 'Bridge'), false) +
                    featChip(tr('cx.feat.transfer', 'Transfer'), false) +
                    featChip(tr('cx.feat.swap', 'Swap'), false);
    var sActions = s.status === 'connected'
      ? '<button type="button" class="am-disconnect" data-cx-action="disconnect-solana">' +
        esc(tr('cx.btn.disconnect', 'Disconnect')) + '</button>'
      : '<button type="button" class="am-open" data-cx-action="open-picker">' +
        esc(tr('cx.btn.connect', 'Connect Wallet')) + '</button>';
    html += menuBlock({
      icon: '◎', name: s.walletName ? s.walletName + ' (Solana)' : 'Solana',
      badgeHtml: ed25519Badge(),
      address: s.address,
      networkHtml: esc(tr('cx.net.solana', 'Solana Devnet (test)')),
      status: statusText(s),
      featuresHtml: sFeatures,
      note: tr('cx.reason.solConnectOnly', 'Solana supports connection and address display only. Bridge, transfers and swaps are not offered yet.'),
      actionsHtml: sActions
    });
    // EVM block
    var ev = slots.evm;
    var evConnected = !!ev.address && (ev.status === 'connected' || ev.status === 'wrong-network');
    var evFeatures = featChip(tr('cx.feat.transfer', 'Transfer'), ev.tradable) +
                     featChip(tr('cx.feat.faucet', 'Faucet'), ev.tradable) +
                     featChip(tr('cx.feat.address', 'Address display'), evConnected);
    var evActions = '';
    if (ev.status === 'wrong-network') {
      evActions = '<button type="button" class="am-open" data-cx-action="switch-evm">' +
        esc(tr('cx.btn.switchNetwork', 'Switch network')) + '</button>' +
        '<button type="button" class="am-disconnect" data-cx-action="disconnect-evm">' +
        esc(tr('cx.btn.disconnect', 'Disconnect')) + '</button>';
    } else if (evConnected) {
      evActions = '<button type="button" class="am-disconnect" data-cx-action="disconnect-evm">' +
        esc(tr('cx.btn.disconnect', 'Disconnect')) + '</button>';
    } else if (ev.status !== 'unavailable') {
      evActions = '<button type="button" class="am-open" data-cx-action="open-picker">' +
        esc(tr('cx.btn.connect', 'Connect Wallet')) + '</button>';
    }
    html += menuBlock({
      icon: '⬡', name: ev.walletName ? ev.walletName + ' (EVM)' : 'FORTYX EVM',
      badgeHtml: ecdsaBadge(),
      address: ev.address,
      networkHtml: 'FORTYX EVM Subledger<br/><small>chain 913702</small>',
      status: statusText(ev),
      featuresHtml: evFeatures,
      note: evConnected
        ? tr('cx.evm.connectedNote', 'This wallet signs ECDSA transactions on the FORTYX EVM subledger only. Native FYX (ML-DSA-65) still uses the built-in FORTYX Native wallet.')
        : ev.status === 'unavailable'
          ? tr('cx.evm.unavailable', 'EVM wallet connection is unavailable on this page.')
          : tr('cx.evm.desc', 'The FORTYX EVM RPC is public. Connecting can add the FORTYX EVM network (chain 913702) to your wallet; transfers are signed in the wallet and sent through the public RPC.'),
      actionsHtml: evActions
    });
    html += '<button type="button" class="am-open cx-menu-more" data-cx-action="open-picker">' +
      esc(tr('cx.btn.connectAnother', 'Connect another wallet')) + '</button>';
    menu.innerHTML = html;
  }
  function openMenu() {
    var menu = $('cx-menu');
    if (!menu) return;
    renderMenu();
    if (window.innerWidth <= 570) {
      // Small screens: the connect button is not the rightmost header item,
      // so an anchored dropdown can overflow the left edge. Pin the menu to
      // the viewport, just below the header bar.
      var hdr = document.querySelector('.topbar');
      var top = (hdr ? hdr.getBoundingClientRect().bottom : 56) + 8;
      menu.style.top = top + 'px';
    } else {
      menu.style.top = '';
    }
    menu.hidden = false;
    menuOpen = true;
    renderHeader();
  }
  function closeMenu() {
    var menu = $('cx-menu');
    if (!menu) return;
    menu.hidden = true;
    menuOpen = false;
    renderHeader();
  }
  function toggleMenu() { if (menuOpen) closeMenu(); else openMenu(); }

  /* ---------------- wallet picker ---------------- */
  var EVM_KNOWN = [
    { name: 'MetaMask', rdns: 'io.metamask', url: 'https://metamask.io/download/' },
    { name: 'OKX Wallet', rdns: 'com.okex.wallet', url: 'https://www.okx.com/web3' },
    { name: 'Bitget Wallet', rdns: 'com.bitget.web3', url: 'https://web3.bitget.com/en/wallet' },
    { name: 'Trust Wallet', rdns: 'com.trustwallet.app', url: 'https://trustwallet.com/download' },
    { name: 'Phantom', rdns: 'app.phantom', url: 'https://phantom.app/download' }
  ];
  var SOL_KNOWN = [
    { name: 'Phantom', url: 'https://phantom.app/download' },
    { name: 'Solflare', url: 'https://solflare.com/' },
    { name: 'OKX Wallet', url: 'https://www.okx.com/web3' },
    { name: 'Bitget Wallet', url: 'https://web3.bitget.com/en/wallet' },
    { name: 'Trust Wallet', url: 'https://trustwallet.com/download' }
  ];
  var lastSolanaError = null; // {kind, message, entryId}
  function walletIcon(icon, name) {
    if (icon) return '<img class="cx-wicon" alt="" src="' + esc(icon) + '"/>';
    return '<span class="cx-wicon cx-wicon-fallback" aria-hidden="true">' + esc(String(name || '?').slice(0, 1)) + '</span>';
  }
  function pickerRow(opts) {
    return '<div class="cx-row' + (opts.disabled ? ' is-disabled' : '') + '">' +
      '<span class="cx-wmain">' + walletIcon(opts.icon, opts.name) +
      '<span class="cx-wmeta"><strong>' + esc(opts.name) + '</strong>' +
      (opts.sub ? '<small>' + esc(opts.sub) + '</small>' : '') + '</span></span>' +
      '<span class="cx-wside">' + (opts.tagsHtml || '') + (opts.actionHtml || '') + '</span></div>';
  }
  function tagChip(text, kind) {
    return '<span class="cx-tag' + (kind ? ' ' + kind : '') + '">' + esc(text) + '</span>';
  }
  function errorMessageHtml(err) {
    if (!err) return '';
    var msg;
    if (err.kind === 'rejected') msg = tr('cx.err.rejected', 'Cancelled in the wallet. Approve again to retry.');
    else if (err.kind === 'noAccounts') msg = tr('cx.err.noAccounts', 'The wallet returned no accounts.');
    else msg = tr('cx.err.generic', 'Connection failed: {message}', { message: err.message || '' });
    return '<div class="cx-error" role="alert"><span>' + esc(msg) + '</span>' +
      (err.entryId ? '<button type="button" class="cx-retry" data-cx-action="retry-solana" data-entry="' +
        esc(err.entryId) + '">' + esc(tr('cx.btn.retry', 'Retry')) + '</button>' : '') + '</div>';
  }
  function renderPicker() {
    var body = $('cx-picker-body');
    if (!body) return;
    var n = slots.native, s = slots.solana;
    var html = '';

    /* --- Native (pinned first) --- */
    html += '<div class="cx-sec"><h4 class="cx-sec-title">FORTYX Native</h4>';
    var nSub, nAction;
    if (n.status === 'connected') {
      nSub = shortAddr(n.address, 12, 6) + ' · ' + tr('cx.status.connected', 'Connected') + ' · ' + tr('cx.status.tradable', 'Can transact');
      nAction = '<button type="button" class="cx-act" data-cx-action="open-wallet">' + esc(tr('cx.btn.openWallet', 'Open wallet')) + '</button>';
    } else if (n.status === 'locked') {
      nSub = tr('cx.native.locked', 'Vault is locked');
      nAction = '<button type="button" class="cx-act" data-cx-action="open-wallet">' + esc(tr('cx.native.unlock', 'Unlock')) + '</button>';
    } else if (n.status === 'no-wallet') {
      nSub = tr('cx.native.noWallet', 'No wallet yet');
      nAction = '<button type="button" class="cx-act" data-cx-action="open-wallet">' + esc(tr('cx.native.create', 'Create wallet')) + '</button>';
    } else {
      nSub = tr('cx.native.desc', 'Built-in browser wallet');
      nAction = '<button type="button" class="cx-act" data-cx-action="open-wallet">' + esc(tr('cx.btn.openWallet', 'Open wallet')) + '</button>';
    }
    html += pickerRow({
      icon: null, name: 'FORTYX Native', sub: nSub,
      tagsHtml: (n.status === 'connected' ? algBadge(n.algorithm) : '<span class="am-badge">ML-DSA-65</span>'),
      actionHtml: nAction
    });
    html += '<p class="cx-sec-note">' + esc(tr('cx.native.desc', 'Built-in browser wallet (native FYX: transfers, faucet, staking)')) + '</p></div>';

    /* --- Solana --- */
    html += '<div class="cx-sec"><h4 class="cx-sec-title">Solana</h4>';
    var entries = allSolEntries();
    var lastSol = null;
    try { lastSol = localStorage.getItem(LS_LAST_SOL); } catch (e) {}
    entries.forEach(function (entry) {
      var isActive = s.entryId === entry.id && s.status === 'connected';
      var isConnecting = s.status === 'connecting' && s.entryId === entry.id;
      var tags = tagChip(tr('cx.tag.installed', 'Installed'), 'ok');
      if (lastSol === entry.name && !isActive) tags += tagChip(tr('cx.tag.lastUsed', 'Last used'));
      var action;
      if (isActive) {
        action = '<span class="cx-connected">' + esc(shortAddr(s.address, 6, 5)) + '</span>' +
          '<button type="button" class="cx-act ghost" data-cx-action="disconnect-solana">' + esc(tr('cx.btn.disconnect', 'Disconnect')) + '</button>';
      } else if (isConnecting) {
        action = '<span class="cx-connected">' + esc(tr('cx.status.connecting', 'Connecting…')) + '</span>';
      } else {
        action = '<button type="button" class="cx-act" data-cx-action="connect-solana" data-entry="' +
          esc(entry.id) + '">' + esc(tr('cx.btn.connectShort', 'Connect')) + '</button>';
      }
      html += pickerRow({ icon: entry.icon, name: entry.name, sub: 'Solana · Ed25519', tagsHtml: tags, actionHtml: action });
    });
    SOL_KNOWN.forEach(function (k) {
      var found = entries.some(function (e) { return e.name === k.name; });
      if (found) return;
      html += pickerRow({
        icon: null, name: k.name, sub: 'Solana', disabled: true,
        tagsHtml: tagChip(tr('cx.tag.notInstalled', 'Not installed')),
        actionHtml: '<a class="cx-act ghost" href="' + esc(k.url) + '" target="_blank" rel="noopener noreferrer">' +
          esc(tr('cx.btn.getWallet', 'Get')) + '</a>'
      });
    });
    if (s.lastError) html += errorMessageHtml({ kind: s.lastError.kind, message: s.lastError.message, entryId: s.entryId });
    html += '<p class="cx-sec-note">' + esc(tr('cx.reason.solConnectOnly', 'Solana supports connection and address display only. Bridge, transfers and swaps are not offered yet.')) + '</p></div>';

    /* --- EVM --- */
    html += '<div class="cx-sec"><h4 class="cx-sec-title">FORTYX EVM <small>chain 913702</small></h4>';
    var ev2 = slots.evm;
    var wcMod = evmModule();
    if (!wcMod || ev2.status === 'unavailable') {
      html += '<p class="cx-sec-warn">' + esc(tr('cx.evm.unavailable', 'EVM wallet connection is unavailable on this page.')) + '</p>';
    } else {
      // Read-only snapshot only: discover()/listWallets() would fire the
      // module's change listeners and re-enter this renderer.
      var wcState = {};
      try { wcState = wcMod.getState() || {}; } catch (err) { wcState = {}; }
      var wcWallets = wcState.wallets || [];
      var evmShown = {};
      wcWallets.forEach(function (w) {
        var isWc = w.type === 'walletconnect';
        if (!isWc) {
          if (w.rdns) evmShown[w.rdns] = true;
          if (w.name) evmShown['name:' + w.name] = true;
        }
        var isActive = wcState.activeUuid === w.uuid && !!ev2.address;
        var isConnecting = ev2.status === 'connecting' && wcState.activeUuid === w.uuid;
        var tags = isWc ? '' : tagChip(tr('cx.tag.installed', 'Installed'), 'ok');
        var action;
        if (isWc && !w.enabled) {
          tags += tagChip(tr('cx.status.unavailable', 'Unavailable'), 'warn');
          action = '<button type="button" class="cx-act" disabled>' + esc(tr('cx.btn.connectShort', 'Connect')) + '</button>';
        } else if (isActive) {
          action = '<span class="cx-connected">' + esc(shortAddr(ev2.address, 6, 5)) + '</span>' +
            '<button type="button" class="cx-act ghost" data-cx-action="disconnect-evm">' + esc(tr('cx.btn.disconnect', 'Disconnect')) + '</button>';
        } else if (isConnecting) {
          action = '<span class="cx-connected">' + esc(tr('cx.status.connecting', 'Connecting…')) + '</span>';
        } else {
          action = '<button type="button" class="cx-act" data-cx-action="connect-evm" data-entry="' +
            esc(w.uuid) + '">' + esc(tr('cx.btn.connectShort', 'Connect')) + '</button>';
        }
        html += pickerRow({
          icon: w.icon, name: w.name, sub: 'EVM · ECDSA',
          disabled: isWc && !w.enabled,
          tagsHtml: tags, actionHtml: action
        });
        if (isWc && !w.enabled && w.disabledReason) {
          html += '<p class="cx-sec-note">' + esc(w.disabledReason) + '</p>';
        }
      });
      if (ev2.status === 'wrong-network') {
        html += '<div class="cx-error" role="alert"><span>' + esc(tr('cx.evm.wrongNetwork', 'Connected, but on the wrong network. Switch to FORTYX EVM (chain 913702) to transact.')) + '</span>' +
          '<button type="button" class="cx-retry" data-cx-action="switch-evm">' + esc(tr('cx.btn.switchNetwork', 'Switch network')) + '</button></div>';
      }
      if (ev2.lastError) html += errorMessageHtml({ kind: ev2.lastError.kind, message: ev2.lastError.message });
      EVM_KNOWN.forEach(function (k) {
        if (evmShown[k.rdns] || evmShown['name:' + k.name]) return;
        html += pickerRow({
          icon: null, name: k.name, sub: 'EVM · ECDSA', disabled: true,
          tagsHtml: tagChip(tr('cx.tag.notInstalled', 'Not installed')),
          actionHtml: '<a class="cx-act ghost" href="' + esc(k.url) + '" target="_blank" rel="noopener noreferrer">' +
            esc(tr('cx.btn.getWallet', 'Get')) + '</a>'
        });
      });
      html += '<p class="cx-sec-note">' + esc(tr('cx.evm.desc', 'The FORTYX EVM RPC is public. Connecting can add the FORTYX EVM network (chain 913702) to your wallet; transfers are signed in the wallet and sent through the public RPC.')) + '</p>';
    }
    html += '</div>';

    html += '<p class="cx-foot-note">' + esc(tr('cx.note.noSignOnConnect', 'Connecting alone never signs or sends anything.')) + '</p>';
    body.innerHTML = html;
  }
  function openPicker() {
    var overlay = $('cx-picker');
    if (!overlay) return;
    closeMenu();
    syncNative();
    requestEvmProviders();
    // One-shot EVM discovery refresh; pickerOpen is still false here,
    // so the module's change notifications cannot re-enter renderPicker.
    try { if (evmModule()) evmModule().discover(); } catch (e) {}
    announceAppReady();
    renderPicker();
    overlay.hidden = false;
    pickerOpen = true;
    var closeBtn = $('cx-picker-close');
    if (closeBtn) closeBtn.focus();
  }
  function closePicker() {
    var overlay = $('cx-picker');
    if (!overlay) return;
    overlay.hidden = true;
    pickerOpen = false;
  }

  /* ---------------- global click routing for CONNECT controls ---------------- */
  document.addEventListener('click', function (e) {
    var copyBtn = e.target.closest ? e.target.closest('[data-cx-copy]') : null;
    if (copyBtn) {
      var addr = copyBtn.getAttribute('data-cx-copy');
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(addr).then(function () {
          copyBtn.textContent = tr('cx.btn.copied', 'Copied');
          setTimeout(function () { copyBtn.textContent = tr('cx.btn.copy', 'Copy'); }, 1600);
        }).catch(function () {});
      }
      return;
    }
    var act = e.target.closest ? e.target.closest('[data-cx-action]') : null;
    if (!act) return;
    var action = act.getAttribute('data-cx-action');
    if (action === 'open-wallet') { openWalletView(); }
    else if (action === 'open-picker') { closeMenu(); openPicker(); }
    else if (action === 'lock-native') { closeMenu(); lockNativeWallet(); }
    else if (action === 'disconnect-solana') { disconnectSolana(); }
    else if (action === 'connect-solana') {
      var entryId = act.getAttribute('data-entry');
      slots.solana.entryId = entryId;
      connectSolana(entryId).then(function () {
        // Keep the picker open so the connected state is visible; the
        // header button updates behind it.
      }).catch(function () { /* error is rendered in the picker */ });
    } else if (action === 'retry-solana') {
      var retryId = act.getAttribute('data-entry');
      if (retryId) connectSolana(retryId).catch(function () {});
    } else if (action === 'connect-evm') {
      var evmEntryId = act.getAttribute('data-entry');
      if (evmEntryId) connectEvm(evmEntryId).catch(function () { /* error is rendered in the picker */ });
    } else if (action === 'disconnect-evm') {
      disconnectEvm();
    } else if (action === 'switch-evm') {
      switchEvmNetwork().catch(function () { /* state + error render via the module subscription */ });
    }
  });

  /* ---------------- faucet view: claim to the connected EVM wallet ---------------- */
  function syncFaucetBlock() {
    var btn = $('fyx-evm-faucet-claim');
    if (!btn) return;
    var addrEl = $('fyx-evm-faucet-address');
    if (addrEl) addrEl.textContent = slots.evm.address || '—';
    btn.disabled = !slots.evm.address;
  }
  function claimEvmFaucet() {
    var out = $('fyx-evm-faucet-result');
    var addr = slots.evm.address;
    if (!addr) {
      if (out) out.textContent = tr('cx.faucet.notConnected', 'No EVM wallet is connected. Connect one first with the Connect Wallet button.');
      return;
    }
    if (out) out.textContent = tr('cx.faucet.claiming', 'Requesting…');
    fetch('/api/faucet/claim', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ evm_address: addr })
    }).then(function (r) {
      return r.json().then(function (j) { return { ok: r.ok, j: j }; });
    }).then(function (res) {
      if (!res.ok) throw new Error((res.j && res.j.error) || 'rejected');
      var wc = evmModule();
      var balP = wc ? wc.getBalance().catch(function () { return null; }) : Promise.resolve(null);
      return balP.then(function (hex) {
        var bal = '?';
        if (hex) {
          try { bal = BigInt(hex).toString(10); }
          catch (err) { bal = String(parseInt(hex, 16)); }
        }
        if (out) out.textContent = tr('cx.faucet.done', 'Claimed at height {height}: {hash}. EVM balance is now {balance} FYX (subledger base units).',
          { height: res.j.height, hash: res.j.tx_hash, balance: bal });
      });
    }).catch(function (err) {
      if (out) out.textContent = tr('cx.faucet.failed', 'Claim failed: {message}', { message: String((err && err.message) || err) });
    });
  }

  /* ---------------- auto-detection + single-detect shortcut ----------------
   * Detected EXTERNAL wallets only: every EVM provider the
   * FORTYXWalletConnect module discovered (EIP-6963 announcements, or
   * the legacy window.ethereum fallback), excluding the WalletConnect
   * pseudo-entry (a relay, not an installed wallet), plus every Solana
   * entry (Wallet Standard registrations and legacy injected
   * providers). FORTYX Native is never counted: it is not detected,
   * it is built in, and it stays pinned first in the picker. */
  function detectedExternalWallets() {
    var out = [];
    var wc = evmModule();
    if (wc) {
      var st = null;
      try { st = wc.getState(); } catch (e) { st = null; }
      var wallets = (st && st.wallets) || [];
      for (var i = 0; i < wallets.length; i++) {
        if (wallets[i].type === 'walletconnect') continue;
        out.push({ context: 'evm', id: wallets[i].uuid, name: wallets[i].name });
      }
    }
    var sol = allSolEntries();
    for (var j = 0; j < sol.length; j++) {
      out.push({ context: 'solana', id: sol[j].id, name: sol[j].name });
    }
    return out;
  }
  function refreshDetection() {
    requestEvmProviders();
    // One-shot EVM discovery refresh (same discipline as openPicker:
    // pickerOpen is false on this path, so the module's change
    // notifications cannot re-enter renderPicker).
    try { if (evmModule()) evmModule().discover(); } catch (e) {}
    announceAppReady();
  }
  /* Header Connect button behaviour:
   *   - something connected  -> account menu
   *   - exactly ONE external wallet detected -> straight into that
   *     wallet's connect flow (its own approval popup still appears;
   *     on failure the picker opens so the error is visible)
   *   - otherwise -> the picker (detected wallets listed first with
   *     the Installed badge; the rest, incl. WalletConnect, follows) */
  function activateConnect() {
    if (anyConnected()) { toggleMenu(); return; }
    refreshDetection();
    var det = detectedExternalWallets();
    if (det.length === 1) {
      var d = det[0];
      if (d.context === 'evm') {
        connectEvm(d.id).catch(function () { openPicker(); });
      } else {
        slots.solana.entryId = d.id;
        connectSolana(d.id).catch(function () { openPicker(); });
      }
      return;
    }
    openPicker();
  }

  /* ---------------- init ---------------- */
  function init() {
    var btn = $('wallet-open');
    if (btn) {
      btn.addEventListener('click', function (e) {
        e.preventDefault();
        e.stopPropagation();
        activateConnect();
      });
    }
    var closeBtn = $('cx-picker-close');
    if (closeBtn) closeBtn.addEventListener('click', closePicker);
    var overlay = $('cx-picker');
    if (overlay) {
      overlay.addEventListener('click', function (e) { if (e.target === overlay) closePicker(); });
    }
    document.addEventListener('click', function (e) {
      if (!menuOpen) return;
      var wrap = document.querySelector('.connect-wrap');
      if (wrap && !wrap.contains(e.target)) closeMenu();
    });
    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape') { closePicker(); closeMenu(); }
    });
    var toggle = $('sidebar-toggle');
    if (toggle) toggle.addEventListener('click', function () { closeMenu(); });
    var langSel = $('lang-select');
    if (langSel) langSel.addEventListener('change', function () {
      setTimeout(function () { changed(); }, 60);
    });
    syncNative();
    setupEvmModule();
    var evmClaimBtn = $('fyx-evm-faucet-claim');
    if (evmClaimBtn) evmClaimBtn.addEventListener('click', claimEvmFaucet);
    syncFaucetBlock();
    announceAppReady();
    requestEvmProviders();
    renderHeader();
    // Wallets may register slightly after load; retry the app-ready
    // announcement and the silent reconnect once more.
    setTimeout(function () { announceAppReady(); trySilentReconnect(); }, 600);
    setTimeout(function () { trySilentReconnect(); }, 1800);
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();

  root.FORTYXConnect = {
    getState: snapshot,
    subscribe: subscribe,
    openPicker: openPicker,
    closePicker: closePicker,
    activateConnect: activateConnect,
    detectedExternalWallets: detectedExternalWallets,
    connectSolana: connectSolana,
    disconnectSolana: disconnectSolana,
    connectEvm: connectEvm,
    disconnectEvm: disconnectEvm,
    switchEvmNetwork: switchEvmNetwork,
    slots: slots
  };
})();
