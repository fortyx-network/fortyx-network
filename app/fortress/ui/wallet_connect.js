/* FORTYX multi-wallet connection for the EVM subledger (chain 913702).
 *
 * Standalone module (no build step). Load AFTER nothing in particular:
 *   <script src="/assets/wallet_connect.js"></script>
 * Exposes: window.FORTYXWalletConnect
 *
 * What this is:
 *   - EIP-6963 discovery of ALL injected EVM wallets (MetaMask, Rabby,
 *     Coinbase Wallet, Brave, OKX, Trust, Phantom-EVM, ...) through ONE
 *     generic implementation. Wallet names/icons come from the wallets'
 *     own announcement metadata (info.name / info.icon / info.rdns);
 *     there are no per-wallet hacks.
 *   - Legacy window.ethereum fallback when no EIP-6963 wallet announces.
 *   - Network management for the FORTYX EVM subledger: detect the wrong
 *     network, wallet_switchEthereumChain, wallet_addEthereumChain.
 *   - Sending via eth_sendTransaction, personal_sign,
 *     eth_signTypedData_v4, eth_getBalance, with clean handling of user
 *     rejection (error 4001 -> status "rejected", never a crash).
 *   - Optional WalletConnect adapter slot (see registerWalletConnect):
 *     if the locally bundled wallet_connect_wc.js is loaded and a
 *     projectId is configured, a WalletConnect entry appears in the
 *     wallet list. Without a projectId it stays disabled with a label.
 *
 * What this is NOT (honesty contract for the UI):
 *   - Connected wallets are ECDSA wallets on the EVM side ONLY
 *     (chain 913702 subledger). They CANNOT sign native FYX transfers:
 *     native FYX uses ML-DSA-65 and the built-in FYX wallet
 *     (fyx_wallet_v13.js). state.canSignNativeFyx is always false and
 *     state.accountKind is always "evm-ecdsa" for connected wallets.
 *   - The FORTYX EVM RPC (fortress-evm-rpc) is a research devnet
 *     subledger. No real funds. The RPC went public on 2026-11-30
 *     (owner-approved) through the public gateway; the dashboard's
 *     FORTYXConnect module configures the public HTTPS RPC URL at
 *     runtime (configure({rpcUrl})), overriding the loopback default
 *     below, which remains for local development only.
 *
 * Chain parameters (source: Rust fortress-core EVM_CHAIN_ID and
 * the Rust fortress-evm-rpc service):
 *   chainId 913702 (0xdf126), RPC http://127.0.0.1:18745/ by default
 *   (local only; public pages always override with the public URL).
 *   Native currency FYX, 18 decimals (the subledger is wei-denominated:
 *   1 native FYX unit == 1 wei in the EVM subledger model).
 */
(function () {
  'use strict';
  var root = typeof window !== 'undefined' ? window
    : typeof globalThis !== 'undefined' ? globalThis : this;

  /* ---------------- single configuration point ---------------- */
  var CONFIG = {
    chainId: 913702,
    chainIdHex: '0xdf126',
    chainName: 'FORTYX EVM Subledger (Devnet 913702)',
    rpcUrl: 'http://127.0.0.1:18745/',
    nativeCurrency: { name: 'FORTYX', symbol: 'FYX', decimals: 18 },
    blockExplorerUrl: null, // the devnet has no public explorer; leave null
    walletConnectProjectId: 'd9a713b5a8f0bee406ee6970d8924f39', // owner-configured default (public client id, set 2026-11-17); override via configure(); empty = WC disabled
  };
  // Page-level override hook (set BEFORE this script loads, or call
  // FORTYXWalletConnect.configure({rpcUrl: ...})).
  if (root.FORTYX_EVM_RPC_URL) CONFIG.rpcUrl = String(root.FORTYX_EVM_RPC_URL);
  if (root.FORTYX_WALLETCONNECT_PROJECT_ID) {
    CONFIG.walletConnectProjectId = String(root.FORTYX_WALLETCONNECT_PROJECT_ID);
  }

  var I18N = root.FORTYX_I18N;
  function tr(key, fallback, params) {
    if (I18N && typeof I18N.t === 'function') return I18N.t(key, params);
    var s = String(fallback);
    if (params) for (var k in params) s = s.split('{' + k + '}').join(String(params[k]));
    return s;
  }
  var NATIVE_FYX_NOTE = tr('wc.note',
    'External wallets sign ECDSA transactions on the FORTYX EVM subledger ' +
    '(chain 913702) only. Native FYX transfers use ML-DSA-65 and require ' +
    'the built-in FYX wallet; a connected external wallet cannot sign them.');

  /* ---------------- tiny event helpers ---------------- */
  function onWindowEvent(name, fn) {
    if (root && typeof root.addEventListener === 'function') {
      root.addEventListener(name, fn);
    }
  }
  function dispatchWindowEvent(name) {
    try {
      if (root && typeof root.dispatchEvent === 'function' &&
          typeof CustomEvent === 'function') {
        root.dispatchEvent(new CustomEvent(name));
      }
    } catch (e) { /* discovery still works via already-announced events */ }
  }

  function isAddress(a) { return /^0x[0-9a-fA-F]{40}$/.test(String(a || '')); }
  function normChainId(id) {
    if (typeof id === 'number') return id;
    if (typeof id === 'string') {
      return id.indexOf('0x') === 0 ? parseInt(id, 16) : parseInt(id, 10);
    }
    return NaN;
  }
  function errKind(err) {
    var code = err && (err.code !== undefined ? err.code : null);
    if (code === 4001 || code === '4001') return 'rejected';
    if (code === 4902 || code === '4902') return 'chain-not-added';
    if (code === -32002 || code === '-32002') return 'request-pending';
    return 'error';
  }
  function makeError(kind, message, cause) {
    var e = new Error(message);
    e.kind = kind;
    if (cause && cause.code !== undefined) e.code = cause.code;
    e.cause = cause || null;
    return e;
  }

  /* ---------------- state store ---------------- */
  var state = {
    status: 'disconnected', // disconnected|connecting|connected|wrong-network|rejected|error
    wallets: [],             // [{uuid, name, icon, rdns, type}]
    activeUuid: null,
    account: null,           // checksummed-as-returned address string
    accountKind: null,       // 'evm-ecdsa' when connected
    scope: 'evm-subledger-913702',
    canSignNativeFyx: false,
    chainId: null,           // number, the wallet's current chain
    isFortyxChain: false,
    balanceWei: null,        // hex string as returned by eth_getBalance
    lastError: null,         // {kind, message} | null
    walletConnect: { available: false, enabled: false, reason: tr('wc.reason.noProjectId', 'no projectId configured') },
  };
  var listeners = [];
  function snapshot() {
    return JSON.parse(JSON.stringify(state));
  }
  function setState(patch) {
    for (var k in patch) state[k] = patch[k];
    var snap = snapshot();
    listeners.slice().forEach(function (fn) {
      try { fn(snap); } catch (e) { /* a broken UI listener must not break the connector */ }
    });
    try {
      if (root && typeof root.dispatchEvent === 'function' &&
          typeof CustomEvent === 'function') {
        root.dispatchEvent(new CustomEvent('fortyx-wallet-connect:change', { detail: snap }));
      }
    } catch (e) { /* non-browser host */ }
  }
  function subscribe(fn) {
    listeners.push(fn);
    return function () {
      listeners = listeners.filter(function (f) { return f !== fn; });
    };
  }

  /* ---------------- provider registry (EIP-6963) ---------------- */
  var providers = new Map(); // uuid -> {info, provider}
  var boundProviders = new Set(); // provider objects already event-bound

  function publicWallet(entry) {
    return {
      uuid: entry.info.uuid,
      name: entry.info.name || tr('wc.name.unknown', 'Unknown wallet'),
      icon: entry.info.icon || null,
      rdns: entry.info.rdns || null,
      type: entry.type,
    };
  }
  function refreshWalletList() {
    var list = [];
    providers.forEach(function (entry) { list.push(publicWallet(entry)); });
    // WalletConnect pseudo-entry is always listed so the UI can show its
    // state honestly (enabled only with adapter + projectId).
    list.push({
      uuid: 'walletconnect',
      name: 'WalletConnect',
      icon: null,
      rdns: 'com.walletconnect',
      type: 'walletconnect',
      enabled: state.walletConnect.enabled,
      disabledReason: state.walletConnect.enabled ? null : state.walletConnect.reason,
    });
    setState({ wallets: list });
  }

  function registerProvider(info, provider, type) {
    if (!info || !info.uuid || !provider ||
        typeof provider.request !== 'function') return;
    var isNew = !providers.has(info.uuid);
    providers.set(info.uuid, { info: info, provider: provider, type: type || 'injected' });
    if (isNew) refreshWalletList();
  }

  onWindowEvent('eip6963:announceProvider', function (event) {
    var detail = event && event.detail;
    if (detail && detail.info && detail.provider) {
      registerProvider(detail.info, detail.provider, 'injected');
    }
  });

  // Name a legacy (pre-EIP-6963) provider from its window.ethereum
  // flags; unknown flag sets stay a generic injected wallet.
  function legacyName(p) {
    if (!p) return 'Injected wallet (legacy)';
    if (p.isMetaMask) return 'MetaMask (legacy)';
    if (p.isOkxWallet || p.isOKExWallet) return 'OKX Wallet (legacy)';
    if (p.isTrust || p.isTrustWallet) return 'Trust Wallet (legacy)';
    if (p.isBitgetWallet || p.isBitKeep) return 'Bitget Wallet (legacy)';
    if (p.isCoinbaseWallet) return 'Coinbase Wallet (legacy)';
    if (p.isRabby) return 'Rabby (legacy)';
    if (p.isPhantom) return 'Phantom (legacy)';
    return 'Injected wallet (legacy)';
  }

  function legacyFallback() {
    var eth = root && root.ethereum;
    if (!eth || typeof eth.request !== 'function') return;
    if (Array.isArray(eth.providers) && eth.providers.length) {
      eth.providers.forEach(function (p, i) {
        registerProvider({
          uuid: 'legacy-' + i, name: legacyName(p),
          icon: null, rdns: null,
        }, p, 'legacy');
      });
    } else {
      registerProvider({
        uuid: 'legacy-window-ethereum',
        name: legacyName(eth),
        icon: null, rdns: null,
      }, eth, 'legacy');
    }
  }

  /* Ask wallets to announce themselves (EIP-6963), then fall back. */
  function discover() {
    dispatchWindowEvent('eip6963:requestProvider');
    if (providers.size === 0) legacyFallback();
    refreshWalletList();
    return snapshot().wallets;
  }

  /* ---------------- WalletConnect adapter slot ---------------- */
  var wcFactory = null; // function(config) -> Promise<{info, provider}>
  function registerWalletConnect(factory) {
    if (typeof factory !== 'function') return false;
    wcFactory = factory;
    state.walletConnect.available = true;
    updateWalletConnectEnabled();
    return true;
  }
  function updateWalletConnectEnabled() {
    var hasId = !!CONFIG.walletConnectProjectId;
    state.walletConnect.enabled = !!(wcFactory && hasId);
    state.walletConnect.reason = state.walletConnect.enabled ? null
      : !wcFactory ? tr('wc.reason.bundleNotLoaded', 'WalletConnect bundle (wallet_connect_wc.js) not loaded')
      : tr('wc.reason.noProjectId', 'no projectId configured');
    refreshWalletList();
  }
  // If the optional locally-bundled WC script loaded before/after us, it
  // registers itself at window.FORTYXWalletConnectProviderFactory.
  if (typeof root.FORTYXWalletConnectProviderFactory === 'function') {
    registerWalletConnect(root.FORTYXWalletConnectProviderFactory);
  }

  /* ---------------- active provider plumbing ---------------- */
  function activeEntry() {
    return state.activeUuid ? providers.get(state.activeUuid) || null : null;
  }
  function activeProvider() {
    var e = activeEntry();
    return e ? e.provider : null;
  }
  function requireProvider() {
    var p = activeProvider();
    if (!p) throw makeError('error', tr('wc.err.noWalletConnected', 'No wallet connected'));
    return p;
  }

  function bindProviderEvents(entry) {
    var p = entry.provider;
    if (!p || typeof p.on !== 'function' || boundProviders.has(p)) return;
    boundProviders.add(p);
    p.on('accountsChanged', function (accounts) {
      if (!activeEntry() || activeEntry().provider !== p) return;
      if (!Array.isArray(accounts) || accounts.length === 0) {
        setState({ status: 'disconnected', account: null, accountKind: null, balanceWei: null });
        return;
      }
      setState({ account: String(accounts[0]) });
      refreshBalance().catch(function () {});
    });
    p.on('chainChanged', function (chainId) {
      if (!activeEntry() || activeEntry().provider !== p) return;
      var n = normChainId(chainId);
      setState({
        chainId: isNaN(n) ? null : n,
        isFortyxChain: n === CONFIG.chainId,
        status: state.account
          ? (n === CONFIG.chainId ? 'connected' : 'wrong-network')
          : state.status,
      });
    });
    p.on('disconnect', function () {
      if (!activeEntry() || activeEntry().provider !== p) return;
      setState({ status: 'disconnected', account: null, accountKind: null, balanceWei: null });
    });
  }

  // Public dashboard pages must never register a loopback RPC in MetaMask.
  // 127.0.0.1 on an iPhone means the iPhone itself, not the FORTYX VPS.
  function validatedRpcUrl() {
    var u;
    try { u = new URL(String(CONFIG.rpcUrl || '')); }
    catch (e) { throw makeError('rpc-not-configured', 'FORTYXのRPC URLが未設定です。公開HTTPS RPCを設定してください。'); }
    var pageHost = root.location && root.location.hostname || '';
    var loopback = function (h) { return h === 'localhost' || h === '127.0.0.1' || h === '[::1]' || h === '::1'; };
    var localPage = loopback(pageHost);
    var localRpc = loopback(u.hostname);
    if (u.username || u.password || u.hash || !u.hostname ||
        (u.protocol !== 'https:' && !(u.protocol === 'http:' && localPage && localRpc)) ||
        (localRpc && !localPage)) {
      throw makeError('rpc-not-configured',
        'この画面から使えるHTTPS RPC URLを設定してください。127.0.0.1 はiPhoneからVPSへ接続できません。');
    }
    return u.href;
  }

  function chainParams() {
    return {
      chainId: CONFIG.chainIdHex,
      chainName: CONFIG.chainName,
      rpcUrls: [validatedRpcUrl()],
      nativeCurrency: {
        name: CONFIG.nativeCurrency.name,
        symbol: CONFIG.nativeCurrency.symbol,
        decimals: CONFIG.nativeCurrency.decimals,
      },
      blockExplorerUrls: CONFIG.blockExplorerUrl ? [CONFIG.blockExplorerUrl] : [],
    };
  }

  /* Switch the active wallet to FORTYX; add the chain when unknown. */
  function ensureFortyxNetwork() {
    var p = requireProvider();
    try { validatedRpcUrl(); }
    catch (e) { return Promise.reject(e); }
    return p.request({
      method: 'wallet_switchEthereumChain',
      params: [{ chainId: CONFIG.chainIdHex }],
    }).then(function () {
      return p.request({ method: 'eth_chainId' });
    }).then(function (id) {
      var n = normChainId(id);
      setState({ chainId: isNaN(n) ? null : n, isFortyxChain: n === CONFIG.chainId,
                 status: n === CONFIG.chainId ? 'connected' : 'wrong-network' });
      return n === CONFIG.chainId;
    }).catch(function (err) {
      var kind = errKind(err);
      if (kind === 'chain-not-added') {
        return p.request({ method: 'wallet_addEthereumChain', params: [chainParams()] })
          .then(function () { return p.request({ method: 'eth_chainId' }); })
          .then(function (id) {
            var n = normChainId(id);
            setState({ chainId: isNaN(n) ? null : n, isFortyxChain: n === CONFIG.chainId,
                       status: n === CONFIG.chainId ? 'connected' : 'wrong-network' });
            return n === CONFIG.chainId;
          });
      }
      if (kind === 'rejected') {
        setState({ status: 'wrong-network', lastError: { kind: kind, message: String(err && err.message || err) } });
      }
      throw makeError(kind, tr('wc.err.networkSwitch', 'Network switch failed: {message}', {message: (err && err.message || err)}), err);
    });
  }

  function refreshBalance() {
    var p = activeProvider();
    if (!p || !state.account) return Promise.resolve(null);
    return p.request({ method: 'eth_getBalance', params: [state.account, 'latest'] })
      .then(function (hex) {
        setState({ balanceWei: hex });
        return hex;
      });
  }

  /* ---------------- public API ---------------- */
  function connect(uuid) {
    discover();
    var entry = null;
    if (uuid === 'walletconnect') {
      return connectWalletConnect();
    }
    if (uuid) entry = providers.get(uuid) || null;
    if (!entry) {
      // First announced injected wallet, else first registered.
      providers.forEach(function (e) { if (!entry && e.type !== 'walletconnect') entry = e; });
    }
    if (!entry) {
      var msg = tr('wc.err.noWalletFound', 'No EVM wallet found in this browser. Install a wallet extension (e.g. MetaMask, Rabby, Coinbase Wallet) or enable WalletConnect.');
      setState({ status: 'error', lastError: { kind: 'error', message: msg } });
      return Promise.reject(makeError('error', msg));
    }
    setState({ status: 'connecting', lastError: null });
    bindProviderEvents(entry);
    return entry.provider.request({ method: 'eth_requestAccounts' })
      .then(function (accounts) {
        if (!Array.isArray(accounts) || !isAddress(accounts[0])) {
          throw makeError('error', tr('wc.err.noUsableAccount', 'Wallet returned no usable account'));
        }
        setState({ activeUuid: entry.info.uuid, account: String(accounts[0]),
                   accountKind: 'evm-ecdsa' });
        return entry.provider.request({ method: 'eth_chainId' });
      })
      .then(function (id) {
        var n = normChainId(id);
        var ok = n === CONFIG.chainId;
        setState({ chainId: isNaN(n) ? null : n, isFortyxChain: ok,
                   status: ok ? 'connected' : 'wrong-network' });
        return refreshBalance().catch(function () { return null; });
      })
      .then(function () { return snapshot(); })
      .catch(function (err) {
        var kind = errKind(err);
        setState({ status: kind === 'rejected' ? 'rejected' : 'error',
                   lastError: { kind: kind, message: String(err && err.message || err) } });
        throw (err && err.kind) ? err : makeError(kind, String(err && err.message || err), err);
      });
  }

  function connectWalletConnect() {
    // WalletConnect also needs a reachable RPC endpoint (not localhost).
    try { validatedRpcUrl(); }
    catch (e) { return Promise.reject(e); }
    if (!wcFactory) {
      var m1 = tr('wc.err.wcBundleMissing', 'WalletConnect bundle is not loaded (wallet_connect_wc.js missing).');
      setState({ status: 'error', lastError: { kind: 'error', message: m1 } });
      return Promise.reject(makeError('error', m1));
    }
    if (!CONFIG.walletConnectProjectId) {
      var m2 = tr('wc.err.wcDisabled', 'WalletConnect is disabled: no projectId configured. The site owner must obtain a free projectId at cloud.walletconnect.com and set FORTYX_WALLETCONNECT_PROJECT_ID.');
      setState({ status: 'error', lastError: { kind: 'error', message: m2 } });
      return Promise.reject(makeError('error', m2));
    }
    setState({ status: 'connecting', lastError: null });
    return Promise.resolve()
      .then(function () {
        return wcFactory({
          projectId: CONFIG.walletConnectProjectId,
          chains: [CONFIG.chainId],
          rpcUrl: CONFIG.rpcUrl,
          chainParams: chainParams(),
        });
      })
      .then(function (res) {
        if (!res || !res.provider || typeof res.provider.request !== 'function') {
          throw makeError('error', tr('wc.err.wcNoProvider', 'WalletConnect adapter returned no EIP-1193 provider'));
        }
        var info = res.info || { uuid: 'walletconnect-session', name: 'WalletConnect', icon: null, rdns: 'com.walletconnect' };
        providers.set(info.uuid, { info: info, provider: res.provider, type: 'walletconnect' });
        refreshWalletList();
        return connect(info.uuid);
      })
      .catch(function (err) {
        var kind = errKind(err);
        setState({ status: kind === 'rejected' ? 'rejected' : 'error',
                   lastError: { kind: kind, message: String(err && err.message || err) } });
        throw (err && err.kind) ? err : makeError(kind, String(err && err.message || err), err);
      });
  }

  function disconnect() {
    var p = activeProvider();
    var entry = activeEntry();
    var done = function () {
      setState({ status: 'disconnected', activeUuid: null, account: null,
                 accountKind: null, balanceWei: null, lastError: null });
      return snapshot();
    };
    // EIP-1193 has no standard disconnect; WalletConnect providers expose
    // disconnect(). Injected wallets simply drop our session state.
    if (p && entry && entry.type === 'walletconnect' && typeof p.disconnect === 'function') {
      return Promise.resolve().then(function () { return p.disconnect(); }).then(done, done);
    }
    return Promise.resolve(done());
  }

  function getAccount() {
    return state.account ? {
      address: state.account,
      kind: state.accountKind,           // always 'evm-ecdsa'
      scope: state.scope,                 // 'evm-subledger-913702'
      canSignNativeFyx: false,            // ML-DSA native FYX needs the built-in wallet
      chainId: state.chainId,
      isFortyxChain: state.isFortyxChain,
      walletUuid: state.activeUuid,
    } : null;
  }

  /* eth_sendTransaction through the connected wallet. The FORTYX EVM RPC
   * accepts simple value transfers (and, in revm-exec mode, contract
   * creations/calls) as signed EIP-1559 transactions; the wallet signs
   * and broadcasts to the RPC URL configured for this chain. */
  function sendTransaction(tx) {
    var p;
    try { p = requireProvider(); } catch (e) { return Promise.reject(e); }
    if (!state.account) return Promise.reject(makeError('error', tr('wc.err.noAccountConnected', 'No account connected')));
    tx = tx || {};
    if (tx.to !== null && tx.to !== undefined && !isAddress(tx.to)) {
      return Promise.reject(makeError('error', tr('wc.err.invalidTo', 'Invalid "to" address (omit "to" only for contract creation)')));
    }
    var params = {
      from: state.account,
      to: tx.to === undefined ? null : tx.to,
      value: tx.value || '0x0',
      data: tx.data || '0x',
    };
    if (tx.gas) params.gas = tx.gas;
    var go = function () {
      return p.request({ method: 'eth_sendTransaction', params: [params] });
    };
    var chain = state.isFortyxChain ? Promise.resolve(true)
      : ensureFortyxNetwork();
    return chain.then(go).then(function (hash) {
      refreshBalance().catch(function () {});
      return hash;
    }).catch(function (err) {
      var kind = errKind(err);
      if (kind === 'rejected') {
        // Clean rejected state: still connected, no stuck "sending" flag.
        setState({ status: state.isFortyxChain ? 'connected' : 'wrong-network',
                   lastError: { kind: kind, message: tr('wc.err.userRejectedTx', 'User rejected the transaction in the wallet') } });
      } else {
        setState({ lastError: { kind: kind, message: String(err && err.message || err) } });
      }
      throw (err && err.kind) ? err : makeError(kind, String(err && err.message || err), err);
    });
  }

  function personalSign(message) {
    var p;
    try { p = requireProvider(); } catch (e) { return Promise.reject(e); }
    if (!state.account) return Promise.reject(makeError('error', tr('wc.err.noAccountConnected', 'No account connected')));
    var hexMsg = typeof message === 'string' && message.indexOf('0x') === 0
      ? message
      : '0x' + Array.prototype.map.call(new TextEncoder().encode(String(message)),
          function (b) { return b.toString(16).padStart(2, '0'); }).join('');
    return p.request({ method: 'personal_sign', params: [hexMsg, state.account] })
      .catch(function (err) {
        var kind = errKind(err);
        if (kind === 'rejected') {
          setState({ lastError: { kind: kind, message: tr('wc.err.userRejectedSig', 'User rejected the signature request') } });
        }
        throw makeError(kind, String(err && err.message || err), err);
      });
  }

  function signTypedData(typedData) {
    var p;
    try { p = requireProvider(); } catch (e) { return Promise.reject(e); }
    if (!state.account) return Promise.reject(makeError('error', tr('wc.err.noAccountConnected', 'No account connected')));
    var payload = typeof typedData === 'string' ? typedData : JSON.stringify(typedData);
    return p.request({ method: 'eth_signTypedData_v4', params: [state.account, payload] })
      .catch(function (err) {
        var kind = errKind(err);
        if (kind === 'rejected') {
          setState({ lastError: { kind: kind, message: tr('wc.err.userRejectedSig', 'User rejected the signature request') } });
        }
        throw makeError(kind, String(err && err.message || err), err);
      });
  }

  function configure(patch) {
    if (!patch) return Object.assign({}, CONFIG);
    if (patch.rpcUrl !== undefined) {
      var previousRpcUrl = CONFIG.rpcUrl;
      CONFIG.rpcUrl = String(patch.rpcUrl);
      try { validatedRpcUrl(); }
      catch (e) { CONFIG.rpcUrl = previousRpcUrl; throw e; }
    }
    ['chainId', 'chainIdHex', 'chainName', 'rpcUrl', 'blockExplorerUrl',
     'walletConnectProjectId'].forEach(function (k) {
      if (patch[k] !== undefined) CONFIG[k] = patch[k];
    });
    if (patch.nativeCurrency) {
      CONFIG.nativeCurrency = Object.assign({}, CONFIG.nativeCurrency, patch.nativeCurrency);
    }
    if (typeof CONFIG.chainId === 'number') {
      CONFIG.chainIdHex = '0x' + CONFIG.chainId.toString(16);
    }
    updateWalletConnectEnabled();
    return Object.assign({}, CONFIG);
  }

  var api = {
    CONFIG: CONFIG,
    NATIVE_FYX_NOTE: NATIVE_FYX_NOTE,
    configure: configure,
    validatedRpcUrl: validatedRpcUrl,
    discover: discover,
    listWallets: function () { discover(); return snapshot().wallets; },
    connect: connect,
    disconnect: disconnect,
    getAccount: getAccount,
    getState: snapshot,
    subscribe: subscribe,
    ensureFortyxNetwork: ensureFortyxNetwork,
    sendTransaction: sendTransaction,
    personalSign: personalSign,
    signTypedData: signTypedData,
    getBalance: refreshBalance,
    registerWalletConnect: registerWalletConnect,
    // Event subscription conveniences (also available via subscribe()).
    onAccountsChanged: function (fn) {
      return subscribe(function (s) { fn(s.account ? [s.account] : []); });
    },
    onChainChanged: function (fn) {
      return subscribe(function (s) { fn(s.chainId === null ? null : '0x' + s.chainId.toString(16)); });
    },
  };

  root.FORTYXWalletConnect = api;
  // Initial discovery pass (announcements may already have fired; the
  // request event also triggers late announcers).
  discover();
})();
