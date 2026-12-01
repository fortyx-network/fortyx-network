/* WalletConnect adapter entry for FORTYX wallet_connect.js.
 *
 * Bundled LOCALLY (no CDN) into fortress/ui/wallet_connect_wc.js by
 * scripts/build_wallet_connect_wc.sh using the official
 * @walletconnect/ethereum-provider package.
 *
 * The bundle only DEFINES a factory and registers it with
 * FORTYXWalletConnect (when loaded). It connects nothing by itself:
 * the factory runs only when the user picks "WalletConnect" in the UI
 * AND a projectId has been configured (see wallet_connect.js CONFIG).
 * Without a projectId the WalletConnect entry stays disabled with a
 * label — this file being present does not enable anything.
 */
import { EthereumProvider } from '@walletconnect/ethereum-provider';

async function fortyxWalletConnectFactory(cfg) {
  const rpcMap = {};
  rpcMap[String(cfg.chains[0])] = cfg.rpcUrl;
  const provider = await EthereumProvider.init({
    projectId: cfg.projectId,
    chains: cfg.chains,
    rpcMap: rpcMap,
    showQrModal: true,
    metadata: {
      name: 'FORTYX',
      description: 'FORTYX EVM subledger (research devnet, chain 913702)',
      url: typeof location !== 'undefined' ? location.origin : 'http://127.0.0.1',
      icons: [],
    },
  });
  // Opens the WalletConnect modal and waits for the user to approve a
  // session in their mobile wallet. Rejection propagates as an error
  // the connector normalizes (never a stuck UI state).
  await provider.enable();
  return {
    info: {
      uuid: 'walletconnect-session',
      name: 'WalletConnect',
      icon: null,
      rdns: 'com.walletconnect',
    },
    provider: provider,
  };
}

window.FORTYXWalletConnectProviderFactory = fortyxWalletConnectFactory;
if (window.FORTYXWalletConnect &&
    typeof window.FORTYXWalletConnect.registerWalletConnect === 'function') {
  window.FORTYXWalletConnect.registerWalletConnect(fortyxWalletConnectFactory);
}
