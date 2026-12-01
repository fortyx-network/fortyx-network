// MetaMask-equivalent end-to-end check against fortress-evm-rpc (v1.8.0).
// Performs the JSON-RPC calls MetaMask makes when adding a network and
// sending/reading contract transactions, using ethers v6 as the wallet.
// Test-only deterministic key (public, NOT a secret): keccak256("FORTYX/V180/TEST/KEY/1").
const { ethers } = require('ethers');
const fs = require('fs');
const RPC = process.env.RPC_URL || 'http://127.0.0.1:47945';
const art = JSON.parse(fs.readFileSync(__dirname + '/contracts/FortyxStore.json'));
const out = { rpc: RPC, started_jst: new Date().toLocaleString('ja-JP', { timeZone: 'Asia/Tokyo' }), steps: [] };
const step = (name, data) => { out.steps.push({ name, ...data }); console.log(name, JSON.stringify(data)); };
async function raw(method, params = []) {
  const r = await fetch(RPC, { method: 'POST', headers: { 'content-type': 'application/json', origin: 'chrome-extension://nkbihfbeogaeaoehlefnkodbefgpgknn' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) });
  const cors = r.headers.get('access-control-allow-origin');
  const j = await r.json();
  if (j.error) throw Object.assign(new Error(j.error.message), { rpc: j.error });
  return { result: j.result, cors };
}
(async () => {
  // 1. "Add network" (wallet_addEthereumChain) parameters + MetaMask's checks.
  const addChain = { chainId: '0xdf126', chainName: 'FORTYX EVM v1.8.0 local testnet',
    nativeCurrency: { name: 'FYX', symbol: 'FYX', decimals: 18 }, rpcUrls: [RPC] };
  const cid = await raw('eth_chainId');
  const nv = await raw('net_version');
  const cv = await raw('web3_clientVersion');
  const latest = await raw('eth_getBlockByNumber', ['latest', false]);
  const fh = await raw('eth_feeHistory', ['0x5', 'latest', [10, 50]]);
  const gp = await raw('eth_gasPrice');
  const mp = await raw('eth_maxPriorityFeePerGas');
  step('add_network', { params: addChain, eth_chainId: cid.result, chainId_matches: cid.result === addChain.chainId,
    net_version: nv.result, web3_clientVersion: cv.result, cors: cid.cors,
    latest_block: latest.result.number, baseFeePerGas: latest.result.baseFeePerGas,
    gasPrice: gp.result, maxPriorityFeePerGas: mp.result, feeHistory_baseFee: fh.result.baseFeePerGas });
  // batch support
  const br = await fetch(RPC, { method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify([{ jsonrpc: '2.0', id: 1, method: 'eth_chainId' }, { jsonrpc: '2.0', id: 2, method: 'eth_blockNumber' }, { jsonrpc: '2.0', id: 3, method: 'eth_syncing' }, { jsonrpc: '2.0', id: 4, method: 'eth_accounts' }]) });
  step('batch', { response: await br.json() });

  const provider = new ethers.JsonRpcProvider(RPC, { chainId: 913702, name: 'fortyx-evm' }, { staticNetwork: true, pollingInterval: 500 });
  const wallet = new ethers.Wallet(ethers.keccak256(ethers.toUtf8Bytes('FORTYX/V180/TEST/KEY/1')), provider);
  const bal0 = await provider.getBalance(wallet.address);
  const fee = await provider.getFeeData();
  step('account', { address: wallet.address, balance: bal0.toString(), nonce: await provider.getTransactionCount(wallet.address, 'pending'),
    feeData: { gasPrice: fee.gasPrice?.toString(), maxFeePerGas: fee.maxFeePerGas?.toString(), maxPriorityFeePerGas: fee.maxPriorityFeePerGas?.toString() } });

  // 2. Deploy FortyxStore(5)
  const factory = new ethers.ContractFactory(art.abi, art.bytecode, wallet);
  const t0 = Date.now();
  const c = await factory.deploy(5);
  const dtx = c.deploymentTransaction();
  const drc = await dtx.wait();
  const addr = await c.getAddress();
  const code = await provider.getCode(addr);
  step('deploy', { tx_hash: dtx.hash, contract_address: addr, receipt_contractAddress: drc.contractAddress, status: drc.status,
    block: drc.blockNumber, gasUsed: drc.gasUsed.toString(), effectiveGasPrice: drc.gasPrice.toString(),
    runtime_code_matches: code.toLowerCase() === art.deployedBytecode.toLowerCase(), ms: Date.now() - t0 });

  // 3. Read
  const v1 = await c.get();
  const s0 = await provider.getStorage(addr, 0);
  step('read_initial', { get: v1.toString(), storage_slot0: s0 });

  // 4. Write set(42) and read back
  const est = await c.set.estimateGas(42);
  const t1 = Date.now();
  const stx = await c.set(42);
  const src = await stx.wait();
  const v2 = await c.get();
  const ev = await c.queryFilter(c.filters.ValueChanged(), drc.blockNumber, 'latest');
  const logs = await provider.getLogs({ address: addr, fromBlock: drc.blockNumber, toBlock: 'latest' });
  step('write_set_42', { estimateGas: est.toString(), tx_hash: stx.hash, status: src.status, block: src.blockNumber,
    gasUsed: src.gasUsed.toString(), get_after: v2.toString(), storage_slot0: await provider.getStorage(addr, 0),
    events: ev.map(e => ({ args: e.args.map(String), block: e.blockNumber, tx: e.transactionHash })), getLogs_count: logs.length, ms: Date.now() - t1 });

  // 5. Revert path: estimateGas must report the revert (MetaMask shows it before sending)
  let revert;
  try { await c.fail.estimateGas(); revert = { ok: false }; } catch (e) { revert = { rejected: true, code: e.code, reason: e.reason ?? null, shortMessage: e.shortMessage }; }
  step('revert_estimate', revert);
  // 5b. Revert path mined: send with explicit gas -> status 0 receipt
  const ftx = await wallet.sendTransaction({ to: addr, data: c.interface.encodeFunctionData('fail', []), gasLimit: 60000 });
  let frc;
  try { frc = await ftx.wait(); } catch (e) { frc = e.receipt; }
  step('revert_mined', { tx_hash: ftx.hash, status: frc.status, gasUsed: frc.gasUsed.toString(), get_still: (await c.get()).toString() });

  // 6. Block context visible to contracts
  const ctx = await c.context();
  step('context', { number: ctx[0].toString(), timestamp: ctx[1].toString(), chainid: ctx[2].toString(), basefee: ctx[3].toString(),
    coinbase: ctx[4], prevrandao: ctx[5].toString(16), gaslimit: ctx[6].toString() });

  // 7. Plain value transfer (routed to the existing evm_raw_transfer path)
  const to = ethers.getAddress('0x00000000000000000000000000000000000f0517');
  const ttx = await wallet.sendTransaction({ to, value: 1234n });
  const trc = await ttx.wait();
  const got = await provider.getTransaction(ttx.hash);
  step('plain_transfer', { tx_hash: ttx.hash, status: trc.status, gasUsed: trc.gasUsed.toString(), recipient_balance: (await provider.getBalance(to)).toString(),
    tx_type: got.type, tx_block: got.blockNumber });

  // 8. Block / tx lookups as MetaMask's activity view does
  const blk = await provider.getBlock(src.blockNumber);
  const byHash = await raw('eth_getBlockByHash', [blk.hash, true]);
  step('lookups', { block: blk.number, block_hash: blk.hash, baseFeePerGas: blk.baseFeePerGas.toString(), txs_in_block: blk.transactions,
    byHash_full_tx_count: byHash.result.transactions.length, receiptsRoot: byHash.result.receiptsRoot, stateRoot: byHash.result.stateRoot });
  const bal1 = await provider.getBalance(wallet.address);
  step('final', { balance_before: bal0.toString(), balance_after: bal1.toString(), spent: (bal0 - bal1).toString(),
    head: await provider.getBlockNumber(), status: (await raw('fortyx_status')).result });
  out.finished_jst = new Date().toLocaleString('ja-JP', { timeZone: 'Asia/Tokyo' });
  fs.writeFileSync(process.env.OUT || (__dirname + '/e2e_result.json'), JSON.stringify(out, null, 1));
  console.log('E2E OK');
})().catch(e => { console.error('E2E FAILED', e); out.error = String(e); fs.writeFileSync(__dirname + '/e2e_result.json', JSON.stringify(out, null, 1)); process.exit(1); });
