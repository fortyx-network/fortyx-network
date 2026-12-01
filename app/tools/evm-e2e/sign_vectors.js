// Offline-signed EVM tx vectors for the v1.8.0 Python<->Rust differential.
// Test-only deterministic key (public, NOT a secret): keccak256("FORTYX/V180/TEST/KEY/1").
const { ethers } = require('ethers');
const fs = require('fs');
const art = JSON.parse(fs.readFileSync(__dirname + '/contracts/FortyxStore.json'));
const pk = ethers.keccak256(ethers.toUtf8Bytes('FORTYX/V180/TEST/KEY/1'));
const w = new ethers.Wallet(pk);
const iface = new ethers.Interface(art.abi);
const chainId = 913702n;
const contract = ethers.getCreateAddress({ from: w.address, nonce: 0 });
const t2 = (o) => ({ type: 2, chainId, maxFeePerGas: 2n, maxPriorityFeePerGas: 1n, value: 0n, data: '0x', ...o });
(async () => {
  const deployData = art.bytecode + iface.encodeDeploy([5]).slice(2);
  const txs = [
    ['evm_raw_contract', t2({ nonce: 0, gasLimit: 250000n, data: deployData })],
    ['evm_raw_contract', t2({ nonce: 1, gasLimit: 100000n, to: contract, data: iface.encodeFunctionData('set', [42]) })],
    ['evm_raw_contract', t2({ nonce: 2, gasLimit: 100000n, to: contract, data: iface.encodeFunctionData('fail', []) })],
    ['evm_raw_contract', t2({ nonce: 3, gasLimit: 23000n, to: contract, data: iface.encodeFunctionData('set', [99]) })],
    ['evm_raw_transfer', t2({ nonce: 4, gasLimit: 21000n, to: '0x000000000000000000000000000000000000beef', value: 1234n })],
    ['evm_raw_contract', { type: 0, chainId, nonce: 5, gasPrice: 2n, gasLimit: 100000n, to: contract, value: 0n, data: iface.encodeFunctionData('set', [7]) }],
    ['evm_raw_contract', t2({ nonce: 6, gasLimit: 100000n, to: contract, data: iface.encodeFunctionData('context', []) })],
  ];
  const out = { address: w.address.toLowerCase(), contract: contract.toLowerCase(), txs: [] };
  for (const [kind, tx] of txs) {
    const raw = await w.signTransaction(tx);
    out.txs.push({ kind, raw, hash: ethers.keccak256(raw) });
  }
  // invalid: evm_raw_transfer into a contract (whole block must be rejected)
  out.bad_transfer_to_contract = await w.signTransaction(t2({ nonce: 7, gasLimit: 21000n, to: contract, value: 1n }));
  fs.writeFileSync((process.env.OUT || __dirname + '/vectors_v180.json'), JSON.stringify(out, null, 1));
  console.log(out.address, out.contract, out.txs.length);
})();
