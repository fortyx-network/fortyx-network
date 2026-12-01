// plain EIP-1559 transfers for the flag-off corpus (legacy evm_raw_transfer path)
const { ethers } = require('ethers');
const w = new ethers.Wallet(ethers.keccak256(ethers.toUtf8Bytes('FORTYX/V180/TEST/KEY/2')));
(async () => {
  const out = { address: w.address.toLowerCase(), txs: [] };
  for (let n = 0; n < 4; n++) {
    out.txs.push(await w.signTransaction({ type: 2, chainId: 913702n, nonce: n, maxFeePerGas: 3n, maxPriorityFeePerGas: 1n,
      gasLimit: 21000n, to: '0x00000000000000000000000000000000000c0de' + n, value: 100n + BigInt(n) }));
  }
  console.log(JSON.stringify(out));
})();
