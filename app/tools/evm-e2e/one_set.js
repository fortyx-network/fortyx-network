const { ethers } = require('ethers');
const fs = require('fs');
const art = JSON.parse(fs.readFileSync(__dirname + '/contracts/FortyxStore.json'));
(async () => {
  const p = new ethers.JsonRpcProvider(process.env.RPC_URL || 'http://127.0.0.1:47945', { chainId: 913702, name: 'fortyx-evm' }, { staticNetwork: true, pollingInterval: 500 });
  const w = new ethers.Wallet(ethers.keccak256(ethers.toUtf8Bytes('FORTYX/V180/TEST/KEY/1')), p);
  const c = new ethers.Contract(process.argv[2], art.abi, w);
  const tx = await c.set(BigInt(process.argv[3]));
  const r = await tx.wait(1, 60000);
  console.log(JSON.stringify({ tx: tx.hash, status: r.status, block: r.blockNumber, get: (await c.get()).toString() }));
})().catch(e => { console.error('FAILED', e.shortMessage || e.message); process.exit(1); });
