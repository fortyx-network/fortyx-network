const solc = require('solc'); const fs = require('fs');
const src = fs.readFileSync('contracts/FortyxStore.sol', 'utf8');
const input = { language: 'Solidity', sources: { 'FortyxStore.sol': { content: src } },
  settings: { evmVersion: 'cancun', optimizer: { enabled: true, runs: 200 },
    outputSelection: { '*': { '*': ['abi', 'evm.bytecode.object', 'evm.deployedBytecode.object'] } } } };
const out = JSON.parse(solc.compile(JSON.stringify(input)));
if (out.errors && out.errors.some(e => e.severity === 'error')) { console.error(out.errors); process.exit(1); }
const c = out.contracts['FortyxStore.sol'].FortyxStore;
const artifact = { contractName: 'FortyxStore', compiler: 'solc ' + solc.version(), evmVersion: 'cancun', optimizer: { enabled: true, runs: 200 },
  abi: c.abi, bytecode: '0x' + c.evm.bytecode.object, deployedBytecode: '0x' + c.evm.deployedBytecode.object };
fs.writeFileSync('contracts/FortyxStore.json', JSON.stringify(artifact, null, 1));
console.log('bytecode bytes', c.evm.bytecode.object.length / 2, 'runtime bytes', c.evm.deployedBytecode.object.length / 2);
