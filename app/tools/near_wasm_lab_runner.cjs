'use strict';
// Isolated, no-WASI, no-host-import experimental WASM *subset* for FORTE research.
// THIS IS NOT NEAR Runtime; not safe for executing untrusted public contracts.
let input='';
process.stdin.on('data', d => {input+=d.toString(); if(input.length>100000) process.exit(72)});
process.stdin.on('end', () => {
  try {
    const r=JSON.parse(input);
    if (!r || typeof r.wasm!=='string' || !/^[A-Za-z0-9+/]*={0,2}$/.test(r.wasm) || r.wasm.length>90000 ||
        typeof r.func!=='string' || !/^[A-Za-z_][A-Za-z_0-9]{0,63}$/.test(r.func) ||
        !Array.isArray(r.args) || r.args.length>8 || !r.args.every(n=>Number.isInteger(n)&&n>=-2147483648&&n<=2147483647)) {
      throw new Error('invalid wasm invocation');
    }
    const wasm=Buffer.from(r.wasm,'base64');
    if(wasm.length<8 || wasm.length>65536) throw new Error('invalid wasm byte length');
    const module=new WebAssembly.Module(wasm);
    if(WebAssembly.Module.imports(module).length!==0) throw new Error('host imports forbidden');
    const instance=new WebAssembly.Instance(module,{});
    for(const exp of WebAssembly.Module.exports(module)) {
      if(exp.kind==='memory') {
        if(instance.exports[exp.name].buffer.byteLength>16*65536) throw new Error('memory budget exceeded');
      }
      if(exp.kind==='table' || exp.kind==='global') throw new Error('nonfunction export forbidden');
    }
    if(typeof instance.exports[r.func]!=='function') throw new Error('unknown exported function');
    const result=instance.exports[r.func](...r.args);
    if(typeof result!=='number' || !Number.isInteger(result)) throw new Error('only i32 results supported');
    process.stdout.write(JSON.stringify({ok:true,result,off_consensus:true,near_host_functions:false}));
  } catch(e) {
    process.stdout.write(JSON.stringify({ok:false,error:String(e.message).slice(0,180)}));
  }
});
