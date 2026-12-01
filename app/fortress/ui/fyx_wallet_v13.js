/* ===== BEGIN VENDORED LIBRARY (bundled locally; no CDN, works offline) =====
 * @noble/post-quantum 0.7.1 (ml_dsa65 only) + @noble/hashes 2.4.0 (sha3_256 only)
 * Copyright (c) Paul Miller (https://github.com/paulmillr). MIT License.
 * Bundled with esbuild (format=iife, minified) from:
 *   import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
 *   import { sha3_256 } from '@noble/hashes/sha3.js'
 *   globalThis.FORTYXNoble = { ml_dsa65, sha3_256 }
 * Exposes only globalThis.FORTYXNoble. Do not edit by hand; regenerate instead.
 */
(()=>{function It(t){return t instanceof Uint8Array||ArrayBuffer.isView(t)&&t.constructor.name==="Uint8Array"&&"BYTES_PER_ELEMENT"in t&&t.BYTES_PER_ELEMENT===1}var St=t=>t?`"${t}" `:"";function G(t,e=""){if(typeof t!="number")throw new TypeError(St(e)+"expected number, got "+typeof t);if(!Number.isSafeInteger(t)||t<0)throw new RangeError(St(e)+"expected integer >= 0, got "+t);return t}function de(t,e=""){if(typeof t!="boolean")throw new TypeError(St(e)+"expected boolean, got type="+typeof t);return t}function L(t,e,n=""){if(It(t)&&(e===void 0||t.length===e))return t;e!==void 0&&G(e,"length");let o=It(t),s=e!==void 0?` of length ${e}`:"",r=o?`length=${t.length}`:`type=${typeof t}`,i=St(n)+"expected Uint8Array"+s+", got "+r;throw o?new RangeError(i):new TypeError(i)}function he(t){if(typeof t!="function"||typeof t.create!="function")throw new TypeError("expected hash wrapped by utils.createHasher");if(G(t.outputLen),G(t.blockLen),t.outputLen<1||t.blockLen<1)throw new Error("hash blockLen / outputLen must be >= 1")}var Ve=(t,e)=>{if(t===null||typeof t!="object"||Array.isArray(t))throw new TypeError((e==="object"?"":`"${e}" `)+"expected object, got type="+typeof t)},ae=(t,e)=>{Ve(t,e);let n=Object.getPrototypeOf(t);if(n!==Object.prototype&&n!==null)throw new TypeError(`"${e}" expected plain object`);if(Object.hasOwn(t,"__proto__"))throw new TypeError(`"${e}.__proto__" is not allowed`)};function Ft(t,e=!0){if(t.destroyed)throw new Error("hash was destroyed");if(e&&t.finished)throw new Error("digest() was already called")}function ye(t,e){L(t,void 0,"output");let n=e.outputLen;if(!(t.length>=n))throw new RangeError('"output" expected length >= '+n)}function Ct(t){return new Uint32Array(t.buffer,t.byteOffset,Math.floor(t.byteLength/4))}function Kt(...t){for(let e=0;e<t.length;e++)t[e].fill(0)}var ge=new Uint8Array(new Uint32Array([287454020]).buffer)[0]===68;function Ze(t){return t<<24&4278190080|t<<8&16711680|t>>>8&65280|t>>>24&255}function qe(t){for(let e=0;e<t.length;e++)t[e]=Ze(t[e]);return t}var zt=ge?t=>t:qe,We=typeof Uint8Array.from([]).toHex=="function"&&typeof Uint8Array.fromHex=="function",Qe=Array.from({length:256},(t,e)=>e.toString(16).padStart(2,"0"));function xe(t){if(L(t),We)return t.toHex();let e="";for(let n=0;n<t.length;n++)e+=Qe[t[n]];return e}function Gt(...t){let e=0;for(let o=0;o<t.length;o++){let s=t[o];L(s),e+=s.length}let n=new Uint8Array(e);for(let o=0,s=0;o<t.length;o++){let r=t[o];n.set(r,s),s+=r.length}return n}function Yt(t,e,n="opts"){return ae(t,"defaults"),e!==void 0&&ae(e,n),Object.assign(Object.create(null),t,e)}function Xt(t,e={}){if(typeof t!="function")throw new TypeError('"hashCons" expected function, got type='+typeof t);e=Yt({},e,"info");let n=(s,r)=>t(r).update(s).digest(),o=t(void 0);return n.outputLen=o.outputLen,n.blockLen=o.blockLen,n.canXOF=o.canXOF,n.create=s=>t(s),Object.assign(n,e),Object.freeze(n)}function we(t=32){G(t,"bytesLength");let e=typeof globalThis=="object"?globalThis.crypto:null;if(typeof e?.getRandomValues!="function")throw new Error("crypto.getRandomValues must be defined");if(t>65536)throw new RangeError(`"bytesLength" expected <= 65536, got ${t}`);return e.getRandomValues(new Uint8Array(t))}var Mt=t=>({oid:Uint8Array.from([6,9,96,134,72,1,101,3,4,2,t])});function vt(t,e="object"){if(t===null||typeof t!="object"||Array.isArray(t))throw new TypeError(e==="object"?"expected valid options object":`"${e}" expected object, got type=${typeof t}`);return t}var Je=t=>t?`"${t}" `:"";function be(t,e=""){if(typeof t!="boolean")throw new TypeError(Je(e)+"expected boolean, got type="+typeof t);return t}function me(t,e={},n={},o="object"){vt(t,o),vt(e,"fields"),vt(n,"optFields");function s(i,h,l){let g=o==="object"?`param "${String(i)}"`:`"${o}.${String(i)}"`,_=t[i];if(!Object.hasOwn(t,i)&&(l?_!==void 0:h!=="function"))throw new TypeError(`${g} is invalid: expected own property`);if(l&&_===void 0)return;let b=typeof _;if(b!==h||_===null)throw new TypeError(`${g} is invalid: expected ${h}, got ${b}`)}let r=(i,h)=>Object.entries(i).forEach(([l,g])=>s(l,g,h));r(e,!1),r(n,!0)}var Ut=BigInt(4294967295),Ee=BigInt(32);function tn(t,e=!1){return e?{h:Number(t&Ut),l:Number(t>>Ee&Ut)}:{h:Number(t>>Ee&Ut)|0,l:Number(t&Ut)|0}}function Te(t,e=!1){let n=t.length,o=new Uint32Array(n),s=new Uint32Array(n);for(let r=0;r<n;r++){let{h:i,l:h}=tn(t[r],e);[o[r],s[r]]=[i,h]}return[o,s]}var en=BigInt(0),Et=BigInt(1),nn=BigInt(2),on=BigInt(7),rn=BigInt(256),sn=BigInt(113),Be=[],_e=[],Le=[];for(let t=0,e=Et,n=1,o=0;t<24;t++){[n,o]=[o,(2*n+3*o)%5],Be.push(2*(5*o+n)),_e.push((t+1)*(t+2)/2%64);let s=en;for(let r=0;r<7;r++)e=(e<<Et^(e>>on)*sn)%rn,e&nn&&(s^=Et<<(Et<<BigInt(r))-Et);Le.push(s)}var ke=Te(Le,!0),cn=ke[0],fn=ke[1],un=(t,e,n)=>t<<n|e>>>32-n,ln=(t,e,n)=>e<<n|t>>>32-n,pn=(t,e,n)=>e<<n-32|t>>>64-n,an=(t,e,n)=>t<<n-32|e>>>64-n,Ae=(t,e,n)=>n>32?pn(t,e,n):un(t,e,n),Oe=(t,e,n)=>n>32?an(t,e,n):ln(t,e,n),mt=new Uint32Array(10);function dn(t,e=24){if(!(t instanceof Uint32Array))throw new TypeError('"s" expected Uint32Array(50), got type='+typeof t);if(t.length!==50)throw new RangeError('"s" expected Uint32Array(50), got length='+t.length);if(G(e,"rounds"),e<1||e>24)throw new Error('"rounds" expected integer 1..24');for(let n=24-e;n<24;n++){for(let r=0;r<10;r++)mt[r]=t[r]^t[r+10]^t[r+20]^t[r+30]^t[r+40];for(let r=0;r<10;r+=2){let i=(r+8)%10,h=(r+2)%10,l=mt[h],g=mt[h+1],_=Ae(l,g,1)^mt[i],b=Oe(l,g,1)^mt[i+1];for(let I=0;I<50;I+=10)t[r+I]^=_,t[r+I+1]^=b}let o=t[2],s=t[3];for(let r=0;r<24;r++){let i=_e[r],h=Ae(o,s,i),l=Oe(o,s,i),g=Be[r];o=t[g],s=t[g+1],t[g]=h,t[g+1]=l}for(let r=0;r<50;r+=10){let i=t[r],h=t[r+1],l=t[r+2],g=t[r+3];t[r]^=~t[r+2]&t[r+4],t[r+1]^=~t[r+3]&t[r+5],t[r+2]^=~t[r+4]&t[r+6],t[r+3]^=~t[r+5]&t[r+7],t[r+4]^=~t[r+6]&t[r+8],t[r+5]^=~t[r+7]&t[r+9],t[r+6]^=~t[r+8]&i,t[r+7]^=~t[r+9]&h,t[r+8]^=~i&l,t[r+9]^=~h&g}t[0]^=cn[n],t[1]^=fn[n]}Kt(mt)}var $t=class t{state;pos=0;posOut=0;finished=!1;state32;destroyed=!1;blockLen;suffix;outputLen;canXOF;enableXOF=!1;rounds;constructor(e,n,o,s=!1,r=24){if(G(e,"blockLen"),G(n,"suffix"),G(r,"rounds"),de(s,"enableXOF"),this.blockLen=e,this.suffix=n,this.outputLen=o,this.enableXOF=s,this.canXOF=s,this.rounds=r,G(o,"outputLen"),!(0<e&&e<200))throw new Error('"blockLen" must be 1..199');this.state=new Uint8Array(200),this.state32=Ct(this.state)}clone(){return this._cloneInto()}keccak(){zt(this.state32),dn(this.state32,this.rounds),zt(this.state32),this.posOut=0,this.pos=0}update(e){Ft(this),L(e);let{blockLen:n,state:o,state32:s}=this,r=e.length,i=n%4===0&&e.byteOffset%4===0,h=n/4,l=i&&r>=n?Ct(e):void 0;for(let g=0;g<r;){if(l!==void 0&&this.pos===0&&g%4===0&&r-g>=n){for(let b=0,I=g/4;b<h;b++)s[b]^=l[I+b];g+=n,this.pos=n,this.keccak();continue}let _=Math.min(n-this.pos,r-g);for(let b=0;b<_;b++)o[this.pos++]^=e[g++];this.pos===n&&this.keccak()}return this}finish(){if(this.finished)return;this.finished=!0;let{state:e,suffix:n,pos:o,blockLen:s}=this;e[o]^=n,(n&128)!==0&&o===s-1&&this.keccak(),e[s-1]^=128,this.keccak()}writeInto(e){Ft(this,!1),L(e),this.finish();let n=this.state,{blockLen:o}=this;for(let s=0,r=e.length;s<r;){this.posOut>=o&&this.keccak();let i=Math.min(o-this.posOut,r-s);e.set(n.subarray(this.posOut,this.posOut+i),s),this.posOut+=i,s+=i}return e}xofInto(e){if(!this.enableXOF)throw new Error("XOF is not enabled");return this.writeInto(e)}xof(e){return G(e),this.xofInto(new Uint8Array(e))}digestInto(e){if(ye(e,this),this.finished)throw new Error("digest() was already called");this.writeInto(e.length===this.outputLen?e:e.subarray(0,this.outputLen)),this.destroy()}digest(){let e=new Uint8Array(this.outputLen);return this.digestInto(e),e}destroy(){this.destroyed=!0,Kt(this.state)}_cloneInto(e){let{blockLen:n,suffix:o,outputLen:s,rounds:r,enableXOF:i}=this;return e||=new t(n,o,s,i,r),e.blockLen=n,e.state32.set(this.state32),e.pos=this.pos,e.posOut=this.posOut,e.finished=this.finished,e.rounds=r,e.suffix=o,e.outputLen=s,e.enableXOF=i,e.canXOF=this.canXOF,e.destroyed=this.destroyed,e}},hn=(t,e,n,o={})=>Xt(()=>new $t(e,t,n),o);var je=hn(6,136,32,Mt(8));var Ie=(t,e,n,o={})=>Xt((s={})=>(s=Yt({},s),new $t(e,t,s.dkLen===void 0?n:s.dkLen,!0)),o),Se=Ie(31,168,16,Mt(11)),Y=Ie(31,136,32,Mt(12));function Tt(t,e="n"){if(typeof t!="number")throw new TypeError(`wrong u32 integer "${e}": expected number, got type=${typeof t}`);if(!Number.isSafeInteger(t)||t<0||t>4294967295)throw new RangeError(`wrong u32 integer "${e}": expected 0..4294967295, got ${t}`);return t}function Ue(t){return Tt(t,"x"),(t&t-1)===0&&t!==0}function Dt(t,e){if(Tt(t),typeof e!="number")throw new TypeError('"bits" expected number, got type='+typeof e);if(!Number.isSafeInteger(e)||e<0||e>32)throw new Error(`expected integer 0 <= bits <= 32, got ${e}`);let n=0;for(let o=0;o<e;o++,t>>>=1)n=n<<1|t&1;return n>>>0}function $e(t){return Tt(t),31-Math.clz32(t)}function Me(t){if(!t||typeof t!="object"||typeof t.length!="number")throw new TypeError('"values" expected array-like, got type='+typeof t);let e=t.length;if(!Ue(e))throw new Error("expected positive power-of-two length, got "+e);let n=$e(e);for(let o=0;o<e;o++){let s=Dt(o,n);if(o<s){let r=t[o];t[o]=t[s],t[s]=r}}return t}var Vt=(t,e)=>{me(e,{N:"number",roots:"object",dit:"boolean"},{invertButterflies:"boolean",skipStages:"number",brp:"boolean"},"coreOpts");let{N:n,roots:o,dit:s,invertButterflies:r=!1,skipStages:i=0,brp:h=!0}=e;Tt(n,"coreOpts.N");let l=$e(n);if(!Ue(n))throw new Error("FFT: Polynomial size should be power of two");Tt(i,"coreOpts.skipStages");let g=l===0?0:l-1;if(i>g)throw new Error(`FFT: wrong skipStages: expected 0 <= skipStages <= ${g}`);if(o.length!==n)throw new Error(`FFT: wrong roots length: expected ${n}, got ${o.length}`);let _=s!==r;return b=>{if(b.length!==n)throw new Error("FFT: wrong Polynomial length");s&&h&&Me(b);for(let I=0,ut=1;I<l-i;I++){let Q=s?I+1+i:l-I,J=1<<Q,tt=J>>1,wt=n>>Q;for(let lt=0;lt<n;lt+=J)for(let d=0,w=ut++;d<tt;d++){let B=r?s?n-w:w:d*wt,v=lt+d,K=lt+d+tt,S=o[B],z=b[K],R=b[v];if(_){let C=t.mul(z,S);b[v]=t.add(R,C),b[K]=t.sub(R,C)}else r?(b[v]=t.add(z,R),b[K]=t.mul(t.sub(z,R),S)):(b[v]=t.add(R,z),b[K]=t.mul(t.sub(R,z),S))}}return!s&&h&&Me(b),b}};var st=L;var Zt=we;function yn(t,e,n=()=>{}){if(!Array.isArray(t))throw new TypeError(`"${e}" expected array, got type=${typeof t}`);for(let o=0;o<t.length;o++)n(t[o],`${e}[${o}]`);return t}function gn(t,e="object"){if(t===null||typeof t!="object"||Array.isArray(t))throw new TypeError(e==="object"?"expected valid options object":`"${e}" expected object, got type=${typeof t}`);return t}function qt(t,e){if(t=L(t),e=L(e),t.length!==e.length)return!1;let n=0;for(let o=0;o<t.length;o++)n|=t[o]^e[o];return n===0}function xn(t){if(It(t))throw new TypeError('"opts" expected object, got Uint8Array');gn(t,"opts");let e=Object.getPrototypeOf(t);if(e!==null&&e!==Object.prototype)throw new TypeError('"opts" expected a plain object')}var wn=Object.freeze(["context"]),bn=Object.freeze(["context","extraEntropy"]);function Rt(t,e){xn(t);let n=Object.assign(Object.create(null),t);for(let[o,s]of Object.entries(n))if(s!==void 0&&!e.includes(o))throw new TypeError('unexpected option "'+String(o)+'"; expected one of: '+e.join(", "));return Object.freeze(n)}function Wt(t,e=wn){let n=Rt(t,e);return n.context!==void 0&&L(n.context,void 0,"opts.context"),n}function Nt(t,e=bn){let n=Rt(t,e);return n.context!==void 0&&L(n.context,void 0,"opts.context"),n.extraEntropy!==!1&&n.extraEntropy!==void 0&&L(n.extraEntropy,void 0,"opts.extraEntropy"),n}function At(t,...e){let n=s=>typeof s=="number"?s:s.bytesLen,o=e.reduce((s,r)=>s+n(r),0);return{bytesLen:o,encode:s=>{let r=new Uint8Array(o);for(let i=0,h=0;i<e.length;i++){let l=e[i],g=n(l),_=typeof l=="number"?s[i]:l.encode(s[i]);L(_,g,t),r.set(_,h),typeof l!="number"&&_.fill(0),h+=g}return r},decode:s=>{L(s,o,t);let r=[];for(let i of e){let h=n(i),l=s.subarray(0,h);r.push(typeof i=="number"?l:i.decode(l)),s=s.subarray(h)}return r}}}function gt(t,e){let n=t,o=e*n.bytesLen;return{bytesLen:o,encode:s=>{let r=yn(s,"u");if(r.length!==e)throw new RangeError(`vecCoder.encode: wrong length=${r.length}. Expected: ${e}`);let i=new Uint8Array(o);for(let h=0,l=0;h<r.length;h++){let g=n.encode(r[h]);i.set(g,l),g.fill(0),l+=g.length}return i},decode:s=>{L(s,o);let r=[];for(let i=0;i<s.length;i+=n.bytesLen)r.push(n.decode(s.subarray(i,i+n.bytesLen)));return r}}}function $(...t){for(let e of t)if(Array.isArray(e))for(let n of e)n.fill(0);else e.fill(0)}function Qt(t){if(G(t,"bits"),t>32)throw new RangeError('"bits" expected <= 32, got '+t);return t===32?4294967295:~(-1<<t)>>>0}var Re=Uint8Array.of();function Jt(t,e=Re){if(L(t,void 0,"msg"),L(e,void 0,"ctx"),e.length>255)throw new RangeError("context should be 255 bytes or less");return Gt(new Uint8Array([0,e.length]),e,t)}var mn=Uint8Array.from([6,9,96,134,72,1,101,3,4,2]),En={"060960864801650304020b":32,"060960864801650304020c":64};function te(t,e=0){if(typeof t!="function"||typeof t.create!="function")throw new TypeError('"hash" expected hash function, got type='+typeof t);he(t),G(e,"requiredStrength");let n=t.oid;if(L(n,void 0,"hash.oid"),!qt(n.subarray(0,10),mn))throw new Error('"hash.oid" is invalid: expected NIST hash');let o=En[xe(n)];if(o!==void 0&&t.outputLen!==o)throw new Error("Pre-hash XOF output length must be "+o+" bytes for this OID, got: "+t.outputLen);let s=t.outputLen*8/2;if(e>s)throw new Error("Pre-hash security strength too low: "+s+", required: "+e)}function ee(t,e,n=Re){if(te(t),L(e,void 0,"msg"),L(n,void 0,"ctx"),n.length>255)throw new RangeError("context should be 255 bytes or less");let o=t(e);return Gt(new Uint8Array([1,n.length]),n,t.oid,o)}var Ne=t=>{let{newPoly:e,N:n,Q:o,F:s,ROOT_OF_UNITY:r,brvBits:i,isKyber:h}=t,l=(d,w=o)=>{let B=d%w|0;return(B>=0?B|0:w+B|0)|0},g=(d,w=o)=>{let B=l(d,w)|0;return(B>w>>1?B-w|0:B)|0};function _(){let d=e(n);for(let w=0;w<n;w++){let B=Dt(w,i),v=BigInt(r)**BigInt(B)%BigInt(o);d[w]=Number(v)|0}return d}let b=_(),I=d=>{throw new Error("not implemented")},ut=h?{add:(d,w)=>{let B=d+w|0;return B>=o?B-o|0:B},sub:(d,w)=>{let B=d-w|0;return B<0?B+o|0:B},mul:(d,w)=>l((d|0)*(w|0))|0,inv:I}:{add:(d,w)=>l((d|0)+(w|0))|0,sub:(d,w)=>l((d|0)-(w|0))|0,mul:(d,w)=>l((d|0)*(w|0))|0,inv:I},Q={N:n,roots:b,invertButterflies:!0,skipStages:h?1:0,brp:!1},J=Vt(ut,{dit:!1,...Q}),tt=Vt(ut,{dit:!0,...Q}),wt={encode:d=>J(d),decode:d=>{tt(d);for(let w=0;w<d.length;w++)d[w]=l(s*d[w]);return d}};return{mod:l,smod:g,nttZetas:b,NTT:{encode:d=>wt.encode(d),decode:d=>wt.decode(d)},bitsCoder:(d,w)=>{for(let K=0,S=0;K<n;K++)S+=d,S>32&&Qt(S),S%=8;let B=Qt(d),v=d*(n/8);return{bytesLen:v,encode:K=>{let S=K,z=new Uint8Array(v);for(let R=0,C=0,et=0,_t=0;R<S.length;R++)for(C|=(w.encode(S[R])&B)<<et,et+=d;et>=8;et-=8,C>>=8)z[_t++]=C&255;return z},decode:K=>{let S=e(n);for(let z=0,R=0,C=0,et=0;z<K.length;z++)for(R|=K[z]<<C,C+=8;C>=d;C-=d,R>>=d)S[et++]=w.decode(R&B);return S}}}}},He=t=>(e,n)=>{n||(n=t.blockLen);let o=new Uint8Array(e.length+2);o.set(e);let s=e.length,r=new Uint8Array(n),i=t.create({}),h=0,l=0;return{stats:()=>({calls:h,xofs:l}),get:(g,_)=>(o[s+0]=g,o[s+1]=_,i.destroy(),i=t.create({}).update(o),h++,()=>(l++,i.xofInto(r))),clean:()=>{i.destroy(),$(r,o)}}},Pe=He(Se),Fe=He(Y);var Ce=Object.freeze(["extraEntropy","externalMu"]),Tn=Object.freeze(["externalMu"]);function Ke(t,e){let n=Rt(t,e);return n.externalMu!==void 0&&be(n.externalMu,"opts.externalMu"),n}var O=256,ft=8380417,An=1753,On=8347681,xt=13,ne=Math.floor((ft-1)/88)|0,oe=Math.floor((ft-1)/32)|0,Bn=Object.freeze({2:Object.freeze({K:4,L:4,D:xt,GAMMA1:2**17,GAMMA2:ne,TAU:39,ETA:2,OMEGA:80}),3:Object.freeze({K:6,L:5,D:xt,GAMMA1:2**19,GAMMA2:oe,TAU:49,ETA:4,OMEGA:55}),5:Object.freeze({K:8,L:7,D:xt,GAMMA1:2**19,GAMMA2:oe,TAU:60,ETA:2,OMEGA:75})}),X=t=>new Int32Array(t),E=Ne({N:O,Q:ft,F:On,ROOT_OF_UNITY:An,newPoly:X,isKyber:!1,brvBits:8}),ze=t=>t,Ot=(t,e=ze,n=ze)=>E.bitsCoder(t,{encode:o=>e(n(o)),decode:o=>n(e(o))}),ct=(t,e)=>{let n=t,o=e;for(let s=0;s<n.length;s++)n[s]=E.mod(n[s]+o[s]);return n},Ge=(t,e)=>{let n=t,o=e;for(let s=0;s<n.length;s++)n[s]=E.mod(n[s]-o[s]);return n},_n=t=>{let e=t;for(let n=0;n<O;n++)e[n]<<=xt;return e},Bt=(t,e)=>{let n=t;for(let o=0;o<O;o++)if(Math.abs(E.smod(n[o]))>=e)return!0;return!1},it=(t,e)=>{let n=t,o=e,s=X(O);for(let r=0;r<n.length;r++)s[r]=E.mod(n[r]*o[r]);return s};function Ht(t){let e=t,n=X(O);for(let o=0;o<O;){let s=e();if(s.length%3)throw new Error("RejNTTPoly: unaligned block");for(let r=0;o<O&&r<=s.length-3;r+=3){let i=(s[r+0]|s[r+1]<<8|s[r+2]<<16)&8388607;i<ft&&(n[o++]=i)}}return n}function Ln(t){let e=t,{K:n,L:o,GAMMA1:s,GAMMA2:r,TAU:i,ETA:h,OMEGA:l}=e,{CRH_BYTES:g,TR_BYTES:_,C_TILDE_BYTES:b,XOF128:I,XOF256:ut,securityLevel:Q}=e;if(![2,4].includes(h))throw new Error("Wrong ETA");if(![1<<17,1<<19].includes(s))throw new Error("Wrong GAMMA1");if(![ne,oe].includes(r))throw new Error("Wrong GAMMA2");let J=i*h,tt=c=>{let p=E.mod(c),f=E.smod(p,2*r)|0;return p-f===ft-1?{r1:0,r0:f-1|0}:{r1:Math.floor((p-f)/(2*r))|0,r0:f}},wt=c=>tt(c).r1,lt=c=>tt(c).r0,d=(c,p)=>c<=r||c>ft-r||c===ft-r&&p===0?0:1,w=Math.floor((ft-1)/(2*r)),B=(c,p)=>{let{r1:f,r0:u}=tt(p);return c===1?u>0?E.mod(f+1,w)|0:E.mod(f-1,w)|0:f|0},v=c=>{let p=E.mod(c),f=E.smod(p,2**xt)|0;return{r1:Math.floor((p-f)/2**xt)|0,r0:f}},K={bytesLen:l+n,encode:c=>{let p=c;if(p===!1)throw new Error("hint.encode: hint is false");let f=new Uint8Array(l+n);for(let u=0,a=0;u<n;u++){for(let y=0;y<O;y++)p[u][y]!==0&&(f[a++]=y);f[l+u]=a}return f},decode:c=>{let p=[],f=0;for(let u=0;u<n;u++){let a=X(O);if(c[l+u]<f||c[l+u]>l)return!1;for(let y=f;y<c[l+u];y++){if(y>f&&c[y]<=c[y-1])return!1;a[c[y]]=1}f=c[l+u],p.push(a)}for(let u=f;u<l;u++)if(c[u]!==0)return!1;return p}},S=Ot(h===2?3:4,c=>h-c,c=>{if(!(-h<=c&&c<=h))throw new Error(`malformed key s1/s3 ${c} outside of ETA range [${-h}, ${h}]`);return c}),z=Ot(13,c=>(1<<xt-1)-c),R=Ot(10),C=Ot(s===1<<17?18:20,c=>E.smod(s-c)),et=Ot(r===ne?6:4),_t=gt(et,n),Lt=At("publicKey",32,gt(R,n)),kt=At("secretKey",32,32,_,gt(S,o),gt(S,n),gt(z,n)),jt=At("signature",b,gt(C,o),K),re=h===2?c=>c<15?2-c%5:!1:c=>c<9?4-c:!1;function se(c){let p=c,f=X(O);for(let u=0;u<O;){let a=p();for(let y=0;u<O&&y<a.length;y+=1){let m=re(a[y]&15),k=re(a[y]>>4&15);m!==!1&&(f[u++]=m),u<O&&k!==!1&&(f[u++]=k)}}return f}let ce=c=>{let p=X(O),f=Y.create({}).update(c),u=new Uint8Array(Y.blockLen);f.xofInto(u);let a=u.slice(0,8);for(let y=O-i,m=8,k=0,N=0;y<O;y++){let H=y+1;for(;H>y;)H=u[m++],!(m<Y.blockLen)&&(f.xofInto(u),m=0);p[y]=p[H],p[H]=1-((a[k]>>N++&1)<<1),N>=8&&(k++,N=0)}return p},ie=c=>{let p=c,f=X(O),u=X(O);for(let a=0;a<p.length;a++){let{r0:y,r1:m}=v(p[a]);f[a]=y,u[a]=m}return{r0:f,r1:u}},Xe=(c,p)=>{let f=c,u=p;for(let a=0;a<O;a++)f[a]=B(u[a],f[a]);return f},ve=(c,p)=>{let f=c,u=p,a=X(O),y=0;for(let m=0;m<O;m++){let k=d(f[m],u[m]);a[m]=k,y+=k}return{v:a,cnt:y}},fe=32,ue=At("seed",32,64,32),D=Object.freeze({info:Object.freeze({type:"internal-ml-dsa"}),lengths:Object.freeze({secretKey:kt.bytesLen,publicKey:Lt.bytesLen,seed:32,signature:jt.bytesLen,signRand:fe}),keygen:c=>{let p=new Uint8Array(34),f=c===void 0;f&&(c=Zt(32)),st(c,32,"seed"),p.set(c),f&&$(c),p[32]=n,p[33]=o;let[u,a,y]=ue.decode(Y(p,{dkLen:ue.bytesLen})),m=ut(a),k=[];for(let x=0;x<o;x++)k.push(se(m.get(x&255,x>>8&255)));let N=[];for(let x=o;x<o+n;x++)N.push(se(m.get(x&255,x>>8&255)));let H=k.map(x=>E.NTT.encode(x.slice())),P=[],F=[],Z=I(u),M=X(O);for(let x=0;x<n;x++){$(M);for(let j=0;j<o;j++){let U=Ht(Z.get(j,x));ct(M,it(U,H[j]))}E.NTT.decode(M);let{r0:at,r1:T}=ie(ct(M,N[x]));P.push(at),F.push(T)}let V=Lt.encode([u,F]),nt=Y(V,{dkLen:_}),pt=kt.encode([u,y,nt,k,N,P]);return Z.clean(),m.clean(),$(u,a,y,k,N,H,M,P,F,nt,p),{publicKey:V,secretKey:pt}},getPublicKey:c=>{let[p,f,u,a,y,m]=kt.decode(c),k=I(p),N=a.map(F=>E.NTT.encode(F.slice())),H=[],P=X(O);for(let F=0;F<n;F++){P.fill(0);for(let M=0;M<o;M++){let V=Ht(k.get(M,F));ct(P,it(V,N[M]))}E.NTT.decode(P),ct(P,y[F]);let{r1:Z}=ie(P);H.push(Z)}return k.clean(),$(P,N,m,a,y),Lt.encode([p,H])},sign:(c,p,f={})=>{f=Nt(f,Ce),f=Ke(f,Ce);let{extraEntropy:u,externalMu:a=!1}=f;a&&st(c,g,"mu");let y=u===!1||u===void 0,m=u===!1?new Uint8Array(32):u===void 0?Zt(fe):u;st(m,32,"extraEntropy");let k=(()=>{try{return kt.decode(p)}catch(T){throw y&&$(m),T}})(),[N,H,P,F,Z,M]=k,V=[],nt=I(N);for(let T=0;T<n;T++){let j=[];for(let U=0;U<o;U++)j.push(Ht(nt.get(U,T)));V.push(j)}nt.clean();for(let T=0;T<o;T++)E.NTT.encode(F[T]);for(let T=0;T<n;T++)E.NTT.encode(Z[T]),E.NTT.encode(M[T]);let pt=a?c:Y.create({dkLen:g}).update(P).update(c).digest(),x=Y.create({dkLen:g}).update(H).update(m).update(pt).digest();y&&$(m),st(x,g);let at=ut(x,C.bytesLen);t:for(let T=0;;){let j=[];for(let A=0;A<o;A++,T++)j.push(C.decode(at.get(T&255,T>>8)()));let U=j.map(A=>E.NTT.encode(A.slice())),q=[];for(let A=0;A<n;A++){let yt=X(O);for(let W=0;W<o;W++)ct(yt,it(V[A][W],U[W]));E.NTT.decode(yt),q.push(yt)}let dt=q.map(A=>A.map(wt)),ht=Y.create({dkLen:b}).update(pt).update(_t.encode(dt)).digest(),ot=E.NTT.encode(ce(ht)),rt=F.map(A=>it(A,ot));for(let A=0;A<o;A++)if(ct(E.NTT.decode(rt[A]),j[A]),Bt(rt[A],s-J)){$(ht,rt,ot,dt,q,U,j);continue t}let le=0,bt=[];for(let A=0;A<n;A++){let yt=E.NTT.decode(it(Z[A],ot)),W=Ge(q[A],yt).map(lt);if(Bt(W,r-J)){$(ht,rt,ot,dt,q,U,j,bt,yt,W);continue t}let Pt=E.NTT.decode(it(M[A],ot));if(Bt(Pt,r)){$(ht,rt,ot,dt,q,U,j,bt,yt,W,Pt);continue t}ct(W,Pt);let pe=ve(W,dt[A]);bt.push(pe.v),le+=pe.cnt}if(le>l){$(ht,rt,ot,dt,q,U,j,bt);continue}at.clean();let De=jt.encode([ht,rt,bt]);return $(ht,rt,bt,ot,dt,q,U,j,x,F,Z,M,...V),a||$(pt),De}throw new Error("Unreachable code path reached, report this error")},verify:(c,p,f,u={})=>{u=Ke(u,Tn);let{externalMu:a=!1}=u;a&&st(p,g,"mu");let[y,m]=Lt.decode(f),k=Y(f,{dkLen:_});if(c.length!==jt.bytesLen)return!1;let[N,H,P]=jt.decode(c);if(P===!1)return!1;for(let x=0;x<o;x++)if(Bt(H[x],s-J))return!1;let F=a?p:Y.create({dkLen:g}).update(k).update(p).digest(),Z=E.NTT.encode(ce(N)),M=H.map(x=>x.slice());for(let x=0;x<o;x++)E.NTT.encode(M[x]);let V=[],nt=I(y);for(let x=0;x<n;x++){let at=it(E.NTT.encode(_n(m[x])),Z),T=X(O);for(let U=0;U<o;U++){let q=Ht(nt.get(U,x));ct(T,it(q,M[U]))}let j=E.NTT.decode(Ge(T,at));V.push(Xe(j,P[x]))}nt.clean();let pt=Y.create({dkLen:b}).update(F).update(_t.encode(V)).digest();for(let x of P)if(!(x.reduce((T,j)=>T+j,0)<=l))return!1;for(let x of H)if(Bt(x,s-J))return!1;return qt(N,pt)}});return Object.freeze({info:Object.freeze({type:"ml-dsa"}),internal:D,securityLevel:Q,keygen:D.keygen,lengths:D.lengths,getPublicKey:D.getPublicKey,sign:(c,p,f={})=>{f=Nt(f);let u=Jt(c,f.context),a=D.sign(u,p,{extraEntropy:f.extraEntropy,externalMu:!1});return $(u),a},verify:(c,p,f,u={})=>(u=Wt(u),st(c,void 0,"signature"),D.verify(c,Jt(p,u.context),f,{externalMu:!1})),prehash:c=>{te(c,Q);let p=c;return Object.freeze({info:Object.freeze({type:"hashml-dsa"}),securityLevel:Q,lengths:D.lengths,keygen:D.keygen,getPublicKey:D.getPublicKey,sign:(f,u,a={})=>{a=Nt(a);let y=ee(p,f,a.context),m=D.sign(y,u,{extraEntropy:a.extraEntropy,externalMu:!1});return $(y),m},verify:(f,u,a,y={})=>(y=Wt(y),st(f,void 0,"signature"),D.verify(f,ee(p,u,y.context),a,{externalMu:!1}))})}})}var Ye=Ln({...Bn[3],CRH_BYTES:64,TR_BYTES:64,C_TILDE_BYTES:48,XOF128:Pe,XOF256:Fe,securityLevel:192});globalThis.FORTYXNoble={ml_dsa65:Ye,sha3_256:je};})();
/* ===== END VENDORED LIBRARY ===== */
/* ===== BEGIN VENDORED LIBRARY 2 (bundled locally; no CDN, works offline) =====
 * @scure/bip39 1.6.0 (English wordlist) + @noble/hashes 2.4.0 (keccak_256)
 * Copyright (c) Paul Miller (https://github.com/paulmillr). MIT License.
 * Bundled with esbuild (format=iife, minified) from:
 *   import { entropyToMnemonic, mnemonicToEntropy, validateMnemonic } from '@scure/bip39'
 *   import { wordlist } from '@scure/bip39/wordlists/english'
 *   import { keccak_256 } from '@noble/hashes/sha3.js'
 *   globalThis.FORTYXVaultLib = { entropyToMnemonic, mnemonicToEntropy, validateMnemonic, wordlist, keccak_256 }
 * Exposes only globalThis.FORTYXVaultLib. Do not edit by hand; regenerate instead.
 */
(()=>{function Ae(e){return e instanceof Uint8Array||ArrayBuffer.isView(e)&&e.constructor.name==="Uint8Array"}function y(e,...t){if(!Ae(e))throw new Error("Uint8Array expected");if(t.length>0&&!t.includes(e.length))throw new Error("Uint8Array expected of length "+t+", got length="+e.length)}function $(e,t=!0){if(e.destroyed)throw new Error("Hash instance has been destroyed");if(t&&e.finished)throw new Error("Hash#digest() has already been called")}function K(e,t){y(e);let r=t.outputLen;if(e.length<r)throw new Error("digestInto() expects output buffer of length at least "+r)}function v(...e){for(let t=0;t<e.length;t++)e[t].fill(0)}function L(e){return new DataView(e.buffer,e.byteOffset,e.byteLength)}function h(e,t){return e<<32-t|e>>>t}function Ee(e){if(typeof e!="string")throw new Error("string expected");return new Uint8Array(new TextEncoder().encode(e))}function D(e){return typeof e=="string"&&(e=Ee(e)),y(e),e}var B=class{};function J(e){let t=o=>e().update(D(o)).digest(),r=e();return t.outputLen=r.outputLen,t.blockLen=r.blockLen,t.create=()=>e(),t}function Be(e,t,r,o){if(typeof e.setBigUint64=="function")return e.setBigUint64(t,r,o);let i=BigInt(32),n=BigInt(4294967295),s=Number(r>>i&n),a=Number(r&n),u=o?4:0,c=o?0:4;e.setUint32(t+u,s,o),e.setUint32(t+c,a,o)}function Y(e,t,r){return e&t^~e&r}function Q(e,t,r){return e&t^e&r^t&r}var H=class extends B{constructor(t,r,o,i){super(),this.finished=!1,this.length=0,this.pos=0,this.destroyed=!1,this.blockLen=t,this.outputLen=r,this.padOffset=o,this.isLE=i,this.buffer=new Uint8Array(t),this.view=L(this.buffer)}update(t){$(this),t=D(t),y(t);let{view:r,buffer:o,blockLen:i}=this,n=t.length;for(let s=0;s<n;){let a=Math.min(i-this.pos,n-s);if(a===i){let u=L(t);for(;i<=n-s;s+=i)this.process(u,s);continue}o.set(t.subarray(s,s+a),this.pos),this.pos+=a,s+=a,this.pos===i&&(this.process(r,0),this.pos=0)}return this.length+=t.length,this.roundClean(),this}digestInto(t){$(this),K(t,this),this.finished=!0;let{buffer:r,view:o,blockLen:i,isLE:n}=this,{pos:s}=this;r[s++]=128,v(this.buffer.subarray(s)),this.padOffset>i-s&&(this.process(o,0),s=0);for(let l=s;l<i;l++)r[l]=0;Be(o,i-8,BigInt(this.length*8),n),this.process(o,0);let a=L(t),u=this.outputLen;if(u%4)throw new Error("_sha2: outputLen should be aligned to 32bit");let c=u/4,f=this.get();if(c>f.length)throw new Error("_sha2: outputLen bigger than state");for(let l=0;l<c;l++)a.setUint32(4*l,f[l],n)}digest(){let{buffer:t,outputLen:r}=this;this.digestInto(t);let o=t.slice(0,r);return this.destroy(),o}_cloneInto(t){t||(t=new this.constructor),t.set(...this.get());let{blockLen:r,buffer:o,length:i,finished:n,destroyed:s,pos:a}=this;return t.destroyed=s,t.finished=n,t.length=i,t.pos=a,i%r&&t.buffer.set(o),t}clone(){return this._cloneInto()}},p=Uint32Array.from([1779033703,3144134277,1013904242,2773480762,1359893119,2600822924,528734635,1541459225]);var Le=Uint32Array.from([1116352408,1899447441,3049323471,3921009573,961987163,1508970993,2453635748,2870763221,3624381080,310598401,607225278,1426881987,1925078388,2162078206,2614888103,3248222580,3835390401,4022224774,264347078,604807628,770255983,1249150122,1555081692,1996064986,2554220882,2821834349,2952996808,3210313671,3336571891,3584528711,113926993,338241895,666307205,773529912,1294757372,1396182291,1695183700,1986661051,2177026350,2456956037,2730485921,2820302411,3259730800,3345764771,3516065817,3600352804,4094571909,275423344,430227734,506948616,659060556,883997877,958139571,1322822218,1537002063,1747873779,1955562222,2024104815,2227730452,2361852424,2428436474,2756734187,3204031479,3329325298]),x=new Uint32Array(64),z=class extends H{constructor(t=32){super(64,t,8,!1),this.A=p[0]|0,this.B=p[1]|0,this.C=p[2]|0,this.D=p[3]|0,this.E=p[4]|0,this.F=p[5]|0,this.G=p[6]|0,this.H=p[7]|0}get(){let{A:t,B:r,C:o,D:i,E:n,F:s,G:a,H:u}=this;return[t,r,o,i,n,s,a,u]}set(t,r,o,i,n,s,a,u){this.A=t|0,this.B=r|0,this.C=o|0,this.D=i|0,this.E=n|0,this.F=s|0,this.G=a|0,this.H=u|0}process(t,r){for(let l=0;l<16;l++,r+=4)x[l]=t.getUint32(r,!1);for(let l=16;l<64;l++){let d=x[l-15],b=x[l-2],m=h(d,7)^h(d,18)^d>>>3,F=h(b,17)^h(b,19)^b>>>10;x[l]=F+x[l-7]+m+x[l-16]|0}let{A:o,B:i,C:n,D:s,E:a,F:u,G:c,H:f}=this;for(let l=0;l<64;l++){let d=h(a,6)^h(a,11)^h(a,25),b=f+d+Y(a,u,c)+Le[l]+x[l]|0,F=(h(o,2)^h(o,13)^h(o,22))+Q(o,i,n)|0;f=c,c=u,u=a,a=s+b|0,s=n,n=i,i=o,o=b+F|0}o=o+this.A|0,i=i+this.B|0,n=n+this.C|0,s=s+this.D|0,a=a+this.E|0,u=u+this.F|0,c=c+this.G|0,f=f+this.H|0,this.set(o,i,n,s,a,u,c,f)}roundClean(){v(x)}destroy(){this.set(0,0,0,0,0,0,0,0),v(this.buffer)}};var Z=J(()=>new z);function U(e){return e instanceof Uint8Array||ArrayBuffer.isView(e)&&e.constructor.name==="Uint8Array"}function ee(e,t){return Array.isArray(t)?t.length===0?!0:e?t.every(r=>typeof r=="string"):t.every(r=>Number.isSafeInteger(r)):!1}function He(e){if(typeof e!="function")throw new Error("function expected");return!0}function T(e,t){if(typeof t!="string")throw new Error(`${e}: string expected`);return!0}function w(e){if(!Number.isSafeInteger(e))throw new Error(`invalid integer: ${e}`)}function _(e){if(!Array.isArray(e))throw new Error("array expected")}function S(e,t){if(!ee(!0,t))throw new Error(`${e}: array of strings expected`)}function te(e,t){if(!ee(!1,t))throw new Error(`${e}: array of numbers expected`)}function Ue(...e){let t=n=>n,r=(n,s)=>a=>n(s(a)),o=e.map(n=>n.encode).reduceRight(r,t),i=e.map(n=>n.decode).reduce(r,t);return{encode:o,decode:i}}function Te(e){let t=typeof e=="string"?e.split(""):e,r=t.length;S("alphabet",t);let o=new Map(t.map((i,n)=>[i,n]));return{encode:i=>(_(i),i.map(n=>{if(!Number.isSafeInteger(n)||n<0||n>=r)throw new Error(`alphabet.encode: digit index outside alphabet "${n}". Allowed: ${e}`);return t[n]})),decode:i=>(_(i),i.map(n=>{T("alphabet.decode",n);let s=o.get(n);if(s===void 0)throw new Error(`Unknown letter: "${n}". Allowed: ${e}`);return s}))}}function _e(e=""){return T("join",e),{encode:t=>(S("join.decode",t),t.join(e)),decode:t=>(T("join.decode",t),t.split(e))}}function Se(e,t="="){return w(e),T("padding",t),{encode(r){for(S("padding.encode",r);r.length*e%8;)r.push(t);return r},decode(r){S("padding.decode",r);let o=r.length;if(o*e%8)throw new Error("padding: invalid, string should have whole number of bytes");for(;o>0&&r[o-1]===t;o--)if((o-1)*e%8===0)throw new Error("padding: invalid, string has too much padding");return r.slice(0,o)}}}function V(e,t,r){if(t<2)throw new Error(`convertRadix: invalid from=${t}, base cannot be less than 2`);if(r<2)throw new Error(`convertRadix: invalid to=${r}, base cannot be less than 2`);if(_(e),!e.length)return[];let o=0,i=[],n=Array.from(e,a=>{if(w(a),a<0||a>=t)throw new Error(`invalid integer: ${a}`);return a}),s=n.length;for(;;){let a=0,u=!0;for(let c=o;c<s;c++){let f=n[c],l=t*a,d=l+f;if(!Number.isSafeInteger(d)||l/t!==a||d-f!==l)throw new Error("convertRadix: carry overflow");let b=d/r;a=d%r;let m=Math.floor(b);if(n[c]=m,!Number.isSafeInteger(m)||m*r+a!==d)throw new Error("convertRadix: carry overflow");if(u)m?u=!1:o=c;else continue}if(i.push(a),u)break}for(let a=0;a<e.length-1&&e[a]===0;a++)i.push(0);return i.reverse()}var re=(e,t)=>t===0?e:re(t,e%t),I=(e,t)=>e+(t-re(e,t)),R=(()=>{let e=[];for(let t=0;t<40;t++)e.push(2**t);return e})();function G(e,t,r,o){if(_(e),t<=0||t>32)throw new Error(`convertRadix2: wrong from=${t}`);if(r<=0||r>32)throw new Error(`convertRadix2: wrong to=${r}`);if(I(t,r)>32)throw new Error(`convertRadix2: carry overflow from=${t} to=${r} carryBits=${I(t,r)}`);let i=0,n=0,s=R[t],a=R[r]-1,u=[];for(let c of e){if(w(c),c>=s)throw new Error(`convertRadix2: invalid data word=${c} from=${t}`);if(i=i<<t|c,n+t>32)throw new Error(`convertRadix2: carry overflow pos=${n} from=${t}`);for(n+=t;n>=r;n-=r)u.push((i>>n-r&a)>>>0);let f=R[n];if(f===void 0)throw new Error("invalid carry");i&=f-1}if(i=i<<r-n&a,!o&&n>=t)throw new Error("Excess padding");if(!o&&i>0)throw new Error(`Non-zero padding: ${i}`);return o&&n>0&&u.push(i>>>0),u}function Ie(e){w(e);let t=2**8;return{encode:r=>{if(!U(r))throw new Error("radix.encode input should be Uint8Array");return V(Array.from(r),t,e)},decode:r=>(te("radix.decode",r),Uint8Array.from(V(r,e,t)))}}function Oe(e,t=!1){if(w(e),e<=0||e>32)throw new Error("radix2: bits should be in (0..32]");if(I(8,e)>32||I(e,8)>32)throw new Error("radix2: carry overflow");return{encode:r=>{if(!U(r))throw new Error("radix2.encode input should be Uint8Array");return G(Array.from(r),8,e,!t)},decode:r=>(te("radix2.decode",r),Uint8Array.from(G(r,e,8,t)))}}function je(e,t){return w(e),He(t),{encode(r){if(!U(r))throw new Error("checksum.encode: input should be Uint8Array");let o=t(r).slice(0,e),i=new Uint8Array(r.length+e);return i.set(r),i.set(o,r.length),i},decode(r){if(!U(r))throw new Error("checksum.decode: input should be Uint8Array");let o=r.slice(0,-e),i=r.slice(-e),n=t(o).slice(0,e);for(let s=0;s<e;s++)if(n[s]!==i[s])throw new Error("Invalid checksum");return o}}}var A={alphabet:Te,chain:Ue,checksum:je,convertRadix:V,convertRadix2:G,radix:Ie,radix2:Oe,join:_e,padding:Se};var Ce=e=>e[0]==="\u3042\u3044\u3053\u304F\u3057\u3093";function Fe(e){if(typeof e!="string")throw new TypeError("invalid mnemonic type: "+typeof e);return e.normalize("NFKD")}function $e(e){let t=Fe(e),r=t.split(" ");if(![12,15,18,21,24].includes(r.length))throw new Error("Invalid mnemonic");return{nfkd:t,words:r}}function ne(e){y(e,16,20,24,28,32)}var De=e=>{let t=8-e.length/4;return new Uint8Array([Z(e)[0]>>t<<t])};function oe(e){if(!Array.isArray(e)||e.length!==2048||typeof e[0]!="string")throw new Error("Wordlist: expected array of 2048 strings");return e.forEach(t=>{if(typeof t!="string")throw new Error("wordlist: non-string element: "+t)}),A.chain(A.checksum(1,De),A.radix2(11,!0),A.alphabet(e))}function N(e,t){let{words:r}=$e(e),o=oe(t).decode(r);return ne(o),o}function ie(e,t){return ne(e),oe(t).encode(e).join(Ce(t)?"\u3000":" ")}function se(e,t){try{N(e,t)}catch{return!1}return!0}var ae=`abandon
ability
able
about
above
absent
absorb
abstract
absurd
abuse
access
accident
account
accuse
achieve
acid
acoustic
acquire
across
act
action
actor
actress
actual
adapt
add
addict
address
adjust
admit
adult
advance
advice
aerobic
affair
afford
afraid
again
age
agent
agree
ahead
aim
air
airport
aisle
alarm
album
alcohol
alert
alien
all
alley
allow
almost
alone
alpha
already
also
alter
always
amateur
amazing
among
amount
amused
analyst
anchor
ancient
anger
angle
angry
animal
ankle
announce
annual
another
answer
antenna
antique
anxiety
any
apart
apology
appear
apple
approve
april
arch
arctic
area
arena
argue
arm
armed
armor
army
around
arrange
arrest
arrive
arrow
art
artefact
artist
artwork
ask
aspect
assault
asset
assist
assume
asthma
athlete
atom
attack
attend
attitude
attract
auction
audit
august
aunt
author
auto
autumn
average
avocado
avoid
awake
aware
away
awesome
awful
awkward
axis
baby
bachelor
bacon
badge
bag
balance
balcony
ball
bamboo
banana
banner
bar
barely
bargain
barrel
base
basic
basket
battle
beach
bean
beauty
because
become
beef
before
begin
behave
behind
believe
below
belt
bench
benefit
best
betray
better
between
beyond
bicycle
bid
bike
bind
biology
bird
birth
bitter
black
blade
blame
blanket
blast
bleak
bless
blind
blood
blossom
blouse
blue
blur
blush
board
boat
body
boil
bomb
bone
bonus
book
boost
border
boring
borrow
boss
bottom
bounce
box
boy
bracket
brain
brand
brass
brave
bread
breeze
brick
bridge
brief
bright
bring
brisk
broccoli
broken
bronze
broom
brother
brown
brush
bubble
buddy
budget
buffalo
build
bulb
bulk
bullet
bundle
bunker
burden
burger
burst
bus
business
busy
butter
buyer
buzz
cabbage
cabin
cable
cactus
cage
cake
call
calm
camera
camp
can
canal
cancel
candy
cannon
canoe
canvas
canyon
capable
capital
captain
car
carbon
card
cargo
carpet
carry
cart
case
cash
casino
castle
casual
cat
catalog
catch
category
cattle
caught
cause
caution
cave
ceiling
celery
cement
census
century
cereal
certain
chair
chalk
champion
change
chaos
chapter
charge
chase
chat
cheap
check
cheese
chef
cherry
chest
chicken
chief
child
chimney
choice
choose
chronic
chuckle
chunk
churn
cigar
cinnamon
circle
citizen
city
civil
claim
clap
clarify
claw
clay
clean
clerk
clever
click
client
cliff
climb
clinic
clip
clock
clog
close
cloth
cloud
clown
club
clump
cluster
clutch
coach
coast
coconut
code
coffee
coil
coin
collect
color
column
combine
come
comfort
comic
common
company
concert
conduct
confirm
congress
connect
consider
control
convince
cook
cool
copper
copy
coral
core
corn
correct
cost
cotton
couch
country
couple
course
cousin
cover
coyote
crack
cradle
craft
cram
crane
crash
crater
crawl
crazy
cream
credit
creek
crew
cricket
crime
crisp
critic
crop
cross
crouch
crowd
crucial
cruel
cruise
crumble
crunch
crush
cry
crystal
cube
culture
cup
cupboard
curious
current
curtain
curve
cushion
custom
cute
cycle
dad
damage
damp
dance
danger
daring
dash
daughter
dawn
day
deal
debate
debris
decade
december
decide
decline
decorate
decrease
deer
defense
define
defy
degree
delay
deliver
demand
demise
denial
dentist
deny
depart
depend
deposit
depth
deputy
derive
describe
desert
design
desk
despair
destroy
detail
detect
develop
device
devote
diagram
dial
diamond
diary
dice
diesel
diet
differ
digital
dignity
dilemma
dinner
dinosaur
direct
dirt
disagree
discover
disease
dish
dismiss
disorder
display
distance
divert
divide
divorce
dizzy
doctor
document
dog
doll
dolphin
domain
donate
donkey
donor
door
dose
double
dove
draft
dragon
drama
drastic
draw
dream
dress
drift
drill
drink
drip
drive
drop
drum
dry
duck
dumb
dune
during
dust
dutch
duty
dwarf
dynamic
eager
eagle
early
earn
earth
easily
east
easy
echo
ecology
economy
edge
edit
educate
effort
egg
eight
either
elbow
elder
electric
elegant
element
elephant
elevator
elite
else
embark
embody
embrace
emerge
emotion
employ
empower
empty
enable
enact
end
endless
endorse
enemy
energy
enforce
engage
engine
enhance
enjoy
enlist
enough
enrich
enroll
ensure
enter
entire
entry
envelope
episode
equal
equip
era
erase
erode
erosion
error
erupt
escape
essay
essence
estate
eternal
ethics
evidence
evil
evoke
evolve
exact
example
excess
exchange
excite
exclude
excuse
execute
exercise
exhaust
exhibit
exile
exist
exit
exotic
expand
expect
expire
explain
expose
express
extend
extra
eye
eyebrow
fabric
face
faculty
fade
faint
faith
fall
false
fame
family
famous
fan
fancy
fantasy
farm
fashion
fat
fatal
father
fatigue
fault
favorite
feature
february
federal
fee
feed
feel
female
fence
festival
fetch
fever
few
fiber
fiction
field
figure
file
film
filter
final
find
fine
finger
finish
fire
firm
first
fiscal
fish
fit
fitness
fix
flag
flame
flash
flat
flavor
flee
flight
flip
float
flock
floor
flower
fluid
flush
fly
foam
focus
fog
foil
fold
follow
food
foot
force
forest
forget
fork
fortune
forum
forward
fossil
foster
found
fox
fragile
frame
frequent
fresh
friend
fringe
frog
front
frost
frown
frozen
fruit
fuel
fun
funny
furnace
fury
future
gadget
gain
galaxy
gallery
game
gap
garage
garbage
garden
garlic
garment
gas
gasp
gate
gather
gauge
gaze
general
genius
genre
gentle
genuine
gesture
ghost
giant
gift
giggle
ginger
giraffe
girl
give
glad
glance
glare
glass
glide
glimpse
globe
gloom
glory
glove
glow
glue
goat
goddess
gold
good
goose
gorilla
gospel
gossip
govern
gown
grab
grace
grain
grant
grape
grass
gravity
great
green
grid
grief
grit
grocery
group
grow
grunt
guard
guess
guide
guilt
guitar
gun
gym
habit
hair
half
hammer
hamster
hand
happy
harbor
hard
harsh
harvest
hat
have
hawk
hazard
head
health
heart
heavy
hedgehog
height
hello
helmet
help
hen
hero
hidden
high
hill
hint
hip
hire
history
hobby
hockey
hold
hole
holiday
hollow
home
honey
hood
hope
horn
horror
horse
hospital
host
hotel
hour
hover
hub
huge
human
humble
humor
hundred
hungry
hunt
hurdle
hurry
hurt
husband
hybrid
ice
icon
idea
identify
idle
ignore
ill
illegal
illness
image
imitate
immense
immune
impact
impose
improve
impulse
inch
include
income
increase
index
indicate
indoor
industry
infant
inflict
inform
inhale
inherit
initial
inject
injury
inmate
inner
innocent
input
inquiry
insane
insect
inside
inspire
install
intact
interest
into
invest
invite
involve
iron
island
isolate
issue
item
ivory
jacket
jaguar
jar
jazz
jealous
jeans
jelly
jewel
job
join
joke
journey
joy
judge
juice
jump
jungle
junior
junk
just
kangaroo
keen
keep
ketchup
key
kick
kid
kidney
kind
kingdom
kiss
kit
kitchen
kite
kitten
kiwi
knee
knife
knock
know
lab
label
labor
ladder
lady
lake
lamp
language
laptop
large
later
latin
laugh
laundry
lava
law
lawn
lawsuit
layer
lazy
leader
leaf
learn
leave
lecture
left
leg
legal
legend
leisure
lemon
lend
length
lens
leopard
lesson
letter
level
liar
liberty
library
license
life
lift
light
like
limb
limit
link
lion
liquid
list
little
live
lizard
load
loan
lobster
local
lock
logic
lonely
long
loop
lottery
loud
lounge
love
loyal
lucky
luggage
lumber
lunar
lunch
luxury
lyrics
machine
mad
magic
magnet
maid
mail
main
major
make
mammal
man
manage
mandate
mango
mansion
manual
maple
marble
march
margin
marine
market
marriage
mask
mass
master
match
material
math
matrix
matter
maximum
maze
meadow
mean
measure
meat
mechanic
medal
media
melody
melt
member
memory
mention
menu
mercy
merge
merit
merry
mesh
message
metal
method
middle
midnight
milk
million
mimic
mind
minimum
minor
minute
miracle
mirror
misery
miss
mistake
mix
mixed
mixture
mobile
model
modify
mom
moment
monitor
monkey
monster
month
moon
moral
more
morning
mosquito
mother
motion
motor
mountain
mouse
move
movie
much
muffin
mule
multiply
muscle
museum
mushroom
music
must
mutual
myself
mystery
myth
naive
name
napkin
narrow
nasty
nation
nature
near
neck
need
negative
neglect
neither
nephew
nerve
nest
net
network
neutral
never
news
next
nice
night
noble
noise
nominee
noodle
normal
north
nose
notable
note
nothing
notice
novel
now
nuclear
number
nurse
nut
oak
obey
object
oblige
obscure
observe
obtain
obvious
occur
ocean
october
odor
off
offer
office
often
oil
okay
old
olive
olympic
omit
once
one
onion
online
only
open
opera
opinion
oppose
option
orange
orbit
orchard
order
ordinary
organ
orient
original
orphan
ostrich
other
outdoor
outer
output
outside
oval
oven
over
own
owner
oxygen
oyster
ozone
pact
paddle
page
pair
palace
palm
panda
panel
panic
panther
paper
parade
parent
park
parrot
party
pass
patch
path
patient
patrol
pattern
pause
pave
payment
peace
peanut
pear
peasant
pelican
pen
penalty
pencil
people
pepper
perfect
permit
person
pet
phone
photo
phrase
physical
piano
picnic
picture
piece
pig
pigeon
pill
pilot
pink
pioneer
pipe
pistol
pitch
pizza
place
planet
plastic
plate
play
please
pledge
pluck
plug
plunge
poem
poet
point
polar
pole
police
pond
pony
pool
popular
portion
position
possible
post
potato
pottery
poverty
powder
power
practice
praise
predict
prefer
prepare
present
pretty
prevent
price
pride
primary
print
priority
prison
private
prize
problem
process
produce
profit
program
project
promote
proof
property
prosper
protect
proud
provide
public
pudding
pull
pulp
pulse
pumpkin
punch
pupil
puppy
purchase
purity
purpose
purse
push
put
puzzle
pyramid
quality
quantum
quarter
question
quick
quit
quiz
quote
rabbit
raccoon
race
rack
radar
radio
rail
rain
raise
rally
ramp
ranch
random
range
rapid
rare
rate
rather
raven
raw
razor
ready
real
reason
rebel
rebuild
recall
receive
recipe
record
recycle
reduce
reflect
reform
refuse
region
regret
regular
reject
relax
release
relief
rely
remain
remember
remind
remove
render
renew
rent
reopen
repair
repeat
replace
report
require
rescue
resemble
resist
resource
response
result
retire
retreat
return
reunion
reveal
review
reward
rhythm
rib
ribbon
rice
rich
ride
ridge
rifle
right
rigid
ring
riot
ripple
risk
ritual
rival
river
road
roast
robot
robust
rocket
romance
roof
rookie
room
rose
rotate
rough
round
route
royal
rubber
rude
rug
rule
run
runway
rural
sad
saddle
sadness
safe
sail
salad
salmon
salon
salt
salute
same
sample
sand
satisfy
satoshi
sauce
sausage
save
say
scale
scan
scare
scatter
scene
scheme
school
science
scissors
scorpion
scout
scrap
screen
script
scrub
sea
search
season
seat
second
secret
section
security
seed
seek
segment
select
sell
seminar
senior
sense
sentence
series
service
session
settle
setup
seven
shadow
shaft
shallow
share
shed
shell
sheriff
shield
shift
shine
ship
shiver
shock
shoe
shoot
shop
short
shoulder
shove
shrimp
shrug
shuffle
shy
sibling
sick
side
siege
sight
sign
silent
silk
silly
silver
similar
simple
since
sing
siren
sister
situate
six
size
skate
sketch
ski
skill
skin
skirt
skull
slab
slam
sleep
slender
slice
slide
slight
slim
slogan
slot
slow
slush
small
smart
smile
smoke
smooth
snack
snake
snap
sniff
snow
soap
soccer
social
sock
soda
soft
solar
soldier
solid
solution
solve
someone
song
soon
sorry
sort
soul
sound
soup
source
south
space
spare
spatial
spawn
speak
special
speed
spell
spend
sphere
spice
spider
spike
spin
spirit
split
spoil
sponsor
spoon
sport
spot
spray
spread
spring
spy
square
squeeze
squirrel
stable
stadium
staff
stage
stairs
stamp
stand
start
state
stay
steak
steel
stem
step
stereo
stick
still
sting
stock
stomach
stone
stool
story
stove
strategy
street
strike
strong
struggle
student
stuff
stumble
style
subject
submit
subway
success
such
sudden
suffer
sugar
suggest
suit
summer
sun
sunny
sunset
super
supply
supreme
sure
surface
surge
surprise
surround
survey
suspect
sustain
swallow
swamp
swap
swarm
swear
sweet
swift
swim
swing
switch
sword
symbol
symptom
syrup
system
table
tackle
tag
tail
talent
talk
tank
tape
target
task
taste
tattoo
taxi
teach
team
tell
ten
tenant
tennis
tent
term
test
text
thank
that
theme
then
theory
there
they
thing
this
thought
three
thrive
throw
thumb
thunder
ticket
tide
tiger
tilt
timber
time
tiny
tip
tired
tissue
title
toast
tobacco
today
toddler
toe
together
toilet
token
tomato
tomorrow
tone
tongue
tonight
tool
tooth
top
topic
topple
torch
tornado
tortoise
toss
total
tourist
toward
tower
town
toy
track
trade
traffic
tragic
train
transfer
trap
trash
travel
tray
treat
tree
trend
trial
tribe
trick
trigger
trim
trip
trophy
trouble
truck
true
truly
trumpet
trust
truth
try
tube
tuition
tumble
tuna
tunnel
turkey
turn
turtle
twelve
twenty
twice
twin
twist
two
type
typical
ugly
umbrella
unable
unaware
uncle
uncover
under
undo
unfair
unfold
unhappy
uniform
unique
unit
universe
unknown
unlock
until
unusual
unveil
update
upgrade
uphold
upon
upper
upset
urban
urge
usage
use
used
useful
useless
usual
utility
vacant
vacuum
vague
valid
valley
valve
van
vanish
vapor
various
vast
vault
vehicle
velvet
vendor
venture
venue
verb
verify
version
very
vessel
veteran
viable
vibrant
vicious
victory
video
view
village
vintage
violin
virtual
virus
visa
visit
visual
vital
vivid
vocal
voice
void
volcano
volume
vote
voyage
wage
wagon
wait
walk
wall
walnut
want
warfare
warm
warrior
wash
wasp
waste
water
wave
way
wealth
weapon
wear
weasel
weather
web
wedding
weekend
weird
welcome
west
wet
whale
what
wheat
wheel
when
where
whip
whisper
wide
width
wife
wild
will
win
window
wine
wing
wink
winner
winter
wire
wisdom
wise
wish
witness
wolf
woman
wonder
wood
wool
word
work
world
worry
worth
wrap
wreck
wrestle
wrist
write
wrong
yard
year
yellow
you
young
youth
zebra
zero
zone
zoo`.split(`
`);var O=BigInt(4294967295),ce=BigInt(32);function ze(e,t=!1){return t?{h:Number(e&O),l:Number(e>>ce&O)}:{h:Number(e>>ce&O)|0,l:Number(e&O)|0}}function le(e,t=!1){let r=e.length,o=new Uint32Array(r),i=new Uint32Array(r);for(let n=0;n<r;n++){let{h:s,l:a}=ze(e[n],t);[o[n],i[n]]=[s,a]}return[o,i]}function ue(e){return e instanceof Uint8Array||ArrayBuffer.isView(e)&&e.constructor.name==="Uint8Array"&&"BYTES_PER_ELEMENT"in e&&e.BYTES_PER_ELEMENT===1}var j=e=>e?`"${e}" `:"";function g(e,t=""){if(typeof e!="number")throw new TypeError(j(t)+"expected number, got "+typeof e);if(!Number.isSafeInteger(e)||e<0)throw new RangeError(j(t)+"expected integer >= 0, got "+e);return e}function de(e,t=""){if(typeof e!="boolean")throw new TypeError(j(t)+"expected boolean, got type="+typeof e);return e}function C(e,t,r=""){if(ue(e)&&(t===void 0||e.length===t))return e;t!==void 0&&g(t,"length");let o=ue(e),i=t!==void 0?` of length ${t}`:"",n=o?`length=${e.length}`:`type=${typeof e}`,s=j(r)+"expected Uint8Array"+i+", got "+n;throw o?new RangeError(s):new TypeError(s)}var Re=(e,t)=>{if(e===null||typeof e!="object"||Array.isArray(e))throw new TypeError((t==="object"?"":`"${t}" `)+"expected object, got type="+typeof e)},fe=(e,t)=>{Re(e,t);let r=Object.getPrototypeOf(e);if(r!==Object.prototype&&r!==null)throw new TypeError(`"${t}" expected plain object`);if(Object.hasOwn(e,"__proto__"))throw new TypeError(`"${t}.__proto__" is not allowed`)};function M(e,t=!0){if(e.destroyed)throw new Error("hash was destroyed");if(t&&e.finished)throw new Error("digest() was already called")}function he(e,t){C(e,void 0,"output");let r=t.outputLen;if(!(e.length>=r))throw new RangeError('"output" expected length >= '+r)}function q(e){return new Uint32Array(e.buffer,e.byteOffset,Math.floor(e.byteLength/4))}function W(...e){for(let t=0;t<e.length;t++)e[t].fill(0)}var Ve=new Uint8Array(new Uint32Array([287454020]).buffer)[0]===68;function Ge(e){return e<<24&4278190080|e<<8&16711680|e>>>8&65280|e>>>24&255}function Ne(e){for(let t=0;t<e.length;t++)e[t]=Ge(e[t]);return e}var X=Ve?e=>e:Ne;function pe(e,t,r="opts"){return fe(e,"defaults"),t!==void 0&&fe(t,r),Object.assign(Object.create(null),e,t)}function be(e,t={}){if(typeof e!="function")throw new TypeError('"hashCons" expected function, got type='+typeof e);t=pe({},t,"info");let r=(i,n)=>e(n).update(i).digest(),o=e(void 0);return r.outputLen=o.outputLen,r.blockLen=o.blockLen,r.canXOF=o.canXOF,r.create=i=>e(i),Object.assign(r,t),Object.freeze(r)}var Me=BigInt(0),E=BigInt(1),qe=BigInt(2),We=BigInt(7),Xe=BigInt(256),Pe=BigInt(113),me=[],ye=[],we=[];for(let e=0,t=E,r=1,o=0;e<24;e++){[r,o]=[o,(2*r+3*o)%5],me.push(2*(5*o+r)),ye.push((e+1)*(e+2)/2%64);let i=Me;for(let n=0;n<7;n++)t=(t<<E^(t>>We)*Pe)%Xe,t&qe&&(i^=E<<(E<<BigInt(n))-E);we.push(i)}var ke=le(we,!0),Ke=ke[0],Je=ke[1],Ye=(e,t,r)=>e<<r|t>>>32-r,Qe=(e,t,r)=>t<<r|e>>>32-r,Ze=(e,t,r)=>t<<r-32|e>>>64-r,et=(e,t,r)=>e<<r-32|t>>>64-r,xe=(e,t,r)=>r>32?Ze(e,t,r):Ye(e,t,r),ge=(e,t,r)=>r>32?et(e,t,r):Qe(e,t,r),k=new Uint32Array(10);function tt(e,t=24){if(!(e instanceof Uint32Array))throw new TypeError('"s" expected Uint32Array(50), got type='+typeof e);if(e.length!==50)throw new RangeError('"s" expected Uint32Array(50), got length='+e.length);if(g(t,"rounds"),t<1||t>24)throw new Error('"rounds" expected integer 1..24');for(let r=24-t;r<24;r++){for(let n=0;n<10;n++)k[n]=e[n]^e[n+10]^e[n+20]^e[n+30]^e[n+40];for(let n=0;n<10;n+=2){let s=(n+8)%10,a=(n+2)%10,u=k[a],c=k[a+1],f=xe(u,c,1)^k[s],l=ge(u,c,1)^k[s+1];for(let d=0;d<50;d+=10)e[n+d]^=f,e[n+d+1]^=l}let o=e[2],i=e[3];for(let n=0;n<24;n++){let s=ye[n],a=xe(o,i,s),u=ge(o,i,s),c=me[n];o=e[c],i=e[c+1],e[c]=a,e[c+1]=u}for(let n=0;n<50;n+=10){let s=e[n],a=e[n+1],u=e[n+2],c=e[n+3];e[n]^=~e[n+2]&e[n+4],e[n+1]^=~e[n+3]&e[n+5],e[n+2]^=~e[n+4]&e[n+6],e[n+3]^=~e[n+5]&e[n+7],e[n+4]^=~e[n+6]&e[n+8],e[n+5]^=~e[n+7]&e[n+9],e[n+6]^=~e[n+8]&s,e[n+7]^=~e[n+9]&a,e[n+8]^=~s&u,e[n+9]^=~a&c}e[0]^=Ke[r],e[1]^=Je[r]}W(k)}var P=class e{state;pos=0;posOut=0;finished=!1;state32;destroyed=!1;blockLen;suffix;outputLen;canXOF;enableXOF=!1;rounds;constructor(t,r,o,i=!1,n=24){if(g(t,"blockLen"),g(r,"suffix"),g(n,"rounds"),de(i,"enableXOF"),this.blockLen=t,this.suffix=r,this.outputLen=o,this.enableXOF=i,this.canXOF=i,this.rounds=n,g(o,"outputLen"),!(0<t&&t<200))throw new Error('"blockLen" must be 1..199');this.state=new Uint8Array(200),this.state32=q(this.state)}clone(){return this._cloneInto()}keccak(){X(this.state32),tt(this.state32,this.rounds),X(this.state32),this.posOut=0,this.pos=0}update(t){M(this),C(t);let{blockLen:r,state:o,state32:i}=this,n=t.length,s=r%4===0&&t.byteOffset%4===0,a=r/4,u=s&&n>=r?q(t):void 0;for(let c=0;c<n;){if(u!==void 0&&this.pos===0&&c%4===0&&n-c>=r){for(let l=0,d=c/4;l<a;l++)i[l]^=u[d+l];c+=r,this.pos=r,this.keccak();continue}let f=Math.min(r-this.pos,n-c);for(let l=0;l<f;l++)o[this.pos++]^=t[c++];this.pos===r&&this.keccak()}return this}finish(){if(this.finished)return;this.finished=!0;let{state:t,suffix:r,pos:o,blockLen:i}=this;t[o]^=r,(r&128)!==0&&o===i-1&&this.keccak(),t[i-1]^=128,this.keccak()}writeInto(t){M(this,!1),C(t),this.finish();let r=this.state,{blockLen:o}=this;for(let i=0,n=t.length;i<n;){this.posOut>=o&&this.keccak();let s=Math.min(o-this.posOut,n-i);t.set(r.subarray(this.posOut,this.posOut+s),i),this.posOut+=s,i+=s}return t}xofInto(t){if(!this.enableXOF)throw new Error("XOF is not enabled");return this.writeInto(t)}xof(t){return g(t),this.xofInto(new Uint8Array(t))}digestInto(t){if(he(t,this),this.finished)throw new Error("digest() was already called");this.writeInto(t.length===this.outputLen?t:t.subarray(0,this.outputLen)),this.destroy()}digest(){let t=new Uint8Array(this.outputLen);return this.digestInto(t),t}destroy(){this.destroyed=!0,W(this.state)}_cloneInto(t){let{blockLen:r,suffix:o,outputLen:i,rounds:n,enableXOF:s}=this;return t||=new e(r,o,i,s,n),t.blockLen=r,t.state32.set(this.state32),t.pos=this.pos,t.posOut=this.posOut,t.finished=this.finished,t.rounds=n,t.suffix=o,t.outputLen=i,t.enableXOF=s,t.canXOF=this.canXOF,t.destroyed=this.destroyed,t}},rt=(e,t,r,o={})=>be(()=>new P(t,e,r),o);var ve=rt(1,136,32);globalThis.FORTYXVaultLib={entropyToMnemonic:ie,mnemonicToEntropy:N,validateMnemonic:se,wordlist:ae,keccak_256:ve};})();
/*! Bundled license information:

@noble/hashes/esm/utils.js:
  (*! noble-hashes - MIT License (c) 2022 Paul Miller (paulmillr.com) *)

@scure/base/lib/esm/index.js:
  (*! scure-base - MIT License (c) 2022 Paul Miller (paulmillr.com) *)

@scure/bip39/esm/index.js:
  (*! scure-bip39 - MIT License (c) 2022 Patricio Palladino, Paul Miller (paulmillr.com) *)
*/

/* ===== END VENDORED LIBRARY 2 ===== */
/* ===== BEGIN VENDORED LIBRARY 3 (bundled locally; no CDN, works offline) =====
 * @noble/curves 2.4.0 (secp256k1 only; its internal @noble/hashes sha256
 * dependency is bundled with it). Bundled with esbuild (iife, minified):
 *   import { secp256k1 } from '@noble/curves/secp256k1.js'
 *   globalThis.FORTYXCurves = { secp256k1 }
 * Cross-checked byte-for-byte against the chain's ECDSA fixed test
 * vectors (docs/NATIVE_ECDSA_DESIGN_20261128.md section 9): public key,
 * address derivation and the deterministic low-s signature all match.
 */
(()=>{var gn=e=>e/2**32|0,yn=e=>e>>>0;function Be(e,t,r,n){let o=gn(r),s=yn(r);e.setUint32(t,n?s:o,n),e.setUint32(t+4,n?o:s,n)}function It(e){return e instanceof Uint8Array||ArrayBuffer.isView(e)&&e.constructor.name==="Uint8Array"&&"BYTES_PER_ELEMENT"in e&&e.BYTES_PER_ELEMENT===1}var Xt=e=>e?`"${e}" `:"";function G(e,t=""){if(typeof e!="number")throw new TypeError(Xt(t)+"expected number, got "+typeof e);if(!Number.isSafeInteger(e)||e<0)throw new RangeError(Xt(t)+"expected integer >= 0, got "+e);return e}function Y(e,t,r=""){if(It(e)&&(t===void 0||e.length===t))return e;t!==void 0&&G(t,"length");let n=It(e),o=t!==void 0?` of length ${t}`:"",s=n?`length=${e.length}`:`type=${typeof e}`,c=Xt(r)+"expected Uint8Array"+o+", got "+s;throw n?new RangeError(c):new TypeError(c)}function Ht(e){if(typeof e!="function"||typeof e.create!="function")throw new TypeError("expected hash wrapped by utils.createHasher");if(G(e.outputLen),G(e.blockLen),e.outputLen<1||e.blockLen<1)throw new Error("hash blockLen / outputLen must be >= 1")}var wn=(e,t)=>{if(e===null||typeof e!="object"||Array.isArray(e))throw new TypeError((t==="object"?"":`"${t}" `)+"expected object, got type="+typeof e)},ve=(e,t)=>{wn(e,t);let r=Object.getPrototypeOf(e);if(r!==Object.prototype&&r!==null)throw new TypeError(`"${t}" expected plain object`);if(Object.hasOwn(e,"__proto__"))throw new TypeError(`"${t}.__proto__" is not allowed`)};function bt(e,t=!0){if(e.destroyed)throw new Error("hash was destroyed");if(t&&e.finished)throw new Error("digest() was already called")}function Lt(e,t){Y(e,void 0,"output");let r=t.outputLen;if(!(e.length>=r))throw new RangeError('"output" expected length >= '+r)}function St(...e){for(let t=0;t<e.length;t++)e[t].fill(0)}function Dt(e){return new DataView(e.buffer,e.byteOffset,e.byteLength)}function z(e,t){return e<<32-t|e>>>t}var Oe=typeof Uint8Array.from([]).toHex=="function"&&typeof Uint8Array.fromHex=="function",mn=Array.from({length:256},(e,t)=>t.toString(16).padStart(2,"0"));function Ut(e){if(Y(e),Oe)return e.toHex();let t="";for(let r=0;r<e.length;r++)t+=mn[e[r]];return t}function Se(e){return e>=48&&e<=57?e-48:e>=65&&e<=70?e-55:e>=97&&e<=102?e-87:void 0}function Qt(e){if(typeof e!="string")throw new TypeError("hex string expected, got "+typeof e);if(Oe)try{return Uint8Array.fromHex(e)}catch(o){throw o instanceof SyntaxError?new RangeError(o.message):o}let t=e.length,r=t/2;if(t%2)throw new RangeError("hex string expected, got unpadded hex of length "+t);let n=new Uint8Array(r);for(let o=0,s=0;o<r;o++,s+=2){let c=Se(e.charCodeAt(s)),a=Se(e.charCodeAt(s+1));if(c===void 0||a===void 0){let i=e[s]+e[s+1];throw new RangeError('hex string expected, got non-hex character "'+i+'" at index '+s)}n[o]=c*16+a}return n}function Re(...e){let t=0;for(let n=0;n<e.length;n++){let o=e[n];Y(o),t+=o.length}let r=new Uint8Array(t);for(let n=0,o=0;n<e.length;n++){let s=e[n];r.set(s,o),o+=s.length}return r}function En(e,t,r="opts"){return ve(e,"defaults"),t!==void 0&&ve(t,r),Object.assign(Object.create(null),e,t)}function Te(e,t={}){if(typeof e!="function")throw new TypeError('"hashCons" expected function, got type='+typeof e);t=En({},t,"info");let r=(o,s)=>e(s).update(o).digest(),n=e(void 0);return r.outputLen=n.outputLen,r.blockLen=n.blockLen,r.canXOF=n.canXOF,r.create=o=>e(o),Object.assign(r,t),Object.freeze(r)}function Ae(e=32){G(e,"bytesLength");let t=typeof globalThis=="object"?globalThis.crypto:null;if(typeof t?.getRandomValues!="function")throw new Error("crypto.getRandomValues must be defined");if(e>65536)throw new RangeError(`"bytesLength" expected <= 65536, got ${e}`);return t.getRandomValues(new Uint8Array(e))}var _e=e=>({oid:Uint8Array.from([6,9,96,134,72,1,101,3,4,2,e])});function Fe(e,t,r){return e&t^~e&r}function Ie(e,t,r){return e&t^e&r^t&r}var Nt=class{blockLen;outputLen;canXOF=!1;padOffset;isLE;buffer;view;finished=!1;length=0;pos=0;destroyed=!1;constructor(t,r,n,o){this.blockLen=t,this.outputLen=r,this.padOffset=n,this.isLE=o,this.buffer=new Uint8Array(t),this.view=Dt(this.buffer)}update(t){bt(this),Y(t);let{view:r,buffer:n,blockLen:o}=this,s=t.length,c=!1;for(let a=0;a<s;){let i=Math.min(o-this.pos,s-a);if(i===o){let d=Dt(t);for(;o<=s-a;a+=o)this.process(d,a);c=!0;continue}n.set(a===0&&i===s?t:t.subarray(a,a+i),this.pos),this.pos+=i,a+=i,this.pos===o&&(this.process(r,0),this.pos=0,c=!0)}return this.length+=t.length,c&&this.roundClean(),this}digestInto(t){bt(this),Lt(t,this),this.finished=!0;let{buffer:r,view:n,blockLen:o,isLE:s}=this,{pos:c}=this;r[c++]=128,r.fill(0,c),this.padOffset>o-c&&(this.process(n,0),r.fill(0)),Be(n,o-8,this.length*8,s),this.process(n,0),this.roundClean();let a=t===r?n:Dt(t),i=this.outputLen,d=i/4,l=this.get();if(i%4||d>l.length)throw new Error("invalid outputLen");for(let p=0;p<d;p++)a.setUint32(4*p,l[p],s)}digest(){let{buffer:t,outputLen:r}=this;this.digestInto(t);let n=t.slice(0,r);return this.destroy(),n}_cloneIntoMeta(t){let{buffer:r,length:n,finished:o,destroyed:s,pos:c}=this;return t.destroyed=s,t.finished=o,t.length=n,t.pos=c,c&&t.buffer.set(r),t}clone(){return this._cloneInto()}},He=Uint32Array.from([1779033703,3144134277,1013904242,2773480762,1359893119,2600822924,528734635,1541459225]);var Bn=Uint32Array.from([1116352408,1899447441,3049323471,3921009573,961987163,1508970993,2453635748,2870763221,3624381080,310598401,607225278,1426881987,1925078388,2162078206,2614888103,3248222580,3835390401,4022224774,264347078,604807628,770255983,1249150122,1555081692,1996064986,2554220882,2821834349,2952996808,3210313671,3336571891,3584528711,113926993,338241895,666307205,773529912,1294757372,1396182291,1695183700,1986661051,2177026350,2456956037,2730485921,2820302411,3259730800,3345764771,3516065817,3600352804,4094571909,275423344,430227734,506948616,659060556,883997877,958139571,1322822218,1537002063,1747873779,1955562222,2024104815,2227730452,2361852424,2428436474,2756734187,3204031479,3329325298]),nt=new Uint32Array(64),Jt=class extends Nt{A=0;B=0;C=0;D=0;E=0;F=0;G=0;H=0;constructor(t,r){super(64,t,8,!1),this.A=r[0]|0,this.B=r[1]|0,this.C=r[2]|0,this.D=r[3]|0,this.E=r[4]|0,this.F=r[5]|0,this.G=r[6]|0,this.H=r[7]|0}get(){let{A:t,B:r,C:n,D:o,E:s,F:c,G:a,H:i}=this;return[t,r,n,o,s,c,a,i]}set(t,r,n,o,s,c,a,i){this.A=t|0,this.B=r|0,this.C=n|0,this.D=o|0,this.E=s|0,this.F=c|0,this.G=a|0,this.H=i|0}_cloneInto(t){return(t||=new this.constructor).set(...this.get()),this._cloneIntoMeta(t)}process(t,r){for(let p=0;p<16;p++,r+=4)nt[p]=t.getUint32(r,!1);for(let p=16;p<64;p++){let B=nt[p-15],x=nt[p-2],v=z(B,7)^z(B,18)^B>>>3,R=z(x,17)^z(x,19)^x>>>10;nt[p]=R+nt[p-7]+v+nt[p-16]|0}let{A:n,B:o,C:s,D:c,E:a,F:i,G:d,H:l}=this;for(let p=0;p<64;p++){let B=z(a,6)^z(a,11)^z(a,25),x=l+B+Fe(a,i,d)+Bn[p]+nt[p]|0,R=(z(n,2)^z(n,13)^z(n,22))+Ie(n,o,s)|0;l=d,d=i,i=a,a=c+x|0,c=s,s=o,o=n,n=x+R|0}n=n+this.A|0,o=o+this.B|0,s=s+this.C|0,c=c+this.D|0,a=a+this.E|0,i=i+this.F|0,d=d+this.G|0,l=l+this.H|0,this.set(n,o,s,c,a,i,d,l)}roundClean(){St(nt)}destroy(){this.destroyed=!0,this.set(0,0,0,0,0,0,0,0),St(this.buffer)}},te=class extends Jt{constructor(){super(32,He)}};var Le=Te(()=>new te,_e(1));function jt(e,t,r=()=>{}){if(!Array.isArray(e))throw new TypeError(`"${t}" expected array, got type=${typeof e}`);for(let n=0;n<e.length;n++)r(e[n],`${t}[${n}]`);return e}var N=(e,t,r)=>Y(e,t,r),ee=G;function Ue(e,t=""){if(typeof e!="string"){let r=t&&`"${t}" `;throw new TypeError(r+"expected string, got type="+typeof e)}return e}function rt(e,t="object"){if(e===null||typeof e!="object"||Array.isArray(e))throw new TypeError(t==="object"?"expected valid options object":`"${t}" expected object, got type=${typeof e}`);return e}function at(e,t){if(typeof e!="function")throw new TypeError(`"${t}" is invalid: expected function, got ${typeof e}`);return e}var ne=Ut,X=(...e)=>Re(...e),kt=e=>Qt(e),xt=It,Ct=e=>Ae(e),qt=BigInt(0),De=BigInt(1),vn=e=>e?`"${e}" `:"";function $(e,t=""){if(typeof e!="boolean")throw new TypeError(vn(t)+"expected boolean, got type="+typeof e);return e}function Mt(e){if(typeof e=="bigint"){if(!ot(e))throw new RangeError("positive bigint expected, got "+e)}else ee(e);return e}function dt(e,t=""){if(typeof e!="number"){let r=t&&`"${t}" `;throw new TypeError(r+"expected number, got type="+typeof e)}if(!Number.isSafeInteger(e)){let r=t&&`"${t}" `;throw new RangeError(r+"expected safe integer, got "+e)}}function Ot(e){let t=Mt(e).toString(16);return t.length&1?"0"+t:t}function Ne(e){if(typeof e!="string")throw new TypeError("hex string expected, got "+typeof e);return e===""?qt:BigInt("0x"+e)}function P(e){return Ne(Ut(e))}function re(e){return Ne(Ut(Sn(Y(e)).reverse()))}function Zt(e,t){if(G(t),t===0)throw new Error("zero output length is invalid");e=Mt(e);let r=t*2,n=e.toString(16);if(n.length>r)throw new RangeError("number is too large");return Qt(n.padStart(r,"0"))}function oe(e,t){return Zt(e,t).reverse()}function Sn(e){return Uint8Array.from(N(e))}function ot(e){return typeof e=="bigint"&&qt<=e}function se(e,t,r){return ot(e)&&ot(t)&&ot(r)&&t<=e&&e<r}function ie(e,t,r,n){if(!se(t,r,n))throw new RangeError("expected valid "+e+": "+r+" <= n < "+n+", got "+t)}function gt(e){if(e<qt)throw new Error("expected non-negative bigint, got "+e);return e===qt?0:e.toString(2).length}var Rt=e=>(dt(e,"n"),(De<<BigInt(e))-De);function qe(e,t,r){if(G(e,"hashLen"),G(t,"qByteLen"),typeof r!="function")throw new TypeError("hmacFn must be a function");let n=S=>new Uint8Array(S),o=Uint8Array.of(),s=Uint8Array.of(0),c=Uint8Array.of(1),a=1e3,i=n(e),d=n(e),l=0,p=()=>{i.fill(1),d.fill(0),l=0},B=(...S)=>r(d,X(i,...S)),x=(S=o)=>{d=B(s,S),i=B(),S.length!==0&&(d=B(c,S),i=B())},v=()=>{if(l++>=a)throw new Error("drbg: tried max amount of iterations");let S=0,A=[];for(;S<t;){i=B();let L=i.slice();A.push(L),S+=i.length}return X(...A)};return(S,A)=>{p(),x(S);let L;for(;(L=A(v()))===void 0;)x();return p(),L}}function st(e,t={},r={},n="object"){rt(e,n),rt(t,"fields"),rt(r,"optFields");function o(c,a,i){let d=n==="object"?`param "${String(c)}"`:`"${n}.${String(c)}"`,l=e[c];if(!Object.hasOwn(e,c)&&(i?l!==void 0:a!=="function"))throw new TypeError(`${d} is invalid: expected own property`);if(i&&l===void 0)return;let p=typeof l;if(p!==a||l===null)throw new TypeError(`${d} is invalid: expected ${a}, got ${p}`)}let s=(c,a)=>Object.entries(c).forEach(([i,d])=>o(i,d,a));s(t,!1),s(r,!0)}var q=BigInt(0),F=BigInt(1),it=BigInt(2),Me=BigInt(3),ce=BigInt(4),Ze=BigInt(5),On=BigInt(7),ze=BigInt(8),Rn=BigInt(9),Tn=BigInt(15),Ye=BigInt(16),An=BigInt("0x10000000000000000");function C(e,t){if(t<=q)throw new Error("mod: expected positive modulus, got "+t);let r=e%t;return r>=q?r:t+r}function $e(e,t,r){if(r<=F)throw new Error("pow: expected modulus > 1, got "+r);if(typeof t!="bigint")throw new TypeError("invalid exponent: expected bigint, got "+typeof t);if(t<q)throw new Error("invalid exponent, negatives unsupported");if(t===q)return F;if(t===F)return e;let n=e%r;if(n<q&&(n+=r),t<An){let a=F;for(;t>q;)t&F&&(a=a*n%r),n=n*n%r,t>>=F;return a}let o=[];for(;t>q;)o.push(Number(t&Tn)),t>>=ce;let s=new Array(16);s[0]=F,s[1]=n;for(let a=2;a<16;a++)s[a]=s[a-1]*n%r;let c=s[o[o.length-1]];for(let a=o.length-2;a>=0;a--){c=c*c%r,c=c*c%r,c=c*c%r,c=c*c%r;let i=o[a];i!==0&&(c=c*s[i]%r)}return c}function M(e,t,r){if(r<=F)throw new Error("pow2: expected modulus > 1, got "+r);if(t<q)throw new Error("pow2: expected non-negative exponent, got "+t);let n=e;for(;t-- >q;)n*=n,n%=r;return n}function je(e,t){if(e===q)throw new Error("invert: expected non-zero number");if(t<=F)throw new Error("invert: expected modulus > 1, got "+t);let r=C(e,t),n=t,o=q,s=F;for(;r!==q;){let a=n/r,i=n-r*a,d=o-s*a;n=r,r=i,o=s,s=d}if(n!==F)throw new Error("invert: does not exist");return C(o,t)}function Pe(e,t){if(t<=F)throw new Error("invertCt: expected prime modulus > 1, got "+t);let r=C(e,t);if(r===q)throw new Error("invertCt: expected non-zero number");let n=$e(r,t-it,t);if(C(r*n,t)!==F)throw new Error("invertCt: does not exist");return n}function fe(e,t,r){let n=e;if(!n.eql(n.sqr(t),r))throw new Error("Cannot find square root")}function ae(e,t){if((e&F)===q)throw new Error(t+": expected odd modulus, got "+e)}function Ke(e,t){let r=e,n=(r.ORDER+F)/ce,o=r.pow(t,n);return fe(r,o,t),o}function _n(e,t){let r=e,n=(r.ORDER-Ze)/ze,o=r.mul(t,it),s=r.pow(o,n),c=r.mul(t,s),a=r.mul(r.mul(c,it),s),i=r.mul(c,r.sub(a,r.ONE));return fe(r,i,t),i}function Fn(e){let t=wt(e),r=We(e),n=r(t,t.neg(t.ONE)),o=r(t,n),s=r(t,t.neg(n)),c=(e+On)/Ye;return((a,i)=>{let d=a,l=d.pow(i,c),p=d.mul(l,n),B=d.mul(l,o),x=d.mul(l,s),v=d.eql(d.sqr(p),i),R=d.eql(d.sqr(B),i);l=d.cmov(l,p,v),p=d.cmov(x,B,R);let S=d.eql(d.sqr(p),i),A=d.cmov(l,p,S);return fe(d,A,i),A})}function We(e){if(e<Me)throw new Error("sqrt is not defined for small field");ae(e,"tonelliShanks");let t=e-F,r=0;for(;t%it===q;)t/=it,r++;let n=it,o=wt(e);for(;ke(o,n)===1;)if(n++>1e3)throw new Error("Cannot find square root: probably non-prime P");if(r===1)return Ke;let s=o.pow(n,t),c=(t+F)/it;return function(i,d){let l=i;if(l.is0(d))return d;if(ke(l,d)!==1)throw new Error("Cannot find square root");let p=r,B=l.mul(l.ONE,s),x=l.pow(d,t),v=l.pow(d,c);for(;!l.eql(x,l.ONE);){if(l.is0(x))throw new Error("Cannot find square root: probably non-prime P");let R=1,S=l.sqr(x);for(;!l.eql(S,l.ONE);)if(R++,S=l.sqr(S),R===p)throw new Error("Cannot find square root");let A=F<<BigInt(p-R-1),L=l.pow(B,A);p=R,B=l.sqr(L),x=l.mul(x,B),v=l.mul(v,L)}return v}}function In(e){return ae(e,"Fp.sqrt"),e%ce===Me?Ke:e%ze===Ze?_n:e%Ye===Rn?Fn(e):We(e)}var Hn=["create","isValid","is0","neg","inv","sqrt","sqr","eql","add","sub","mul","pow","div","addN","subN","mulN","sqrN"];function yt(e){if(rt(e,"field"),typeof e.ORDER!="bigint")throw new TypeError('param "ORDER" is invalid: expected bigint, got '+typeof e.ORDER);dt(e.BYTES,"BYTES"),dt(e.BITS,"BITS");for(let t of Hn)at(e[t],"field."+t);if(e.BYTES<1||e.BITS<1)throw new Error("invalid field: expected BYTES/BITS > 0");if(e.ORDER<=F)throw new Error("invalid field: expected ORDER > 1, got "+e.ORDER);return e}function de(e,t,r=!1){yt(e),jt(t,"nums"),$(r,"passZero");let n=e,o=new Array(t.length).fill(r?n.ZERO:void 0),s=t.reduce((a,i,d)=>n.is0(i)?a:(o[d]=a,n.mul(a,i)),n.ONE),c=n.inv(s);return t.reduceRight((a,i,d)=>n.is0(i)?a:(o[d]=n.mul(a,o[d]),n.mul(a,i)),c),o}function ke(e,t){yt(e);let r=e;ae(r.ORDER,"FpLegendre");let n=(r.ORDER-F)/it,o=r.pow(t,n),s=r.eql(o,r.ONE),c=r.eql(o,r.ZERO),a=r.eql(o,r.neg(r.ONE));if(!s&&!c&&!a)throw new Error("invalid Legendre symbol result");return s?1:c?0:-1}function Ln(e,t){if(t!==void 0&&ee(t),e<=q)throw new Error("invalid n length: expected positive n, got "+e);if(t!==void 0&&t<1)throw new Error("invalid n length: expected positive bit length, got "+t);let r=gt(e);if(t!==void 0&&t<r)throw new Error(`invalid n length: expected nBitLength (${t}) >= bitLen(n) (${r})`);let n=t!==void 0?t:r,o=Math.ceil(n/8);return{nBitLength:n,nByteLength:o}}var Ce=new WeakMap,zt=class{ORDER;BITS;BYTES;isLE;ZERO=q;ONE=F;_lengths;_mod;constructor(t,r={}){if(t<=F)throw new Error("invalid field: expected ORDER > 1, got "+t);let n;this.isLE=!1,r!=null&&typeof r=="object"&&(typeof r.BITS=="number"&&(n=r.BITS),typeof r.sqrt=="function"&&Object.defineProperty(this,"sqrt",{value:r.sqrt,enumerable:!0}),typeof r.isLE=="boolean"&&(this.isLE=r.isLE),r.allowedLengths&&(this._lengths=Object.freeze(r.allowedLengths.slice())),typeof r.modFromBytes=="boolean"&&(this._mod=r.modFromBytes));let{nBitLength:o,nByteLength:s}=Ln(t,n);if(s>2048)throw new Error("invalid field: expected ORDER of <= 2048 bytes");this.ORDER=t,this.BITS=o,this.BYTES=s,Object.freeze(this)}create(t){return C(t,this.ORDER)}isValid(t){if(typeof t!="bigint")throw new TypeError("invalid field element: expected bigint, got "+typeof t);return q<=t&&t<this.ORDER}is0(t){return t===q}isValidNot0(t){return!this.is0(t)&&this.isValid(t)}isOdd(t){return(t&F)===F}neg(t){return C(-t,this.ORDER)}eql(t,r){return t===r}sqr(t){return C(t*t,this.ORDER)}add(t,r){return C(t+r,this.ORDER)}sub(t,r){return C(t-r,this.ORDER)}mul(t,r){return C(t*r,this.ORDER)}pow(t,r){return $e(t,r,this.ORDER)}div(t,r){return C(t*je(r,this.ORDER),this.ORDER)}sqrN(t){return t*t}addN(t,r){return t+r}subN(t,r){return t-r}mulN(t,r){return t*r}inv(t){return je(t,this.ORDER)}sqrt(t){let r=Ce.get(this);return r||Ce.set(this,r=In(this.ORDER)),r(this,t)}toBytes(t){return this.isLE?oe(t,this.BYTES):Zt(t,this.BYTES)}fromBytes(t,r=!1){N(t);let{_lengths:n,BYTES:o,isLE:s,ORDER:c,_mod:a}=this;if(n){if(t.length<1||!n.includes(t.length)||t.length>o)throw new Error("Field.fromBytes: expected "+n+" bytes, got "+t.length);let d=new Uint8Array(o);d.set(t,s?0:d.length-t.length),t=d}if(t.length!==o)throw new Error("Field.fromBytes: expected "+o+" bytes, got "+t.length);let i=s?re(t):P(t);if(a&&(i=C(i,c)),!r&&!this.isValid(i))throw new Error("invalid field element: outside of range 0..ORDER");return i}invertBatch(t){return de(this,t,!0)}cmov(t,r,n){return $(n,"condition"),n?r:t}};function wt(e,t={}){return Object.freeze(zt.prototype),new zt(e,t)}function Ve(e){if(typeof e!="bigint")throw new Error("field order must be bigint");if(e<=F)throw new Error("field order must be greater than 1");let t=gt(e-F);return Math.ceil(t/8)}function Yt(e){let t=Ve(e);return t+Math.ceil(t/2)}function $t(e,t,r=!1){N(e);let n=e.length,o=Ve(t),s=Math.max(Yt(t),16);if(n<s||n>1024)throw new Error("expected "+s+"-1024 bytes of input, got "+n);let c=r?re(e):P(e),a=C(c,t-F)+F;return r?oe(a,o):Zt(a,o)}var he=BigInt(0),Tt=BigInt(1),Dn=BigInt(4),ue=16,Ge=128,Un=5,Xe=2**31;function mt(e){let t=e;if(typeof t!="function")throw new TypeError('"Point" expected constructor, got type='+typeof e);at(t.fromAffine,"Point.fromAffine"),at(t.fromBytes,"Point.fromBytes"),at(t.fromHex,"Point.fromHex"),rt(t.BASE,"Point.BASE"),rt(t.ZERO,"Point.ZERO"),yt(t.Fp),yt(t.Fn)}function Je(e,t){mt(e),tn(t,e);let r=de(e.Fp,t.map(n=>n.Z));return t.map((n,o)=>e.fromAffine(n.toAffine(r[o])))}function Nn(e,t,r=1){if(!Number.isSafeInteger(e)||e<r||e>t)throw new Error("invalid window size, expected ["+r+".."+t+"], got W="+e)}function qn(e,t){let r=e*(4*t+128);if(r>Xe)throw new Error("invalid window size: table would need ~"+Math.ceil(r/2**20)+" MiB, max "+Xe/2**20+" MiB")}function pe(e,t){if(e!==void 0){at(e,"randomBytes");try{let r=e(t);if(!xt(r)||r.length!==t)return}catch{return}return e}}function tn(e,t){jt(e,"points"),e.forEach((r,n)=>{if(!(r instanceof t))throw new Error("invalid point at index "+n)})}function jn(e,t,r){if(!Array.isArray(e))throw new Error("array of scalars expected");e.forEach((n,o)=>{if(!(r===void 0?t.isValid(n):ot(n)&&n<r))throw new Error("invalid scalar at index "+o)})}var en=new WeakMap;function le(e){return en.get(e)||1}function kn(e,t){let r=e.double(),n=[e];for(let o=1;o<t;o++)n.push(n[o-1].add(r));return n}function Cn(e,t){let r=2**t,n=r/2,o=BigInt(r-1),s=[];for(;e>he;){let c=0;e&Tt&&(c=Number(e&o),c>=n&&(c-=r),e-=BigInt(c)),s.push(c),e>>=Tt}return s}function Mn(e,t,r){let n=2**t,o=n/2,s=BigInt(n-1),c=BigInt(t),a=[];for(let i=0;i<r;i++){let d=Number(e&s);e>>=c,d>o&&(d-=n,e+=Tt),a.push(d)}if(e!==he)throw new Error("invalid wnaf");return a}function Zn(e,t,r){let n=0;for(let s of r)n=Math.max(n,s.length);let o=e;for(let s=n-1;s>=0;s--){s!==n-1&&(o=o.double());for(let c=0;c<r.length;c++){let a=r[c][s];if(a){let i=t[c][Math.abs(a)-1>>1];o=o.add(a<0?i.negate():i)}}}return o}var Pt=class{Point;BASE;ZERO;randomBytes;wnafPrecomputes=new WeakMap;baseCanBeBlinded;bits;constructor(t,r){mt(t),this.randomBytes=pe(r,ue),this.Point=t,this.BASE=t.BASE,this.ZERO=t.ZERO,this.bits=t.Fn.BITS}buildWnafTable(t,r,n){let o=Math.ceil(n/r)+1,s=2**(r-1),c=[],a=t;for(let i=0;i<o;i++){let d=a;for(let l=0;l<s;l++)c.push(d),d=d.add(a);a=c[c.length-1].double()}return{W:r,bits:n,windows:o,comp:c}}wnafCachedCT(t,r){let{W:n,windows:o,comp:s}=t,c=2**(n-1),a=Mn(r,n,o),i=this.ZERO,d=this.BASE;for(let l=0;l<o;l++){let p=a[l],B=l*c,x=Math.abs(p)-1,v=s[B];for(let S=1;S<c;S++)v=S===x?s[B+S]:v;let R=v.negate();p===0?d=d.add(s[B]):i=i.add(p<0?R:v)}return{p:i,f:d}}getWnafPrecomputes(t,r,n,o){let s=this.wnafPrecomputes.get(r),c=s?.find(a=>a.W===t&&a.bits===n);return c||(c=this.buildWnafTable(r,t,n),typeof o=="function"&&(c={...c,comp:o(c.comp)}),s||(s=[],this.wnafPrecomputes.set(r,s)),s.push(c)),c}assertPoint(t){if(!(t instanceof this.Point))throw new TypeError('"point" expected Point instance, got type='+typeof t)}validateMulInput(t,r){if(this.assertPoint(t),!se(r,Tt,this.Point.Fn.ORDER))throw new Error("invalid scalar")}runCT(t,r,n,o){let s=le(t);return s===1?this.fixedWindowCT(t,r,n):this.wnafCachedCT(this.getWnafPrecomputes(s,t,n,o),r)}mulCT(t,r,n){return this.validateMulInput(t,r),this.runCT(t,r,this.bits,n)}mulCTBlinded(t,r,n){if(this.validateMulInput(t,r),this.randomBytes===void 0)throw new Error("randomBytes is required for scalar blinding");let o=this.Point.Fn.BITS+Ge,s=this.randomBytes(ue);if(!xt(s)||s.length!==ue)throw new Error("randomBytes returned invalid byte array");s[0]=s[0]&63|128;let c=r+P(s)*this.Point.Fn.ORDER;return this.runCT(t,c,o,n)}fixedWindowCT(t,r,n){let o=Un,s=1<<o,c=Rt(o),a=new Array(s);a[0]=this.ZERO;for(let l=1;l<s;l++)a[l]=a[l-1].add(t);let i=Math.ceil(n/o),d=this.ZERO;for(let l=i-1;l>=0;l--){if(l!==i-1)for(let x=0;x<o;x++)d=d.double();let p=Number(r>>BigInt(l*o)&c),B=a[0];for(let x=1;x<s;x++)B=x===p?a[x]:B;d=d.add(B)}return{p:d,f:d}}shouldBlind(t,r){return this.randomBytes===void 0?!1:r===Tt?!0:t!==this.BASE?!1:(this.baseCanBeBlinded===void 0&&(this.baseCanBeBlinded=this.mulUnsafe(this.BASE,this.Point.Fn.ORDER).is0()),this.baseCanBeBlinded)}mulSecret(t,r,n,o){return this.shouldBlind(t,n)?this.mulCTBlinded(t,r,o):this.mulCT(t,r,o)}mulUnsafe(t,r,n){if(this.assertPoint(t),!ot(r))throw new Error("invalid scalar");let o=le(t);if(o===1||r>=this.Point.Fn.ORDER)return Kt(this.Point,[t],[r],!0);let s=this.getWnafPrecomputes(o,t,this.bits,n);return this.wnafCachedCT(s,r).p}setWindowSize(t,r){this.assertPoint(t),Nn(r,this.bits);let n=Math.ceil((this.bits+Ge)/r)+1;qn(n*2**(r-1),this.Point.Fp.BYTES),en.set(t,r),this.wnafPrecomputes.delete(t)}hasWindowSize(t){return le(t)!==1}};function Kt(e,t,r,n=!1){if(mt(e),tn(t,e),$(n,"allowOversized"),jn(r,e.Fn,n?e.Fn.ORDER**Dn:void 0),t.length!==r.length)throw new Error("arrays of points and scalars must have equal length");let o=t.map(c=>kn(c,4)),s=r.map(c=>Cn(c,4));return Zn(e.ZERO,o,s)}function Qe(e,t,r){if(t){if(t.ORDER!==e)throw new Error("Field.ORDER must match order: Fp == p, Fn == n");return yt(t),t}else return wt(e,{isLE:r})}function nn(e,t,r={},n){if(e!=="weierstrass"&&e!=="edwards")throw new Error('expected curve type "weierstrass" or "edwards"');if(n===void 0&&(n=e==="edwards"),!t||typeof t!="object")throw new Error(`expected valid ${e} CURVE object`);st(r);for(let i of["p","n","h"]){let d=t[i];if(!(ot(d)&&d!==he))throw new Error(`CURVE.${i} must be positive bigint`)}let o=Qe(t.p,r.Fp,n),s=Qe(t.n,r.Fn,n),a=["Gx","Gy","a",e==="weierstrass"?"b":"d"];for(let i of a)if(!o.isValid(t[i]))throw new Error(`CURVE.${i} must be valid field element of CURVE.Fp`);return t=Object.freeze(Object.assign({},t)),{CURVE:t,Fp:o,Fn:s}}function rn(e,t){return function(n){let o=e(n);return{secretKey:o,publicKey:t(o)}}}var Wt=class{oHash;iHash;blockLen;outputLen;canXOF=!1;finished=!1;destroyed=!1;constructor(t,r){if(Ht(t),Y(r,void 0,"key"),this.iHash=t.create(),typeof this.iHash.update!="function")throw new Error("expected Hash instance");this.blockLen=this.iHash.blockLen,this.outputLen=this.iHash.outputLen;let n=this.blockLen,o=new Uint8Array(n);o.set(r.length>n?t.create().update(r).digest():r);for(let s=0;s<o.length;s++)o[s]^=54;this.iHash.update(o),this.oHash=t.create();for(let s=0;s<o.length;s++)o[s]^=106;this.oHash.update(o),St(o)}update(t){return bt(this),this.iHash.update(t),this}digestInto(t){bt(this),Lt(t,this),this.finished=!0;let r=t.subarray(0,this.outputLen);this.iHash.digestInto(r),this.oHash.update(r),this.oHash.digestInto(r),this.destroy()}digest(){let t=new Uint8Array(this.oHash.outputLen);return this.digestInto(t),t}_cloneInto(t){t||=Object.create(Object.getPrototypeOf(this),{});let{oHash:r,iHash:n,finished:o,destroyed:s,blockLen:c,outputLen:a,canXOF:i}=this;return t=t,t.finished=o,t.destroyed=s,t.blockLen=c,t.outputLen=a,t.canXOF=i,t.oHash=r._cloneInto(t.oHash),t.iHash=n._cloneInto(t.iHash),t}clone(){return this._cloneInto()}destroy(){this.destroyed=!0,this.oHash.destroy(),this.iHash.destroy()}},on=(()=>{let e=((t,r,n)=>new Wt(t,r).update(n).digest());return e.create=(t,r)=>new Wt(t,r),e})();var zn=BigInt(0),be=class extends Error{constructor(t=""){super(t)}},Q={Err:be,_tlv:{encode:(e,t)=>{let{Err:r}=Q;if(dt(e,"tag"),e<0||e>255)throw new r("tlv.encode: wrong tag");if(Ue(t,"data"),t.length&1)throw new r("tlv.encode: unpadded data");let n=t.length/2,o=Ot(n);if(o.length/2&128)throw new r("tlv.encode: long form length too big");let s=n>127?Ot(o.length/2|128):"";return Ot(e)+s+o+t},decode(e,t){let{Err:r}=Q;t=N(t,void 0,"DER data");let n=0;if(e<0||e>255)throw new r("tlv.decode: wrong tag");if(t.length<2||t[n++]!==e)throw new r("tlv.decode: wrong tlv");let o=t[n++],s=!!(o&128),c=0;if(!s)c=o;else{let i=o&127;if(!i)throw new r("tlv.decode(long): indefinite length not supported");if(i>4)throw new r("tlv.decode(long): byte length is too big");let d=t.subarray(n,n+i);if(d.length!==i)throw new r("tlv.decode: length bytes not complete");if(d[0]===0)throw new r("tlv.decode(long): zero leftmost byte");for(let l of d)c=c<<8|l;if(n+=i,c<128)throw new r("tlv.decode(long): not minimal encoding")}let a=t.subarray(n,n+c);if(a.length!==c)throw new r("tlv.decode: wrong value length");return{v:a,l:t.subarray(n+c)}}},_int:{encode(e){let{Err:t}=Q;if(Mt(e),e<zn)throw new t("integer: negative integers are not allowed");let r=Ot(e);if(Number.parseInt(r[0],16)&8&&(r="00"+r),r.length&1)throw new t("unexpected DER parsing assertion: unpadded hex");return r},decode(e){let{Err:t}=Q;if(e.length<1)throw new t("invalid signature integer: empty");if(e[0]&128)throw new t("invalid signature integer: negative");if(e.length>1&&e[0]===0&&!(e[1]&128))throw new t("invalid signature integer: unnecessary leading zero");return P(e)}},toSig(e,t){let{Err:r,_int:n,_tlv:o}=Q;if(t!==void 0&&(dt(t,"maxScalarBytes"),t<1))throw new r("invalid signature: maxScalarBytes must be positive");let s=N(e,void 0,"signature"),{v:c,l:a}=o.decode(48,s);if(a.length)throw new r("invalid signature: left bytes after parsing");let{v:i,l:d}=o.decode(2,c),{v:l,l:p}=o.decode(2,d);if(p.length)throw new r("invalid signature: left bytes after parsing");if(t!==void 0&&(i.length>t||l.length>t))throw new r("invalid signature: integer too large");return{r:n.decode(i),s:n.decode(l)}},hexFromSig(e){let{_tlv:t,_int:r}=Q;st(e,{r:"bigint",s:"bigint"},{},"sig");let n=t.encode(2,r.encode(e.r)),o=t.encode(2,r.encode(e.s)),s=n+o;return t.encode(48,s)}},Vt=(Object.freeze(Q._tlv),Object.freeze(Q._int),Object.freeze(Q));var sn=(e,t)=>(e+(e>=0?t:-t)/cn)/t;function Yn(e,t,r){ie("scalar",e,J,r);let[[n,o],[s,c]]=t,a=sn(c*e,r),i=sn(-o*e,r),d=e-a*n-i*s,l=-a*o-i*c,p=d<J,B=l<J;p&&(d=-d),B&&(l=-l);let x=Rt(Math.ceil(gt(r)/2))+ut;if(d<J||d>=x||l<J||l>=x)throw new Error("splitScalar (endomorphism): failed for k");return{k1neg:p,k1:d,k2neg:B,k2:l}}function ye(e){if(!["compact","recovered","der"].includes(e))throw new Error('Signature format must be "compact", "recovered", or "der"');return e}function xe(e,t){st(e);let r={};for(let n of Object.keys(t))r[n]=e[n]===void 0?t[n]:e[n];return $(r.lowS,"lowS"),$(r.prehash,"prehash"),r.format!==void 0&&ye(r.format),r}var J=BigInt(0),ut=BigInt(1),cn=BigInt(2),ge=BigInt(3),$n=BigInt(4);function fn(e,t={}){let r=nn("weierstrass",e,t),n=r.Fp,o=r.Fn,s=r.CURVE,{h:c,n:a}=s;st(t,{},{allowInfinityPoint:"boolean",clearCofactor:"function",isTorsionFree:"function",fromBytes:"function",toBytes:"function",endo:"object",randomBytes:"function"});let{endo:i,allowInfinityPoint:d,clearCofactor:l,isTorsionFree:p,fromBytes:B,toBytes:x}=t,v=t.randomBytes===void 0?Ct:t.randomBytes;if(i&&(!n.is0(s.a)||typeof i.beta!="bigint"||!Array.isArray(i.basises)))throw new Error('invalid endo: expected "beta": bigint and "basises": array');let R=i?{beta:i.beta,basises:i.basises.map(b=>[...b])}:void 0,S=dn(n,o);function A(){if(!n.isOdd)throw new Error("compression is not supported: Field does not have .isOdd()")}function L(b,f,u){if(f.is0()){if(!d)throw new Error("bad point: ZERO");return Uint8Array.of(0)}let{x:h,y:g}=f.toAffine(),y=n.toBytes(h);if($(u,"isCompressed"),u){A();let w=!n.isOdd(g);return X(an(w),y)}else return X(Uint8Array.of(4),y,n.toBytes(g))}function K(b){N(b,void 0,"Point");let{publicKey:f,publicKeyUncompressed:u}=S,h=b.length,g=b[0],y=b.subarray(1);if(d&&h===1&&g===0)return{x:n.ZERO,y:n.ZERO};if(h===f&&(g===2||g===3)){let w=n.fromBytes(y);if(!n.isValid(w))throw new Error("bad point: is not on curve, wrong x");let m=Et(w),E;try{E=n.sqrt(m)}catch(D){let I=D instanceof Error?": "+D.message:"";throw new Error("bad point: is not on curve, sqrt error"+I)}A();let T=n.isOdd(E);return(g&1)===1!==T&&(E=n.neg(E)),{x:w,y:E}}else if(h===u&&g===4){let w=n.BYTES,m=n.fromBytes(y.subarray(0,w)),E=n.fromBytes(y.subarray(w,w*2));if(!ht(m,E))throw new Error("bad point: is not on curve");return{x:m,y:E}}else throw new Error(`bad point: got length ${h}, expected compressed=${f} or uncompressed=${u}`)}let tt=x===void 0?L:x,lt=B===void 0?K:B,W=n.mul(s.b,ge),V=n.is0(s.a)?b=>n.ZERO:b=>n.mul(s.a,b);function Et(b){let f=n.sqr(b),u=n.mul(f,b);return n.add(n.add(u,n.mul(b,s.a)),s.b)}function ht(b,f){let u=n.sqr(f),h=Et(b);return n.eql(u,h)}if(!ht(s.Gx,s.Gy))throw new Error("bad curve params: generator point");let k=n.mul(n.pow(s.a,ge),$n),At=n.mul(n.sqr(s.b),BigInt(27));if(n.is0(n.add(k,At)))throw new Error("bad curve params: a or b");function ct(b,f,u=!1){if(!n.isValid(f)||u&&n.is0(f))throw new Error(`bad point coordinate ${b}`);return typeof f=="object"&&f!==null?n.create(f):f}function pt(b){if(!(b instanceof _))throw new Error("Weierstrass Point expected")}function _t(b){if(!R||!R.basises)throw new Error("no endo");return Yn(b,R.basises,o.ORDER)}function ft(b,f,u,h){if(!o.isValid(h))throw new RangeError("invalid scalar: out of range");if(R){let{k1neg:g,k1:y,k2neg:w,k2:m}=_t(h),E=new _(n.mul(u.X,R.beta),u.Y,u.Z);b.push(g?u.negate():u,w?E.negate():E),f.push(y,m)}else b.push(u),f.push(h)}let Ft=new WeakSet;class _{static BASE=new _(s.Gx,s.Gy,n.ONE);static ZERO=new _(n.ZERO,n.ONE,n.ZERO);static Fp=n;static Fn=o;X;Y;Z;constructor(f,u,h){this.X=ct("x",f),this.Y=ct("y",u,!0),this.Z=ct("z",h),Object.freeze(this)}static CURVE(){return s}static fromAffine(f){let{x:u,y:h}=f||{};if(!f||!n.isValid(u)||!n.isValid(h))throw new Error("invalid affine point");if(f instanceof _)throw new Error("projective point not allowed");return n.is0(u)&&n.is0(h)?_.ZERO:new _(u,h,n.ONE)}static fromBytes(f){let u=_.fromAffine(lt(N(f,void 0,"point")));return u.assertValidity(),u}static fromHex(f){return _.fromBytes(kt(f))}get x(){return this.toAffine().x}get y(){return this.toAffine().y}precompute(f=6,u=!0){return et.setWindowSize(this,f),u||this.multiply(ge),this}assertValidity(){let f=this;if(f.is0()){if(d&&n.is0(f.X)&&n.eql(f.Y,n.ONE)&&n.is0(f.Z))return;throw new Error("bad point: ZERO")}if(Ft.has(f))return;let{x:u,y:h}=f.toAffine();if(!n.isValid(u)||!n.isValid(h))throw new Error("bad point: x or y not field elements");if(!ht(u,h))throw new Error("bad point: equation left != right");if(!f.isTorsionFree())throw new Error("bad point: not in prime-order subgroup");Ft.add(f)}hasEvenY(){let{y:f}=this.toAffine();if(!n.isOdd)throw new Error("Field doesn't support isOdd");return!n.isOdd(f)}equals(f){pt(f);let{X:u,Y:h,Z:g}=this,{X:y,Y:w,Z:m}=f,E=n.eql(n.mul(u,m),n.mul(y,g)),T=n.eql(n.mul(h,m),n.mul(w,g));return E&&T}negate(){return new _(this.X,n.neg(this.Y),this.Z)}double(){let{X:f,Y:u,Z:h}=this,g=n.ZERO,y=n.ZERO,w=n.ZERO,m=n.mul(f,f),E=n.mul(u,u),T=n.mul(h,h),O=n.mul(f,u);return O=n.add(O,O),w=n.mul(f,h),w=n.add(w,w),g=V(w),y=n.mul(W,T),y=n.add(g,y),g=n.sub(E,y),y=n.add(E,y),y=n.mul(g,y),g=n.mul(O,g),w=n.mul(W,w),T=V(T),O=n.sub(m,T),O=V(O),O=n.add(O,w),w=n.add(m,m),m=n.add(w,m),m=n.add(m,T),m=n.mul(m,O),y=n.add(y,m),T=n.mul(u,h),T=n.add(T,T),m=n.mul(T,O),g=n.sub(g,m),w=n.mul(T,E),w=n.add(w,w),w=n.add(w,w),new _(g,y,w)}add(f){pt(f);let{X:u,Y:h,Z:g}=this,{X:y,Y:w,Z:m}=f,E=n.ZERO,T=n.ZERO,O=n.ZERO,D=n.mul(u,y),I=n.mul(h,w),j=n.mul(g,m),Z=n.add(u,h),H=n.add(y,w);Z=n.mul(Z,H),H=n.add(D,I),Z=n.sub(Z,H),H=n.add(u,g);let U=n.add(y,m);return H=n.mul(H,U),U=n.add(D,j),H=n.sub(H,U),U=n.add(h,g),E=n.add(w,m),U=n.mul(U,E),E=n.add(I,j),U=n.sub(U,E),O=V(H),E=n.mul(W,j),O=n.add(E,O),E=n.sub(I,O),O=n.add(I,O),T=n.mul(E,O),I=n.add(D,D),I=n.add(I,D),j=V(j),H=n.mul(W,H),I=n.add(I,j),j=n.sub(D,j),j=V(j),H=n.add(H,j),D=n.mul(I,H),T=n.add(T,D),D=n.mul(U,H),E=n.mul(Z,E),E=n.sub(E,D),D=n.mul(Z,I),O=n.mul(U,O),O=n.add(O,D),new _(E,T,O)}subtract(f){return pt(f),this.add(f.negate())}is0(){return this.equals(_.ZERO)}multiply(f){if(!o.isValidNot0(f))throw new RangeError("invalid scalar: out of range");let{p:u,f:h}=et.mulSecret(this,f,c,Bt);return Bt([u,h])[0]}multiplyUnsafe(f){let u=this,h=f;if(!o.isValid(h))throw new RangeError("invalid scalar: out of range");if(h===J||u.is0())return _.ZERO;if(h===ut)return u;if(et.hasWindowSize(this))return et.mulUnsafe(u,h,Bt);let g=[],y=[];return ft(g,y,u,h),Kt(_,g,y)}mulAddUnsafe(f,u,h){pt(u);let g=[],y=[];return ft(g,y,this,f),ft(g,y,u,h),Kt(_,g,y)}toAffine(f){let u=this,h=f;if(h!=null&&!n.isValid(h))throw new RangeError('"invertedZ" expected valid field element');let{X:g,Y:y,Z:w}=u;if(n.eql(w,n.ONE))return{x:g,y};let m=u.is0();h==null&&(h=m?n.ONE:n.inv(w));let E=n.mul(g,h),T=n.mul(y,h),O=n.mul(w,h);if(m)return{x:n.ZERO,y:n.ZERO};if(!n.eql(O,n.ONE))throw new Error("invZ was invalid");return{x:E,y:T}}isTorsionFree(){return c===ut?!0:p?p(_,this):et.mulUnsafe(this,a).is0()}clearCofactor(){return c===ut?this:l?l(_,this):this.multiplyUnsafe(c)}isSmallOrder(){return c===ut?this.is0():this.clearCofactor().is0()}toBytes(f=!0){return $(f,"isCompressed"),this.assertValidity(),tt(_,this,f)}toHex(f=!0){return ne(this.toBytes(f))}toString(){return`<Point ${this.is0()?"ZERO":this.toHex()}>`}}let Bt=b=>Je(_,b),et=new Pt(_,v);return et.bits>=6&&_.BASE.precompute(6),Object.freeze(_.prototype),Object.freeze(_),_}function an(e){return Uint8Array.of(e?2:3)}function dn(e,t){return{secretKey:t.BYTES,publicKey:1+e.BYTES,publicKeyUncompressed:1+2*e.BYTES,publicKeyHasPrefix:!0,signature:2*t.BYTES}}function Pn(e,t={}){mt(e);let{Fn:r}=e,n=t.randomBytes===void 0?Ct:t.randomBytes,o=Object.assign(dn(e.Fp,r),{seed:Math.max(Yt(r.ORDER),16)});function s(x){try{let v=r.fromBytes(x);return r.isValidNot0(v)}catch{return!1}}function c(x,v){let{publicKey:R,publicKeyUncompressed:S}=o;try{let A=x.length;return v===!0&&A!==R||v===!1&&A!==S?!1:!e.fromBytes(x).is0()}catch{return!1}}function a(x){return x=x===void 0?n(o.seed):x,$t(N(x,o.seed,"seed"),r.ORDER)}function i(x,v=!0){return e.BASE.multiply(r.fromBytes(x)).toBytes(v)}function d(x){let{secretKey:v,publicKey:R,publicKeyUncompressed:S}=o,A=r._lengths;if(!xt(x))return;let L=N(x,void 0,"key").length,K=L===R||L===S,tt=L===v||!!A?.includes(L);if(!(K&&tt))return K}function l(x,v,R=!0){if(d(x)===!0)throw new Error("first arg must be private key");if(d(v)===!1)throw new Error("second arg must be public key");let S=r.fromBytes(x),A=e.fromBytes(v);if(A.is0())throw new Error("invalid public key: point at infinity");return A.multiply(S).toBytes(R)}let p={isValidSecretKey:s,isValidPublicKey:c,randomSecretKey:a},B=rn(a,i);return Object.freeze(p),Object.freeze(o),Object.freeze({getPublicKey:i,getSharedSecret:l,keygen:B,Point:e,utils:p,lengths:o})}function un(e,t,r={}){mt(e);let n=t;Ht(n),st(r,{},{hmac:"function",lowS:"boolean",randomBytes:"function",bits2int:"function",bits2int_modN:"function"});let o=Object.assign({},r),s=o.randomBytes===void 0?Ct:o.randomBytes,c=o.hmac===void 0?(b,f)=>on(n,b,f):o.hmac,{Fp:a,Fn:i}=e,{ORDER:d,BITS:l}=i,p=Yt(d),B=pe(s,p),{keygen:x,getPublicKey:v,getSharedSecret:R,utils:S,lengths:A}=Pn(e,o),L={prehash:!0,lowS:typeof o.lowS=="boolean"?o.lowS:!0,format:"compact",extraEntropy:!1},K=d*cn+ut<a.ORDER;function tt(b){let f=d>>ut;return b>f}function lt(b,f){if(!i.isValidNot0(f))throw new Error(`invalid signature ${b}: out of range 1..Point.Fn.ORDER`);return f}function W(){if(!a.isOdd)throw new Error("Field doesn't support isOdd")}function V(b,f,u){return W(),(b===u?0:2)|Number(a.isOdd(f))}function Et(){if(K)throw new Error('"recovered" sig type is not supported for cofactor >2 curves')}function ht(b,f){ye(f);let u=A.signature,h=f==="compact"?u:f==="recovered"?u+1:void 0;return N(b,h)}class k{r;s;recovery;constructor(f,u,h){if(this.r=lt("r",f),this.s=lt("s",u),h!=null){if(Et(),![0,1,2,3].includes(h))throw new Error("invalid recovery id");this.recovery=h}Object.freeze(this)}static fromBytes(f,u=L.format){ht(f,u);let h;if(u==="der"){if(f.length>2*i.BYTES+16)throw new Vt.Err("invalid signature: DER signature too long");let{r:m,s:E}=Vt.toSig(N(f),i.BYTES+1);return new k(m,E)}u==="recovered"&&(h=f[0],u="compact",f=f.subarray(1));let g=A.signature/2,y=f.subarray(0,g),w=f.subarray(g,g*2);return new k(i.fromBytes(y),i.fromBytes(w),h)}static fromHex(f,u){return this.fromBytes(kt(f),u)}assertRecovery(){let{recovery:f}=this;if(f==null)throw new Error("invalid recovery id: must be present");return f}addRecoveryBit(f){return new k(this.r,this.s,f)}recoverPublicKey(f){let{r:u,s:h}=this,g=this.assertRecovery(),y=g===2||g===3?u+d:u;if(!a.isValid(y))throw new Error("invalid recovery id: sig.r+curve.n != R.x");let w=a.toBytes(y),m=e.fromBytes(X(an((g&1)===0),w)),E=i.inv(y),T=ct(N(f,void 0,"msgHash")),O=i.create(-T*E),D=i.create(h*E),I=e.BASE.mulAddUnsafe(O,m,D);if(I.is0())throw new Error("invalid recovery: point at infinify");return I.assertValidity(),I}hasHighS(){return tt(this.s)}toBytes(f=L.format){if(ye(f),f==="der")return kt(Vt.hexFromSig(this));let{r:u,s:h}=this,g=i.toBytes(u),y=i.toBytes(h);return f==="recovered"?(Et(),X(Uint8Array.of(this.assertRecovery()),g,y)):X(g,y)}toHex(f){return ne(this.toBytes(f))}}Object.freeze(k.prototype),Object.freeze(k);let At=o.bits2int===void 0?function(f){if(f.length>8192)throw new Error("input is too large");let u=P(f),h=f.length*8-l;return h>0?u>>BigInt(h):u}:o.bits2int,ct=o.bits2int_modN===void 0?function(f){return i.create(At(f))}:o.bits2int_modN,pt=Rt(l);function _t(b){return ie("num < 2^"+l,b,J,pt),i.toBytes(b)}function ft(b,f){return N(b,void 0,"message"),f?N(n(b),void 0,"prehashed message"):b}function Ft(b,f,u){let{lowS:h,prehash:g,extraEntropy:y}=xe(u,L);b=ft(b,g);let w=ct(b),m=i.fromBytes(f);if(!i.isValidNot0(m))throw new Error("invalid private key");let E=[_t(m),_t(w)];if(y!=null&&y!==!1){let I=y===!0?s(A.secretKey):y;E.push(N(I,void 0,"extraEntropy"))}let T=X(...E),O=w;function D(I){let j=At(I);if(!i.isValidNot0(j))return;let Z=e.BASE.multiply(j).toAffine(),H=i.create(Z.x);if(H===J)return;let U;if(B!==void 0){let vt=P($t(B(p),d)),pn=i.inv(i.mul(vt,j)),bn=i.mul(vt,O),xn=i.mul(vt,m);U=i.create(pn*i.create(bn+xn*H))}else{let vt=Pe(j,d);U=i.create(vt*i.create(O+H*m))}if(U===J)return;let Gt=V(Z.x,Z.y,H),Ee=U;return h&&tt(U)&&(Ee=i.neg(U),Gt^=1),new k(H,Ee,K?void 0:Gt)}return{seed:T,k2sig:D}}function _(b,f,u={}){let{seed:h,k2sig:g}=Ft(b,f,u);return qe(n.outputLen,i.BYTES,c)(h,g).toBytes(u.format)}function Bt(b,f,u,h={}){let{lowS:g,prehash:y,format:w}=xe(h,L);if(u=N(u,void 0,"publicKey"),f=ft(f,y),!xt(b)){let m=b instanceof k?", use sig.toBytes()":"";throw new Error("verify expects Uint8Array signature"+m)}ht(b,w);try{let m=k.fromBytes(b,w),E=e.fromBytes(u);if(E.is0()||g&&m.hasHighS())return!1;let{r:T,s:O}=m,D=ct(f),I=i.inv(O),j=i.create(D*I),Z=i.create(T*I),H=e.BASE.mulAddUnsafe(j,E,Z);if(H.is0())return!1;let U=H.toAffine();return!(i.create(U.x)!==T||w==="recovered"&&m.recovery!==V(U.x,U.y,T))}catch{return!1}}function et(b,f,u={}){let{prehash:h}=xe(u,L);return f=ft(f,h),k.fromBytes(b,"recovered").recoverPublicKey(f).toBytes()}return Object.freeze({keygen:x,getPublicKey:v,getSharedSecret:R,utils:S,lengths:A,Point:e,sign:_,verify:Bt,recoverPublicKey:et,Signature:k,hash:n})}var me={p:BigInt("0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f"),n:BigInt("0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"),h:BigInt(1),a:BigInt(0),b:BigInt(7),Gx:BigInt("0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"),Gy:BigInt("0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8")},Kn={beta:BigInt("0x7ae96a2b657c07106e64479eac3434e99cf0497512f58995c1396c28719501ee"),basises:[[BigInt("0x3086d221a7d46bcde86c90e49284eb15"),-BigInt("0xe4437ed6010e88286f547fa90abfe4c3")],[BigInt("0x114ca50f7a8e2f3f657c1108d9d44cfd8"),BigInt("0x3086d221a7d46bcde86c90e49284eb15")]]};var ln=BigInt(2);function Wn(e){let t=me.p,r=BigInt(3),n=BigInt(6),o=BigInt(11),s=BigInt(22),c=BigInt(23),a=BigInt(44),i=BigInt(88),d=e*e*e%t,l=d*d*e%t,p=M(l,r,t)*l%t,B=M(p,r,t)*l%t,x=M(B,ln,t)*d%t,v=M(x,o,t)*x%t,R=M(v,s,t)*v%t,S=M(R,a,t)*R%t,A=M(S,i,t)*S%t,L=M(A,a,t)*R%t,K=M(L,r,t)*l%t,tt=M(K,c,t)*v%t,lt=M(tt,n,t)*d%t,W=M(lt,ln,t);if(!we.eql(we.sqr(W),e))throw new Error("Cannot find square root");return W}var we=wt(me.p,{sqrt:Wn}),Vn=fn(me,{Fp:we,endo:Kn}),hn=un(Vn,Le);globalThis.FORTYXCurves={secp256k1:hn};})();
/*! Bundled license information:

@noble/curves/utils.js:
@noble/curves/abstract/modular.js:
@noble/curves/abstract/curve.js:
@noble/curves/abstract/der.js:
@noble/curves/abstract/weierstrass.js:
@noble/curves/secp256k1.js:
  (*! noble-curves - MIT License (c) 2022 Paul Miller (paulmillr.com) *)
*/
/* ===== END VENDORED LIBRARY 3 ===== */
/* ===== FORTYX ML-DSA-65 wallet helpers (project code, not vendored) =====
 * Byte-compatible with the Python implementation:
 *  - Keys: fortress/crypto.py new_wallet("ML-DSA-65") stores OpenSSL PEM text
 *    (SPKI public / PKCS#8 private, seed form) hex-encoded. The builders below
 *    reproduce those exact PEM bytes from the FIPS 204 raw key / 32-byte seed
 *    (DER prefixes per RFC 9903; cross-checked byte-for-byte against OpenSSL
 *    3.5 exports in scripts/test_browser_wallet_pq_crosscheck.mjs).
 *  - Address: fortress/crypto.py address() =
 *    "fort1" + sha3_256("ML-DSA-65:" || public_key_pem_bytes).hexdigest()[:40]
 *  - Signing: pure FIPS 204 ML-DSA-65 (no pre-hash, empty context), the same
 *    operation as `openssl pkeyutl -sign -rawin` / pq_native EVP path.
 * Environment-agnostic (browser + Node): attaches globalThis.FORTYXPQ and
 * never touches the DOM, so the cross-check script exercises this exact code.
 */
(function () {
  'use strict';
  var N = globalThis.FORTYXNoble;
  if (!N || !N.ml_dsa65 || !N.sha3_256) throw new Error('FORTYXNoble bundle is not loaded');
  var ml_dsa65 = N.ml_dsa65, sha3_256 = N.sha3_256;
  var ALG = 'ML-DSA-65';
  var PK_LEN = 1952, SIG_LEN = 3309, SEED_LEN = 32;
  // OID 2.16.840.1.101.3.4.3.18 (ML-DSA-65), DER: 06 09 60 86 48 01 65 03 04 03 12
  var OID = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];
  // SPKI DER prefix: SEQ(1970) SEQ(11) OID BITSTRING(1953) 0-unused-bits -> 22 bytes, then raw pk
  var SPKI_PREFIX = [0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b].concat(OID, [0x03, 0x82, 0x07, 0xa1, 0x00]);
  // PKCS#8 DER prefix: SEQ(52) INT 0 SEQ(11) OID OCTET(34) [0](32) -> 22 bytes, then seed
  var PKCS8_PREFIX = [0x30, 0x34, 0x02, 0x01, 0x00, 0x30, 0x0b].concat(OID, [0x04, 0x22, 0x80, 0x20]);

  function concat(a, b) { var r = new Uint8Array(a.length + b.length); r.set(a, 0); r.set(b, a.length); return r; }
  function hex(bytes) { return Array.from(bytes, function (n) { return n.toString(16).padStart(2, '0'); }).join(''); }
  function unhex(s) {
    if (typeof s !== 'string' || s.length % 2 || /[^0-9a-fA-F]/.test(s)) throw new Error('invalid hex');
    var r = new Uint8Array(s.length / 2);
    for (var i = 0; i < r.length; i++) r[i] = parseInt(s.substr(i * 2, 2), 16);
    return r;
  }
  var B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  function b64encode(bytes) {
    var out = '';
    for (var i = 0; i < bytes.length; i += 3) {
      var a = bytes[i], b = i + 1 < bytes.length ? bytes[i + 1] : 0, c = i + 2 < bytes.length ? bytes[i + 2] : 0;
      out += B64[a >> 2] + B64[((a & 3) << 4) | (b >> 4)] +
        (i + 1 < bytes.length ? B64[((b & 15) << 2) | (c >> 6)] : '=') +
        (i + 2 < bytes.length ? B64[c & 63] : '=');
    }
    return out;
  }
  function b64decode(text) {
    var clean = String(text).replace(/[^A-Za-z0-9+/=]/g, '');
    var out = [];
    for (var i = 0; i < clean.length; i += 4) {
      var a = B64.indexOf(clean[i]), b = B64.indexOf(clean[i + 1]);
      var c = clean[i + 2] === '=' ? -1 : B64.indexOf(clean[i + 2]);
      var d = clean[i + 3] === '=' ? -1 : B64.indexOf(clean[i + 3]);
      if (a < 0 || b < 0) throw new Error('invalid base64');
      out.push(((a << 2) | (b >> 4)) & 255);
      if (c >= 0) out.push((((b & 15) << 4) | (c >> 2)) & 255);
      if (d >= 0) out.push((((c & 3) << 6) | d) & 255);
    }
    return Uint8Array.from(out);
  }
  function ascii(bytes) { return Array.from(bytes, function (n) { return String.fromCharCode(n); }).join(''); }
  function toBytes(text) { return Uint8Array.from(String(text), function (ch) { return ch.charCodeAt(0) & 255; }); }
  function pemEncode(label, der) {
    var b64 = b64encode(der), lines = [];
    for (var i = 0; i < b64.length; i += 64) lines.push(b64.slice(i, i + 64));
    return toBytes('-----BEGIN ' + label + '-----\n' + lines.join('\n') + '\n-----END ' + label + '-----\n');
  }
  function pemDecode(pemBytes, label) {
    var text = ascii(pemBytes);
    var head = '-----BEGIN ' + label + '-----', tail = '-----END ' + label + '-----';
    if (!text.startsWith(head + '\n') || !text.replace(/\s+$/, '').endsWith(tail)) throw new Error('invalid PEM ' + label);
    return b64decode(text.slice(head.length, text.lastIndexOf(tail)));
  }
  function hasPrefix(bytes, prefix) {
    if (bytes.length < prefix.length) return false;
    for (var i = 0; i < prefix.length; i++) if (bytes[i] !== prefix[i]) return false;
    return true;
  }
  function publicKeyPem(rawPk) {
    if (!(rawPk instanceof Uint8Array) || rawPk.length !== PK_LEN) throw new Error('invalid ML-DSA-65 raw public key');
    return pemEncode('PUBLIC KEY', concat(Uint8Array.from(SPKI_PREFIX), rawPk));
  }
  function privateKeyPem(seed) {
    if (!(seed instanceof Uint8Array) || seed.length !== SEED_LEN) throw new Error('invalid ML-DSA-65 seed');
    return pemEncode('PRIVATE KEY', concat(Uint8Array.from(PKCS8_PREFIX), seed));
  }
  function rawPkFromPublicPem(pemBytes) {
    var der = pemDecode(pemBytes, 'PUBLIC KEY');
    if (der.length !== SPKI_PREFIX.length + PK_LEN || !hasPrefix(der, SPKI_PREFIX)) throw new Error('unsupported public key encoding');
    return der.slice(SPKI_PREFIX.length);
  }
  function seedFromPrivatePem(pemBytes) {
    var der = pemDecode(pemBytes, 'PRIVATE KEY');
    if (der.length !== PKCS8_PREFIX.length + SEED_LEN || !hasPrefix(der, PKCS8_PREFIX))
      throw new Error('unsupported private key encoding (only the OpenSSL seed form is accepted)');
    return der.slice(PKCS8_PREFIX.length);
  }
  function addressFromPublicPem(pemBytes) {
    var data = concat(toBytes(ALG + ':'), pemBytes);
    return 'fort1' + hex(sha3_256(data)).slice(0, 40);
  }
  function walletFromSeed(seed) {
    var kp = ml_dsa65.keygen(seed);
    var pubPem = publicKeyPem(kp.publicKey);
    return {
      algorithm: ALG,
      public_key: hex(pubPem),
      private_key: hex(privateKeyPem(seed)),
      address: addressFromPublicPem(pubPem),
      publicKeyRaw: kp.publicKey,
      seedHex: hex(seed)
    };
  }
  function signHex(seed, message) {
    var kp = ml_dsa65.keygen(seed);
    return hex(ml_dsa65.sign(message, kp.secretKey));
  }
  function verifyHex(rawPk, message, signatureHex) {
    try { return ml_dsa65.verify(unhex(signatureHex), message, rawPk); } catch (e) { return false; }
  }
  globalThis.FORTYXPQ = {
    ALG: ALG, PK_LEN: PK_LEN, SIG_LEN: SIG_LEN, SEED_LEN: SEED_LEN,
    hex: hex, unhex: unhex,
    publicKeyPem: publicKeyPem, privateKeyPem: privateKeyPem,
    rawPkFromPublicPem: rawPkFromPublicPem, seedFromPrivatePem: seedFromPrivatePem,
    addressFromPublicPem: addressFromPublicPem, walletFromSeed: walletFromSeed,
    signHex: signHex, verifyHex: verifyHex
  };
})();
/* ===== END FORTYX ML-DSA-65 wallet helpers ===== */
/* ===== FORTYX vault (project code, not vendored) =====
 * Encrypted-vault key storage for the FYX browser wallet, re-implementing
 * in FORTYX's own idiom the design patterns of a PBKDF2 + AES-GCM vault:
 *  - Secrets are stored ONLY as an encrypted vault blob. The envelope is
 *    WebCrypto PBKDF2-SHA256 (600,000 iterations) -> AES-256-GCM with a
 *    fresh 16-byte salt and 12-byte IV on every save, and a FORTYX AAD
 *    binding the blob to this application and purpose.
 *  - The password exists only in memory (held by the session layer);
 *    it is never persisted. Reloading the page therefore starts locked.
 *  - Payload shapes:
 *      { kind: 'master', master: '<hex of 32-byte master seed>', index: 0 }
 *        The ML-DSA-65 account seed is DERIVED from the master seed
 *        (see deriveMldsaSeed), so the 24-word recovery phrase alone
 *        rebuilds the wallet.
 *      { kind: 'seed', seedHex: '<hex of 32-byte ML-DSA-65 seed>' }
 *        Legacy shape: a directly imported / migrated seed, carried
 *        verbatim inside the encrypted payload.
 *      { kind: 'ecdsa', scalarHex: '<hex of 32-byte secp256k1 scalar>' }
 *        An imported ECDSA-secp256k1 account (NOT post-quantum). The
 *        scalar is carried verbatim inside the encrypted payload, like
 *        the 'seed' shape; payloadSeed() refuses this kind, because it
 *        is not an ML-DSA seed. Master-seed vaults reach their ECDSA
 *        account by derivation instead (FORTYXECDSA), so a 'master'
 *        payload needs no separate ECDSA entry.
 *  - Encrypted backup files use the same machinery under a separate
 *    backup password and the distinct AAD 'FORTYX/VAULT/BACKUP/V1'.
 * Environment-agnostic (browser + Node): attaches globalThis.FORTYXVault
 * and never touches the DOM, so the cross-check script exercises this
 * exact code. Requires globalThis.FORTYXVaultLib (vendored bundle above).
 */
(function () {
  'use strict';
  var L = globalThis.FORTYXVaultLib;
  if (!L || !L.keccak_256 || !L.entropyToMnemonic || !L.mnemonicToEntropy)
    throw new Error('FORTYXVaultLib bundle is not loaded');
  var subtle = globalThis.crypto && globalThis.crypto.subtle;
  if (!subtle) throw new Error('WebCrypto is not available');

  var VAULT_FORMAT = 'fortyx-wallet-vault';
  var BACKUP_FORMAT = 'fortyx-wallet-backup';
  var FORMAT_VERSION = 1;
  var KDF_ID = 'PBKDF2-SHA256';
  var ITERATIONS = 600000;
  var MIN_PASSWORD_LENGTH = 12;
  var VAULT_AAD = 'FORTYX/VAULT/V1';
  var BACKUP_AAD = 'FORTYX/VAULT/BACKUP/V1';
  // Envelope v2 (device-key sealing, wallet-creation redesign 2026-11-30):
  // the payload is encrypted under a non-extractable WebCrypto AES-256-GCM
  // key held by the browser profile (the UI layer stores the CryptoKey in
  // IndexedDB). No password is involved; the AAD is version-separated so a
  // v1 decoder can never mistake a v2 blob for a password vault.
  var VAULT_AAD_V2 = 'FORTYX/VAULT/V2';
  var DEVICE_KDF_ID = 'DEVICE-KEY';
  var FORMAT_VERSION_V2 = 2;
  // Domain separation for master-seed -> ML-DSA-65 account-seed derivation.
  var MLDSA_DOMAIN = 'FORTYX/WALLET/MLDSA65/V1';
  var FAIL_KEY = 'fortyx.wallet.unlockFails';
  var CLIPBOARD_CLEAR_MS = 30000;

  var encoder = new TextEncoder();
  // Manual UTF-8 decode (payloads are JSON): avoids a hard TextDecoder
  // dependency at load time in minimal embedding contexts.
  function utf8Decode(bytes) {
    var out = '', i = 0;
    while (i < bytes.length) {
      var b = bytes[i];
      if (b < 0x80) { out += String.fromCharCode(b); i += 1; }
      else if (b >= 0xc2 && b < 0xe0) { out += String.fromCharCode(((b & 0x1f) << 6) | (bytes[i + 1] & 0x3f)); i += 2; }
      else if (b >= 0xe0 && b < 0xf0) { out += String.fromCharCode(((b & 0x0f) << 12) | ((bytes[i + 1] & 0x3f) << 6) | (bytes[i + 2] & 0x3f)); i += 3; }
      else if (b >= 0xf0 && b < 0xf5) {
        var cp = ((b & 0x07) << 18) | ((bytes[i + 1] & 0x3f) << 12) | ((bytes[i + 2] & 0x3f) << 6) | (bytes[i + 3] & 0x3f);
        cp -= 0x10000;
        out += String.fromCharCode(0xd800 + (cp >> 10), 0xdc00 + (cp & 0x3ff));
        i += 4;
      } else { throw new Error('Invalid UTF-8 in vault payload'); }
    }
    return out;
  }
  function utf8(s) { return encoder.encode(String(s)); }
  function hex(bytes) { return Array.from(bytes, function (n) { return n.toString(16).padStart(2, '0'); }).join(''); }
  function unhex(s) {
    if (typeof s !== 'string' || s.length % 2 || /[^0-9a-fA-F]/.test(s)) throw new Error('invalid hex');
    var r = new Uint8Array(s.length / 2);
    for (var i = 0; i < r.length; i++) r[i] = parseInt(s.substr(i * 2, 2), 16);
    return r;
  }
  function randomBytes(n) {
    var b = new Uint8Array(n);
    globalThis.crypto.getRandomValues(b);
    return b;
  }

  // ------------------------------------------------------------ KDF / AEAD
  function checkPassword(password) {
    if (typeof password !== 'string' || password.length < MIN_PASSWORD_LENGTH)
      throw new Error('Password: minimum ' + MIN_PASSWORD_LENGTH + ' characters');
  }
  async function deriveKey(password, salt, usage) {
    checkPassword(password);
    var base = await subtle.importKey('raw', utf8(password), 'PBKDF2', false, ['deriveKey']);
    return subtle.deriveKey(
      { name: 'PBKDF2', hash: 'SHA-256', salt: salt, iterations: ITERATIONS },
      base, { name: 'AES-GCM', length: 256 }, false, [usage]);
  }
  async function encryptEnvelope(password, aadText, format, plaintext) {
    var salt = randomBytes(16), iv = randomBytes(12);
    var key = await deriveKey(password, salt, 'encrypt');
    var ct = new Uint8Array(await subtle.encrypt(
      { name: 'AES-GCM', iv: iv, additionalData: utf8(aadText) }, key, plaintext));
    return {
      format: format, version: FORMAT_VERSION, algorithm: 'ML-DSA-65',
      kdf: KDF_ID, iterations: ITERATIONS,
      salt: hex(salt), iv: hex(iv), ciphertext: hex(ct)
    };
  }
  async function decryptEnvelope(env, password, aadText, format) {
    if (!env || typeof env !== 'object' || env.format !== format ||
        env.version !== FORMAT_VERSION || env.algorithm !== 'ML-DSA-65' ||
        env.kdf !== KDF_ID || env.iterations !== ITERATIONS)
      throw new Error('Unsupported vault format');
    var salt, iv, ct;
    try { salt = unhex(env.salt); iv = unhex(env.iv); ct = unhex(env.ciphertext); }
    catch (e) { throw new Error('Invalid vault'); }
    if (salt.length !== 16 || iv.length !== 12) throw new Error('Invalid vault');
    var key = await deriveKey(password, salt, 'decrypt');
    try {
      return new Uint8Array(await subtle.decrypt(
        { name: 'AES-GCM', iv: iv, additionalData: utf8(aadText) }, key, ct));
    } catch (e) {
      throw new Error('Invalid password or damaged data');
    }
  }

  // ------------------------------------------------------------ payload
  function validatePayload(obj) {
    if (!obj || typeof obj !== 'object') throw new Error('Invalid vault payload');
    if (obj.kind === 'master') {
      var master;
      try { master = unhex(obj.master); } catch (e) { throw new Error('Invalid vault payload'); }
      if (master.length !== 32) throw new Error('Invalid vault payload');
      var index = obj.index === undefined ? 0 : obj.index;
      if (!Number.isSafeInteger(index) || index < 0 || index > 0xffffffff)
        throw new Error('Invalid vault payload');
      return { kind: 'master', master: hex(master), index: index };
    }
    if (obj.kind === 'master12') {
      // 12-word BIP39 wallet (redesign 2026-11-30, design §2.1): the
      // payload carries only the 16-byte BIP39 entropy. The 32-byte
      // master is re-derived in memory on unlock (BIP39 seed -> first
      // 32 bytes) via the async path; payloadSeed() refuses this kind.
      // backedUpAt (ms epoch, or null) records phrase-backup completion
      // locally only; it never leaves the browser.
      var entropy12;
      try { entropy12 = unhex(obj.entropy); } catch (e) { throw new Error('Invalid vault payload'); }
      if (entropy12.length !== 16) throw new Error('Invalid vault payload');
      var index12 = obj.index === undefined ? 0 : obj.index;
      if (!Number.isSafeInteger(index12) || index12 < 0 || index12 > 0xffffffff)
        throw new Error('Invalid vault payload');
      var backedUpAt = obj.backedUpAt === undefined ? null : obj.backedUpAt;
      if (backedUpAt !== null && (!Number.isSafeInteger(backedUpAt) || backedUpAt <= 0))
        throw new Error('Invalid vault payload');
      return { kind: 'master12', entropy: hex(entropy12), index: index12, backedUpAt: backedUpAt };
    }
    if (obj.kind === 'seed') {
      var seed;
      try { seed = unhex(obj.seedHex); } catch (e) { throw new Error('Invalid vault payload'); }
      if (seed.length !== 32) throw new Error('Invalid vault payload');
      return { kind: 'seed', seedHex: hex(seed) };
    }
    if (obj.kind === 'ecdsa') {
      var scalar;
      try { scalar = unhex(obj.scalarHex); } catch (e) { throw new Error('Invalid vault payload'); }
      if (scalar.length !== 32) throw new Error('Invalid vault payload');
      return { kind: 'ecdsa', scalarHex: hex(scalar) };
    }
    throw new Error('Invalid vault payload');
  }
  function payloadSeed(payload) {
    var p = validatePayload(payload);
    if (p.kind === 'ecdsa')
      throw new Error('ECDSA vault payload has no ML-DSA seed');
    if (p.kind === 'master12')
      throw new Error('master12 payload seed requires the async derivation (resolveMaster32)');
    if (p.kind === 'seed') return unhex(p.seedHex);
    return deriveMldsaSeed(unhex(p.master), p.index);
  }

  // ------------------------------------------------------------ vault / backup
  async function encryptVault(password, payload) {
    return encryptEnvelope(password, VAULT_AAD, VAULT_FORMAT, utf8(JSON.stringify(validatePayload(payload))));
  }
  async function decryptVault(env, password) {
    var plain = await decryptEnvelope(env, password, VAULT_AAD, VAULT_FORMAT);
    var obj;
    try { obj = JSON.parse(utf8Decode(plain)); } catch (e) { throw new Error('Invalid vault'); }
    return validatePayload(obj);
  }

  // ------------------------------------------------------------ vault v2
  // Device-key envelope: the payload is AES-256-GCM encrypted under a
  // caller-supplied CryptoKey (the UI layer generates it non-extractable
  // and stores it in IndexedDB). The security root moves from "knows a
  // password" to "holds this browser profile" — see design §2.4. The
  // payload JSON shape is identical to v1, so backups stay compatible.
  function isDeviceEnvelope(env) {
    return !!env && typeof env === 'object' && env.format === VAULT_FORMAT &&
      env.version === FORMAT_VERSION_V2 && env.kdf === DEVICE_KDF_ID;
  }
  async function encryptVaultDevice(deviceKey, payload) {
    if (!deviceKey) throw new Error('Device key is not available');
    var iv = randomBytes(12);
    var ct = new Uint8Array(await subtle.encrypt(
      { name: 'AES-GCM', iv: iv, additionalData: utf8(VAULT_AAD_V2) }, deviceKey,
      utf8(JSON.stringify(validatePayload(payload)))));
    return {
      format: VAULT_FORMAT, version: FORMAT_VERSION_V2, algorithm: 'ML-DSA-65',
      kdf: DEVICE_KDF_ID, iv: hex(iv), ciphertext: hex(ct)
    };
  }
  async function decryptVaultDevice(deviceKey, env) {
    if (!isDeviceEnvelope(env) || env.algorithm !== 'ML-DSA-65')
      throw new Error('Unsupported vault format');
    if (!deviceKey) throw new Error('Device key is not available');
    var iv, ct;
    try { iv = unhex(env.iv); ct = unhex(env.ciphertext); }
    catch (e) { throw new Error('Invalid vault'); }
    if (iv.length !== 12) throw new Error('Invalid vault');
    var plain;
    try {
      plain = new Uint8Array(await subtle.decrypt(
        { name: 'AES-GCM', iv: iv, additionalData: utf8(VAULT_AAD_V2) }, deviceKey, ct));
    } catch (e) {
      throw new Error('Device key does not match this vault');
    }
    var obj;
    try { obj = JSON.parse(utf8Decode(plain)); } catch (e) { throw new Error('Invalid vault'); }
    return validatePayload(obj);
  }
  async function exportBackup(backupPassword, payload) {
    var env = await encryptEnvelope(backupPassword, BACKUP_AAD, BACKUP_FORMAT,
      utf8(JSON.stringify(validatePayload(payload))));
    return JSON.stringify(env, null, 2);
  }
  async function importBackup(text, backupPassword) {
    var env;
    try { env = JSON.parse(String(text)); } catch (e) { throw new Error('Invalid backup'); }
    var plain = await decryptEnvelope(env, backupPassword, BACKUP_AAD, BACKUP_FORMAT);
    var obj;
    try { obj = JSON.parse(utf8Decode(plain)); } catch (e) { throw new Error('Invalid backup'); }
    return validatePayload(obj);
  }

  // ------------------------------------------------------------ derivation
  // ML-DSA-65 account seed for (master, index):
  //   keccak256( utf8('FORTYX/WALLET/MLDSA65/V1') || 0x00 || master(32)
  //              || uint32BE(index) )
  // The 32-byte result is fed verbatim into the established key path
  // (FORTYXPQ.walletFromSeed -> noble ml_dsa65.keygen), so a recovered
  // wallet reproduces the identical PEM keys and address.
  function deriveMldsaSeed(master, index) {
    if (!(master instanceof Uint8Array) || master.length !== 32)
      throw new Error('Master seed must be 32 bytes');
    if (!Number.isSafeInteger(index) || index < 0 || index > 0xffffffff)
      throw new Error('Account index out of range: ' + index);
    var dom = utf8(MLDSA_DOMAIN);
    var buf = new Uint8Array(dom.length + 1 + 32 + 4);
    buf.set(dom, 0);
    buf[dom.length] = 0;
    buf.set(master, dom.length + 1);
    new DataView(buf.buffer).setUint32(dom.length + 1 + 32, index, false);
    return L.keccak_256(buf);
  }
  function mnemonicFromMaster(master) {
    if (!(master instanceof Uint8Array) || master.length !== 32)
      throw new Error('Master seed must be 32 bytes');
    return L.entropyToMnemonic(master, L.wordlist);
  }
  function masterFromMnemonic(phrase) {
    var text = Array.isArray(phrase) ? phrase.join(' ') : String(phrase == null ? '' : phrase);
    text = text.toLowerCase().split(/[\s\u3000]+/).filter(function (w) { return w.length > 0; }).join(' ');
    var entropy = L.mnemonicToEntropy(text, L.wordlist); // validates count, words, checksum
    if (entropy.length !== 32) throw new Error('Recovery phrase must encode 32 bytes (24 words)');
    return new Uint8Array(entropy);
  }

  // ------------------------------------------------------------ master12
  // 12-word BIP39 derivation (design WALLET_CREATION_UX_AUDIT §2.1):
  //   entropy(16B) -> mnemonic(12 words) -> BIP39 seed (PBKDF2-HMAC-
  //   SHA512, salt 'mnemonic', 2048 rounds, 64B) -> master32 = first
  //   32 bytes of the seed. Everything downstream of master32 (account
  //   seed xi, keygen, address) is byte-identical to the 'master' path.
  // The PBKDF2 runs on WebCrypto (async, native speed); the resolved
  // master32 is held in memory only by the session layer.
  function normalizePhrase(phrase) {
    var text = Array.isArray(phrase) ? phrase.join(' ') : String(phrase == null ? '' : phrase);
    return text.normalize('NFKD').toLowerCase().split(/[\s\u3000]+/).filter(function (w) { return w.length > 0; }).join(' ');
  }
  function mnemonicFromEntropy16(entropy) {
    if (!(entropy instanceof Uint8Array) || entropy.length !== 16)
      throw new Error('BIP39 entropy must be 16 bytes');
    return L.entropyToMnemonic(entropy, L.wordlist);
  }
  // Returns the entropy bytes a phrase encodes (16B = 12 words,
  // 32B = 24 words); validates words and checksum. Lets the restore
  // path auto-detect master12 vs legacy master by word count.
  function mnemonicEntropy(phrase) {
    var text = normalizePhrase(phrase);
    var entropy = L.mnemonicToEntropy(text, L.wordlist);
    return new Uint8Array(entropy);
  }
  async function bip39Seed(phrase) {
    var text = normalizePhrase(phrase);
    var base = await subtle.importKey('raw', utf8(text), 'PBKDF2', false, ['deriveBits']);
    var bits = await subtle.deriveBits(
      { name: 'PBKDF2', hash: 'SHA-512', salt: utf8('mnemonic'), iterations: 2048 },
      base, 512);
    return new Uint8Array(bits);
  }
  async function master32FromMnemonic12(phrase) {
    var entropy = mnemonicEntropy(phrase);
    if (entropy.length !== 16) throw new Error('Recovery phrase must encode 16 bytes (12 words)');
    var seed = await bip39Seed(phrase);
    var master = seed.slice(0, 32);
    seed.fill(0);
    return master;
  }
  async function master32FromEntropy16(entropy) {
    return master32FromMnemonic12(mnemonicFromEntropy16(entropy));
  }
  // Resolve the 32-byte master for any master-family payload. 'master'
  // is synchronous data; 'master12' runs the BIP39 derivation. Returns
  // null for payload kinds that have no master (seed / ecdsa).
  async function resolveMaster32(payload) {
    var p = validatePayload(payload);
    if (p.kind === 'master') return unhex(p.master);
    if (p.kind === 'master12') return master32FromEntropy16(unhex(p.entropy));
    return null;
  }

  // ------------------------------------------------------------ unlock backoff
  // Escalating delay after consecutive failures: none for the first 3,
  // then 5 s doubling per failure, capped at 300 s. The persisted
  // counter holds timestamps only — never any secret.
  function unlockDelaySeconds(failCount) {
    if (!Number.isSafeInteger(failCount) || failCount < 3) return 0;
    return Math.min(5 * Math.pow(2, failCount - 3), 300);
  }
  function readUnlockFails(store) {
    try {
      var parsed = JSON.parse(store.getItem(FAIL_KEY) || 'null');
      if (parsed && Number.isSafeInteger(parsed.count))
        return { count: parsed.count, nextAllowedAt: Number(parsed.nextAllowedAt) || 0 };
    } catch (e) { /* corrupted counter -> treat as fresh */ }
    return { count: 0, nextAllowedAt: 0 };
  }
  function backoffWaitSeconds(store, nowMs) {
    var f = readUnlockFails(store);
    if (f.nextAllowedAt && nowMs < f.nextAllowedAt) return Math.ceil((f.nextAllowedAt - nowMs) / 1000);
    return 0;
  }
  function recordUnlockFailure(store, nowMs) {
    var f = readUnlockFails(store);
    var count = f.count + 1;
    var delay = unlockDelaySeconds(count);
    try {
      store.setItem(FAIL_KEY, JSON.stringify({ count: count, nextAllowedAt: delay ? nowMs + delay * 1000 : 0 }));
    } catch (e) { /* storage unavailable: in-memory only is acceptable */ }
    return { count: count, delaySeconds: delay };
  }
  function clearUnlockFails(store) {
    try { store.removeItem(FAIL_KEY); } catch (e) { /* ignore */ }
  }

  // ------------------------------------------------------------ idle tracker
  // Pure state machine over injected timestamps (unit-testable, no DOM):
  // lock after `timeoutMs` without activity, or after the tab has been
  // hidden for longer than `hiddenLockMs`.
  function createIdleTracker(opts) {
    var timeoutMs = opts && opts.timeoutMs;
    var hiddenLockMs = opts && opts.hiddenLockMs !== undefined ? opts.hiddenLockMs : 60000;
    if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) throw new Error('timeoutMs must be positive');
    var lastActivity = (opts && opts.startAt) || 0;
    var hiddenSince = null;
    return {
      activity: function (now) { lastActivity = now; },
      hidden: function (now) { if (hiddenSince === null) hiddenSince = now; },
      visible: function (now) { hiddenSince = null; lastActivity = now; },
      shouldLock: function (now) {
        if (hiddenSince !== null && now - hiddenSince > hiddenLockMs) return true;
        return now - lastActivity >= timeoutMs;
      },
      get hiddenSince() { return hiddenSince; }
    };
  }

  // ------------------------------------------------------------ clipboard
  // Clear the clipboard after `delayMs` — ONLY if it still holds exactly
  // what was copied (never clobber something copied afterwards). All
  // clipboard access is best-effort.
  function scheduleClipboardClear(opts) {
    var clipboard = opts && opts.clipboard, text = opts && opts.text;
    var delayMs = opts && opts.delayMs !== undefined ? opts.delayMs : CLIPBOARD_CLEAR_MS;
    var setTimeoutImpl = (opts && opts.setTimeoutImpl) || function (fn, ms) { return setTimeout(fn, ms); };
    if (!clipboard || typeof clipboard.writeText !== 'function') return null;
    return setTimeoutImpl(async function () {
      try {
        if (typeof clipboard.readText !== 'function') return;
        var current = await clipboard.readText();
        if (current === text) await clipboard.writeText('');
      } catch (e) { /* clipboard unreadable — leave it alone */ }
    }, delayMs);
  }

  // ------------------------------------------------------------ migration
  // Build the vault payload for a pre-vault plaintext IndexedDB record
  // (the shape the previous build stored: {v:2, algorithm:'ML-DSA-65',
  // address, publicHex, seedHex}). The seed is carried verbatim, so the
  // migrated wallet keeps the identical keypair and address.
  function payloadFromLegacyRecord(record) {
    if (!record || record.algorithm !== 'ML-DSA-65' || typeof record.seedHex !== 'string')
      throw new Error('Not a plaintext ML-DSA-65 record');
    var seed;
    try { seed = unhex(record.seedHex); } catch (e) { throw new Error('Invalid legacy record'); }
    if (seed.length !== 32) throw new Error('Invalid legacy record');
    return { kind: 'seed', seedHex: hex(seed) };
  }

  globalThis.FORTYXVault = {
    VAULT_FORMAT: VAULT_FORMAT, BACKUP_FORMAT: BACKUP_FORMAT,
    KDF_ID: KDF_ID, ITERATIONS: ITERATIONS,
    MIN_PASSWORD_LENGTH: MIN_PASSWORD_LENGTH,
    VAULT_AAD: VAULT_AAD, BACKUP_AAD: BACKUP_AAD, MLDSA_DOMAIN: MLDSA_DOMAIN,
    FAIL_KEY: FAIL_KEY, CLIPBOARD_CLEAR_MS: CLIPBOARD_CLEAR_MS,
    hex: hex, unhex: unhex, validatePayload: validatePayload, payloadSeed: payloadSeed,
    encryptVault: encryptVault, decryptVault: decryptVault,
    encryptVaultDevice: encryptVaultDevice, decryptVaultDevice: decryptVaultDevice,
    isDeviceEnvelope: isDeviceEnvelope,
    VAULT_AAD_V2: VAULT_AAD_V2, DEVICE_KDF_ID: DEVICE_KDF_ID, FORMAT_VERSION_V2: FORMAT_VERSION_V2,
    exportBackup: exportBackup, importBackup: importBackup,
    deriveMldsaSeed: deriveMldsaSeed,
    mnemonicFromMaster: mnemonicFromMaster, masterFromMnemonic: masterFromMnemonic,
    mnemonicFromEntropy16: mnemonicFromEntropy16, mnemonicEntropy: mnemonicEntropy,
    bip39Seed: bip39Seed, master32FromMnemonic12: master32FromMnemonic12,
    master32FromEntropy16: master32FromEntropy16, resolveMaster32: resolveMaster32,
    unlockDelaySeconds: unlockDelaySeconds,
    readUnlockFails: readUnlockFails, backoffWaitSeconds: backoffWaitSeconds,
    recordUnlockFailure: recordUnlockFailure, clearUnlockFails: clearUnlockFails,
    createIdleTracker: createIdleTracker,
    scheduleClipboardClear: scheduleClipboardClear,
    payloadFromLegacyRecord: payloadFromLegacyRecord
  };
})();
/* ===== END FORTYX vault ===== */
/* ===== FORTYX ECDSA-secp256k1 wallet helpers (project code, not vendored) =====
 * Byte-compatible with the chain implementation
 * (docs/NATIVE_ECDSA_DESIGN_20261128.md; rust/fortress-core crypto.rs):
 *  - Scheme tag (wire name): "ECDSA-secp256k1". NOT post-quantum.
 *  - Public key: the 33-byte compressed SEC1 point, hex. The uncompressed
 *    65-byte form is never produced (the chain rejects it).
 *  - Private key: the 32-byte secret scalar, hex (same record shape as
 *    the chain CLI wallet: {algorithm, public_key, private_key, address}).
 *  - Address: "fort1" + sha3_256("ECDSA-secp256k1:" || raw_pubkey)[..40],
 *    the shared derivation formula; the scheme tag inside the preimage
 *    is what separates ECDSA addresses from ML-DSA / Ed25519 addresses.
 *  - Signing: ECDSA over SHA-256(message) — the vendored noble-curves
 *    secp256k1.sign defaults (SHA-256 prehash, RFC 6979 deterministic
 *    nonce, low-s normalised) reproduce the chain's k256 Signer output
 *    byte-for-byte; the design document's fixed vectors are exercised
 *    by the cross-check harness. The signature is the 64-byte r||s form.
 *  - Master-seed derivation (for 'master' vault payloads):
 *      scalar = keccak256( utf8('FORTYX/WALLET/ECDSA/V1') || 0x00
 *                          || master(32) || uint32BE(index) ),
 *    re-hashing the digest while it is not a valid scalar (0 or >= the
 *    group order; cryptographically negligible, kept for exactness).
 *    The domain differs from the ML-DSA derivation domain, so the two
 *    accounts derived from one master seed are independent keys whose
 *    addresses can never collide with each other.
 * Environment-agnostic (browser + Node): attaches globalThis.FORTYXECDSA
 * and never touches the DOM, so the cross-check script exercises this
 * exact code.
 */
(function () {
  'use strict';
  var C = globalThis.FORTYXCurves;
  if (!C || !C.secp256k1) throw new Error('FORTYXCurves bundle is not loaded');
  var N = globalThis.FORTYXNoble;
  if (!N || !N.sha3_256) throw new Error('FORTYXNoble bundle is not loaded');
  var L = globalThis.FORTYXVaultLib;
  if (!L || !L.keccak_256) throw new Error('FORTYXVaultLib bundle is not loaded');
  var secp256k1 = C.secp256k1, sha3_256 = N.sha3_256;
  var ALG = 'ECDSA-secp256k1';
  var PK_LEN = 33, SK_LEN = 32, SIG_LEN = 64;
  var ECDSA_DOMAIN = 'FORTYX/WALLET/ECDSA/V1';
  // secp256k1 group order n.
  var ORDER = BigInt('0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141');

  function concat(a, b) { var r = new Uint8Array(a.length + b.length); r.set(a, 0); r.set(b, a.length); return r; }
  function hex(bytes) { return Array.from(bytes, function (n) { return n.toString(16).padStart(2, '0'); }).join(''); }
  function unhex(s) {
    if (typeof s !== 'string' || s.length % 2 || /[^0-9a-fA-F]/.test(s)) throw new Error('invalid hex');
    var r = new Uint8Array(s.length / 2);
    for (var i = 0; i < r.length; i++) r[i] = parseInt(s.substr(i * 2, 2), 16);
    return r;
  }
  function toBytes(text) { return Uint8Array.from(String(text), function (ch) { return ch.charCodeAt(0) & 255; }); }

  function isValidScalar(bytes) {
    if (!(bytes instanceof Uint8Array) || bytes.length !== SK_LEN) return false;
    var k = BigInt('0x' + hex(bytes));
    return k > 0n && k < ORDER;
  }
  function addressFromPublic(rawPk) {
    if (!(rawPk instanceof Uint8Array) || rawPk.length !== PK_LEN || (rawPk[0] !== 0x02 && rawPk[0] !== 0x03))
      throw new Error('invalid ECDSA public key encoding');
    var data = concat(toBytes(ALG + ':'), rawPk);
    return 'fort1' + hex(sha3_256(data)).slice(0, 40);
  }
  function walletFromScalar(scalar) {
    if (!isValidScalar(scalar)) throw new Error('invalid ECDSA secret scalar');
    var pub = secp256k1.getPublicKey(scalar, true);
    return {
      algorithm: ALG,
      public_key: hex(pub),
      private_key: hex(scalar),
      address: addressFromPublic(pub),
      publicKeyRaw: pub,
      scalarHex: hex(scalar)
    };
  }
  function signHex(scalar, message) {
    if (!isValidScalar(scalar)) throw new Error('invalid ECDSA secret scalar');
    var sig = secp256k1.sign(message, scalar);
    if (!(sig instanceof Uint8Array) || sig.length !== SIG_LEN) throw new Error('unexpected ECDSA signature form');
    return hex(sig);
  }
  function verifyHex(publicHex, message, signatureHex) {
    try { return secp256k1.verify(unhex(signatureHex), message, unhex(publicHex)); } catch (e) { return false; }
  }
  function deriveScalarFromMaster(master, index) {
    if (!(master instanceof Uint8Array) || master.length !== 32)
      throw new Error('Master seed must be 32 bytes');
    if (!Number.isSafeInteger(index) || index < 0 || index > 0xffffffff)
      throw new Error('Account index out of range: ' + index);
    var dom = new TextEncoder().encode(ECDSA_DOMAIN);
    var buf = new Uint8Array(dom.length + 1 + 32 + 4);
    buf.set(dom, 0);
    buf[dom.length] = 0;
    buf.set(master, dom.length + 1);
    new DataView(buf.buffer).setUint32(dom.length + 1 + 32, index, false);
    var digest = L.keccak_256(buf);
    while (!isValidScalar(digest)) digest = L.keccak_256(digest);
    return Uint8Array.from(digest);
  }
  globalThis.FORTYXECDSA = {
    ALG: ALG, PK_LEN: PK_LEN, SK_LEN: SK_LEN, SIG_LEN: SIG_LEN,
    ECDSA_DOMAIN: ECDSA_DOMAIN,
    hex: hex, unhex: unhex,
    isValidScalar: isValidScalar,
    addressFromPublic: addressFromPublic, walletFromScalar: walletFromScalar,
    signHex: signHex, verifyHex: verifyHex,
    deriveScalarFromMaster: deriveScalarFromMaster
  };
})();
/* ===== END FORTYX ECDSA-secp256k1 wallet helpers ===== */
/* FORTYX disposable browser FYX dev-wallet.
 * Default: ML-DSA-65 (FIPS 204, post-quantum) via the vendored @noble/post-quantum
 * bundle above; keys are derived locally and stored ONLY as an encrypted
 * vault (FORTYXVault: PBKDF2-SHA256 600k -> AES-256-GCM) in this browser
 * origin's IndexedDB. The password is memory-only: a reload starts
 * locked, 5 idle minutes (or 60 s hidden) auto-lock, and failed unlocks
 * back off. New wallets are master-seed wallets: the ML-DSA-65 seed is
 * derived from a 32-byte master seed shown once as a 24-word recovery
 * phrase. Direct seed import stays available and is stored as an
 * encrypted legacy-seed vault payload. Pre-vault plaintext records are
 * migrated into the vault on first use (plaintext copy deleted).
 * Legacy option: non-extractable Ed25519 WebCrypto keys (development only,
 * NOT post-quantum), kept for old devnet wallets; those records predate
 * the vault and hold no extractable secret, so they are not migrated.
 * ECDSA option: native ECDSA-secp256k1 accounts (NOT POST-QUANTUM, labelled
 * as such everywhere the scheme is shown). A master-seed vault derives its
 * ECDSA account from the same master seed under a separate derivation
 * domain (FORTYXECDSA), so the recovery phrase restores both accounts and
 * the account switcher can move between them while the vault is unlocked;
 * an imported 32-byte scalar is stored as its own encrypted vault payload
 * ({kind:'ecdsa'}). Signing is scheme-bound: the auth algorithm is taken
 * from the active account, and the ECDSA branch requires the in-memory
 * scalar of the ECDSA account, so an ML-DSA session can never emit an
 * ECDSA signature (or vice versa).
 * Never import a real mainnet key or use with real assets. */
(()=>{'use strict';
  const $=id=>document.getElementById(id);
  const hex=b=>Array.from(new Uint8Array(b),n=>n.toString(16).padStart(2,'0')).join('');
  const encoder=new TextEncoder();
  const isAddress=s=>/^fort1[0-9a-f]{40}$/.test(String(s));
  const PQ=globalThis.FORTYXPQ;
  const V=globalThis.FORTYXVault;
  const EC=globalThis.FORTYXECDSA;
  const ALG_PQ='ML-DSA-65',ALG_DEMO='ed25519-demo',ALG_ECDSA='ECDSA-secp256k1';
  let active=null,network=null,writeEnabled=false;
  let session=null; // {password, payload, seed, ecdsa, activeAlg} while the vault is unlocked; exactly one of seed/ecdsa is set, matching activeAlg
  // FORTYX CONNECT (additive, read-only): publish a secret-free snapshot of
  // the native wallet state so the header CONNECT UI can reflect it. The
  // snapshot carries only {hasVault, connected, address, algorithm}; it
  // never touches key material and does not alter any existing behaviour.
  let nativeVaultExists=false;
  function nativeStateSnapshot(){
    return {hasVault:nativeVaultExists||!!session,connected:!!active,address:active?active.address:null,algorithm:active?active.algorithm:null};
  }
  function publishNativeState(){
    if(session)nativeVaultExists=true; // an unlocked session implies a vault exists (create/unlock paths)
    const s=nativeStateSnapshot();
    try{window.FORTYXNativeWalletState=s;document.dispatchEvent(new CustomEvent('fortyx:native-wallet-state',{detail:s}));}catch(e){}
    return s;
  }
  window.FORTYXNativeWallet={getState:nativeStateSnapshot};
  // FORTYX BRIDGE (additive, 2026-11-30): the minimum surface the
  // Solana bridge panel needs -- the active account, the generic
  // signed-transaction path, and intent signing. The intent binds
  // (lock_id, amount, owner, Solana destination); lock_id is derived
  // from the account nonce the lock transaction will use, so
  // signIntent must be called immediately before the bridge_lock
  // signAndSend with no other transaction in between.
  window.FORTYXBridge={
    getActive:()=>active?{address:active.address,algorithm:active.algorithm}:null,
    signAndSend:(kind,to,amount,policy)=>signAndSend(kind,to,amount,policy||{}),
    signIntent:async(destAddress,amount,destMint)=>{
      if(!active)throw Error(tr('w.err.createOrLoad','まず開発専用ウォレットを作成／読み込み（金庫は解錠が必要）'));
      if(active.algorithm===ALG_ECDSA)throw Error('ECDSA accounts cannot sign bridge intents (the bridge verifies ML-DSA-65 / Ed25519 signatures). Use an ML-DSA-65 or Ed25519 account.');
      if(active.algorithm===ALG_PQ&&!session)throw Error(tr('w.err.vaultLockedUnlock','金庫がロックされています。解錠してください'));
      const prof=await profile();
      const account=await get('/api/account/'+active.address);
      const nonce=Number(account.nonce)+1;
      const lockId=hex(globalThis.FORTYXNoble.sha3_256(encoder.encode(stable({bridge:'lock-v1',genesis:prof.genesis_hash,sender:active.address,nonce}))));
      const payload={dest_chain:'solana-devnet',cluster:'devnet',genesis:prof.genesis_hash,lock_id:lockId,amount:amount,owner:active.address,dest_address:destAddress,dest_mint:destMint};
      const head=encoder.encode('FORTYX/SOLANA-BRIDGE/INTENT/V1\0'),tail=encoder.encode(stable(payload));
      const message=new Uint8Array(head.length+tail.length);message.set(head);message.set(tail,head.length);
      let signature;
      if(active.algorithm===ALG_PQ)signature=PQ.signHex(PQ.unhex(active.seedHex),message);
      else signature=hex(await crypto.subtle.sign('Ed25519',active.privateKey,message));
      const intent={};for(const k of Object.keys(payload))intent[k]=payload[k];
      intent.auth={algorithm:active.algorithm,public_key:active.publicHex,signature:signature};
      return {lockId:lockId,intent:intent};
    }
  };
  const output=(id,msg)=>{if($(id))$(id).textContent=String(msg);};
  const I18N=globalThis.FORTYX_I18N;
  const tr=(key,fallback,params)=>{if(I18N&&I18N.t)return I18N.t(key,params);let s=String(fallback);if(params)for(const k of Object.keys(params))s=s.split('{'+k+'}').join(String(params[k]));return s;};
  const algLabel=a=>a===ALG_PQ?tr('w.alg.pq','ML-DSA-65（耐量子）'):a===ALG_ECDSA?tr('w.alg.ecdsa','ECDSA-secp256k1（NOT POST-QUANTUM・耐量子ではありません）'):tr('w.alg.demo','Ed25519（開発用レガシー・耐量子ではありません）');
  const stable=value=>{
    if(Array.isArray(value))return '['+value.map(stable).join(',')+']';
    if(value&&typeof value==='object')return '{'+Object.keys(value).sort().map(k=>JSON.stringify(k)+':'+stable(value[k])).join(',')+'}';
    if(typeof value==='string'&&/[^\x00-\x7f]/.test(value))throw Error('non-ASCII transaction data denied');
    return JSON.stringify(value);
  };
  const get=async path=>{
    const r=await fetch(path,{cache:'no-store'});const body=await r.json();
    if(!r.ok)throw Error(body.error||`HTTP ${r.status}`);return body;
  };
  const post=async(path,body)=>{
    const r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body),cache:'no-store'});
    const data=await r.json();if(!r.ok){const e=Error(data.error||`HTTP ${r.status}`);e.code=data.code;e.retry=data.retry_after;throw e;}return data;
  };
  function openDb(){return new Promise((resolve,reject)=>{
    const r=indexedDB.open('fortyx-research-wallet-v13',1);
    r.onupgradeneeded=()=>r.result.createObjectStore('wallets');
    r.onerror=()=>reject(r.error);r.onsuccess=()=>resolve(r.result);
  });}
  async function dbAction(mode,key,value){const db=await openDb();
    return new Promise((resolve,reject)=>{
      const tx=db.transaction('wallets',mode),store=tx.objectStore('wallets');
      const req=value===undefined?store.get(key):store.put(value,key);
      req.onsuccess=()=>resolve(req.result);req.onerror=()=>reject(tx.error);
      tx.oncomplete=()=>db.close();tx.onerror=()=>{db.close();reject(tx.error);};
    });}
  async function dbDelete(key){const db=await openDb();
    return new Promise((resolve,reject)=>{
      const tx=db.transaction('wallets','readwrite'),store=tx.objectStore('wallets');
      const req=store.delete(key);
      req.onsuccess=()=>resolve();req.onerror=()=>reject(tx.error);
      tx.oncomplete=()=>db.close();tx.onerror=()=>{db.close();reject(tx.error);};
    });}
  async function profile(){
    const data=await get('/api/overview');
    if(data.native_symbol!=='FYX'||data.total_supply!==500000000||!data.genesis_hash)throw Error(tr('w.err.network','FYX研究ネットを確認できません'));
    return data;
  }
  // ------------------------------------------------------------ vault session
  const vaultKeyOf=g=>'vault:'+g;
  const failStore={
    getItem:k=>{try{return localStorage.getItem(k);}catch(e){return null;}},
    setItem:(k,v)=>{try{localStorage.setItem(k,v);}catch(e){}},
    removeItem:k=>{try{localStorage.removeItem(k);}catch(e){}}
  };
  async function readVaultEnv(g){
    const raw=await dbAction('readonly',vaultKeyOf(g));
    if(!raw)return null;
    try{return JSON.parse(raw);}catch(e){return null;}
  }
  async function writeVaultEnv(g,env){await dbAction('readwrite',vaultKeyOf(g),JSON.stringify(env));}
  // ------------------------------------------------------------ device key
  // Envelope v2 sealing key: a non-extractable AES-256-GCM CryptoKey
  // stored in the same IndexedDB store under its own key. Anyone with
  // this browser profile (and the OS account behind it) can unlock;
  // that is the accepted D1 trade-off, mitigated by the optional
  // password re-seal (setVaultPassword) and the phrase backup.
  const deviceKeyOf=g=>'devicekey:'+g;
  async function getDeviceKey(g){
    try{const key=await dbAction('readonly',deviceKeyOf(g));return key||null;}
    catch(e){return null;}
  }
  async function getOrCreateDeviceKey(g){
    let key=await getDeviceKey(g);
    if(!key){
      if(!crypto?.subtle)throw Error(tr('w.err.noWebCrypto','このブラウザはWebCrypto非対応'));
      key=await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']);
      await dbAction('readwrite',deviceKeyOf(g),key);
    }
    return key;
  }
  // Open a v2 (device-key) vault envelope into a session. Returns the
  // payload. Throws when the device key is missing or does not match.
  async function openDeviceVault(g,env){
    const key=await getDeviceKey(g);
    if(!key)throw Error(tr('w2.err.noDeviceKey','このブラウザにデバイスキーがありません（別のブラウザで作成された金庫は、復旧フレーズで復元してください）'));
    const payload=await V.decryptVaultDevice(key,env);
    if(payload.kind==='ecdsa')setEcdsaSession(null,payload);
    else await setSessionAsync(null,payload);
    return payload;
  }
  // Re-seal the live session payload (used after backedUpAt updates and
  // by the auto-create flow). Keeps whichever envelope form is current.
  async function resealSessionVault(){
    if(!session||!network)return;
    const g=network.genesis_hash;
    const env=await readVaultEnv(g);
    if(env&&V.isDeviceEnvelope(env)){
      const key=await getDeviceKey(g);
      if(!key)throw Error(tr('w2.err.noDeviceKey','このブラウザにデバイスキーがありません（別のブラウザで作成された金庫は、復旧フレーズで復元してください）'));
      await writeVaultEnv(g,await V.encryptVaultDevice(key,session.payload));
    }else if(env){
      await writeVaultEnv(g,await V.encryptVault(session.password,session.payload));
    }
  }
  function vaultPassword(create){
    const pw=$('fyx-vault-password')?.value||'';
    if(create){
      const pw2=$('fyx-vault-password-confirm')?.value||'';
      if(pw!==pw2)throw Error(tr('w.err.passwordMismatch','パスワードが一致しません'));
    }
    if(!V||pw.length<V.MIN_PASSWORD_LENGTH)throw Error(tr('w.err.passwordLength','パスワードは{min}文字以上にしてください',{min:V?V.MIN_PASSWORD_LENGTH:12}));
    return pw;
  }
  function syncAccountSelect(){
    const sel=$('fyx-account-alg');
    if(sel)sel.value=active&&active.algorithm===ALG_ECDSA?ALG_ECDSA:ALG_PQ;
    publishNativeState();
  }
  function setSession(password,payload,master32){
    clearSession();
    let seed,master=null;
    if(payload.kind==='master12'){
      // master12 needs the BIP39-resolved master (async); callers either
      // pass it in (account switch, where the session already holds it)
      // or go through setSessionAsync.
      if(!master32)throw Error(tr('w2.err.masterUnresolved','マスターシードの導出が完了していません'));
      master=Uint8Array.from(master32);
      seed=V.deriveMldsaSeed(master,payload.index||0);
    }else{
      seed=V.payloadSeed(payload);
      if(payload.kind==='master')master=V.unhex(payload.master);
    }
    session={password:password,payload:payload,seed:seed,ecdsa:null,activeAlg:ALG_PQ,master32:master};
    const wallet=PQ.walletFromSeed(seed);
    active={algorithm:ALG_PQ,address:wallet.address,publicHex:wallet.public_key,seedHex:PQ.hex(seed)};
    syncAccountSelect();
    return wallet;
  }
  async function setSessionAsync(password,payload){
    if(payload.kind==='master12'){
      const master32=await V.resolveMaster32(payload);
      try{return setSession(password,payload,master32);}
      finally{master32.fill(0);}
    }
    return setSession(password,payload);
  }
  function setEcdsaSession(password,payload){
    // A master12 session already holds the resolved master32; keep a
    // copy across clearSession() so the ECDSA account can be derived
    // synchronously during account switches.
    const heldMaster=session&&session.master32?Uint8Array.from(session.master32):null;
    clearSession();
    if(!EC)throw Error(tr('w.err.noEcdsaLib','ECDSAライブラリが読み込まれていません'));
    let scalar;
    if(payload.kind==='master'){
      scalar=EC.deriveScalarFromMaster(V.unhex(payload.master),payload.index||0);
    }else if(payload.kind==='master12'){
      if(!heldMaster)throw Error(tr('w2.err.masterUnresolved','マスターシードの導出が完了していません'));
      scalar=EC.deriveScalarFromMaster(heldMaster,payload.index||0);
    }else if(payload.kind==='ecdsa'){
      scalar=V.unhex(payload.scalarHex);
    }else{
      if(heldMaster)heldMaster.fill(0);
      throw Error(tr('w.err.ecdsaNeedsMaster','ECDSA口座はマスターシード方式の金庫でのみ利用できます（シード単体インポートの金庫では導出できません）'));
    }
    try{
      const wallet=EC.walletFromScalar(scalar);
      session={password:password,payload:payload,seed:null,ecdsa:scalar,activeAlg:ALG_ECDSA,master32:heldMaster};
      active={algorithm:ALG_ECDSA,address:wallet.address,publicHex:wallet.public_key};
      syncAccountSelect();
      return wallet;
    }catch(e){scalar.fill(0);if(heldMaster)heldMaster.fill(0);throw e;}
  }
  function clearSession(){
    if(session&&session.seed)session.seed.fill(0);
    if(session&&session.ecdsa)session.ecdsa.fill(0);
    if(session&&session.master32)session.master32.fill(0);
    session=null;
  }
  async function switchAccount(){
    const sel=$('fyx-account-alg');if(!sel)return;
    const target=sel.value;
    try{
      if(!session)throw Error(tr('w.err.createOrUnlock','まずウォレットを作成／解錠してください'));
      if(target===ALG_ECDSA){
        if(active&&active.algorithm===ALG_ECDSA)return;
        setEcdsaSession(session.password,session.payload);
      }else if(target===ALG_PQ){
        if(active&&active.algorithm===ALG_PQ)return;
        if(session.payload.kind==='ecdsa')throw Error(tr('w.err.mldsaNeedsSeed','この金庫はECDSA専用です。ML-DSA口座はマスターシード／シード方式の金庫で利用できます'));
        const heldMaster=session.master32?Uint8Array.from(session.master32):undefined;
        try{setSession(session.password,session.payload,heldMaster);}
        finally{if(heldMaster)heldMaster.fill(0);}
      }else return;
      output('fyx-browser-status',tr('w.status.connectedDev','接続済み（開発ネット専用） [{alg}]: {address}',{alg:algLabel(active.algorithm),address:active.address}));
      await refresh();
    }catch(e){
      syncAccountSelect();
      output('fyx-browser-status',tr('w.fail.switch','切替失敗: {message}',{message:e.message}));
    }
  }
  function lockWallet(reason){
    const wasUnlocked=!!session;
    clearSession();
    if(active&&(active.algorithm===ALG_PQ||active.algorithm===ALG_ECDSA))active=null;
    syncAccountSelect();
    if($('fyx-vault-password'))$('fyx-vault-password').value='';
    if($('fyx-vault-password-confirm'))$('fyx-vault-password-confirm').value='';
    if(wasUnlocked)output('fyx-vault-status',reason?tr('w.vault.lockedReason','ロックしました（{reason}）。復号済みシードはメモリから消去済みです。再読み込みでもロック状態から始まります。',{reason:reason}):tr('w.vault.locked','ロックしました。復号済みシードはメモリから消去済みです。再読み込みでもロック状態から始まります。'));
  }
  async function assertNoWallet(g){
    if(await readVaultEnv(g))throw Error(tr('w.err.vaultExists','このネットには金庫（Vault）が既にあります'));
    if(await dbAction('readonly',g))throw Error(tr('w.err.keyExists','このネット用の鍵は既に登録されています'));
  }
  async function createWallet(){
    if(!indexedDB)throw Error(tr('w.err.noIndexedDb','このブラウザはIndexedDB非対応'));
    const alg=($('fyx-browser-alg')?.value||ALG_PQ);
    network=await profile();
    const g=network.genesis_hash;
    if(alg===ALG_PQ){
      if(!PQ||!V)throw Error(tr('w.err.noPqLib','ML-DSA-65／金庫ライブラリが読み込まれていません'));
      if(await readVaultEnv(g))throw Error(tr('w.err.vaultExistsLoad','このネットには金庫（Vault）が既にあります。「保存済み鍵を読み込み」で状態を確認し、パスワードで解錠してください'));
      if(await dbAction('readonly',g))throw Error(tr('w.err.keyExistsMigrate','このネット用の鍵は既に登録されています（平文の旧形式なら「金庫へ移行」を使ってください）'));
      if(!crypto?.getRandomValues)throw Error(tr('w.err.noRandom','このブラウザは安全な乱数生成に非対応'));
      const pw=vaultPassword(true);
      const master=new Uint8Array(32);crypto.getRandomValues(master);
      try{
        const phrase=V.mnemonicFromMaster(master);
        const payload={kind:'master',master:V.hex(master),index:0};
        const env=await V.encryptVault(pw,payload);
        await writeVaultEnv(g,env);
        setSession(pw,payload);
        output('fyx-vault-phrase',tr('w.vault.phrase','復旧フレーズ（24単語・この作成直後だけ表示します。コピー機能はありません。紙などオフラインで控えてください）:\n{phrase}',{phrase:phrase}));
        output('fyx-vault-status',tr('w.vault.createdAutoLock','金庫を作成し、解錠中です。無操作5分／タブ非表示60秒で自動ロックします。'));
        output('fyx-browser-status',tr('w.status.created','作成済み [ML-DSA-65（耐量子）・金庫に暗号化保存]: {address}\nシードは平文では保存されません。復旧フレーズがあれば別のブラウザでも復元できますが、実資産には使わないでください。',{address:active.address}));
      }finally{master.fill(0);}
    }else if(alg===ALG_ECDSA){
      if(!EC||!V)throw Error(tr('w.err.noEcdsaLib','ECDSAライブラリが読み込まれていません'));
      if(await readVaultEnv(g))throw Error(tr('w.err.vaultExistsLoad','このネットには金庫（Vault）が既にあります。「保存済み鍵を読み込み」で状態を確認し、パスワードで解錠してください'));
      if(await dbAction('readonly',g))throw Error(tr('w.err.keyExistsMigrate','このネット用の鍵は既に登録されています（平文の旧形式なら「金庫へ移行」を使ってください）'));
      if(!crypto?.getRandomValues)throw Error(tr('w.err.noRandom','このブラウザは安全な乱数生成に非対応'));
      const pw=vaultPassword(true);
      const master=new Uint8Array(32);crypto.getRandomValues(master);
      try{
        const phrase=V.mnemonicFromMaster(master);
        const payload={kind:'master',master:V.hex(master),index:0};
        const env=await V.encryptVault(pw,payload);
        await writeVaultEnv(g,env);
        setEcdsaSession(pw,payload);
        output('fyx-vault-phrase',tr('w.vault.phrase','復旧フレーズ（24単語・この作成直後だけ表示します。コピー機能はありません。紙などオフラインで控えてください）:\n{phrase}',{phrase:phrase}));
        output('fyx-vault-status',tr('w.vault.createdAutoLock','金庫を作成し、解錠中です。無操作5分／タブ非表示60秒で自動ロックします。'));
        output('fyx-browser-status',tr('w.status.createdEcdsa','作成済み [ECDSA-secp256k1（NOT POST-QUANTUM・耐量子ではありません）・金庫に暗号化保存]: {address}\n秘密鍵は平文では保存されません。復旧フレーズがあれば別のブラウザでも復元できますが、実資産には使わないでください。',{address:active.address}));
      }finally{master.fill(0);}
    }else{
      if(await readVaultEnv(g))throw Error(tr('w.err.vaultExists','このネットには金庫（Vault）が既にあります'));
      if(await dbAction('readonly',g))throw Error(tr('w.err.keyExists','このネット用の鍵は既に登録されています'));
      if(!crypto?.subtle)throw Error(tr('w.err.noWebCrypto','このブラウザはWebCrypto非対応'));
      const keys=await crypto.subtle.generateKey({name:'Ed25519'},false,['sign','verify']);
      const publicHex=hex(await crypto.subtle.exportKey('raw',keys.publicKey));
      const derived=await get('/api/wallet/derive?public_key='+publicHex);
      if(!isAddress(derived.address))throw Error(tr('w.err.deriveFailed','公開アドレスの導出に失敗'));
      const record={publicHex,address:derived.address,publicKey:keys.publicKey,privateKey:keys.privateKey};
      await dbAction('readwrite',network.genesis_hash,record);
      active={algorithm:ALG_DEMO,address:record.address,publicHex,privateKey:keys.privateKey};
      output('fyx-browser-status',tr('w.status.createdDemo','作成済み [Ed25519（開発用レガシー・耐量子ではありません）]: {address}\n※秘密鍵は非抽出のままブラウザに保存。ブラウザ消去で復元不能。',{address:active.address}));
    }
    await refresh();
  }
  async function importSeed(){
    if(!PQ||!V)throw Error(tr('w.err.noPqLib','ML-DSA-65／金庫ライブラリが読み込まれていません'));
    if(!indexedDB)throw Error(tr('w.err.noIndexedDb','このブラウザはIndexedDB非対応'));
    const raw=($('fyx-browser-seed')?.value||'').trim().toLowerCase().replace(/\s+/g,'');
    if(!raw)throw Error(tr('w.err.seedRequired','シードを入力してください'));
    let seed;
    if(/^[0-9a-f]{64}$/.test(raw)){
      seed=PQ.unhex(raw);
    }else if(/^[0-9a-f]+$/.test(raw)){
      // Python形式ウォレットの private_key（PKCS#8 PEMのhex）からシードを取り出す
      seed=PQ.seedFromPrivatePem(PQ.unhex(raw));
    }else{
      throw Error(tr('w.err.seedFormat','シード形式が不正（32バイトhex、またはPython形式の秘密鍵hex）'));
    }
    try{
      network=await profile();
      const g=network.genesis_hash;
      if(await readVaultEnv(g))throw Error(session?tr('w.err.walletExists','このネットのウォレットは既にあります'):tr('w.err.importVaultExists','このネットには金庫があります。インポートは新規作成時のみ可能です（先に金庫を解錠してください）'));
      if(await dbAction('readonly',g))throw Error(tr('w.err.keyExists','このネット用の鍵は既に登録されています'));
      const pw=vaultPassword(true);
      const payload={kind:'seed',seedHex:PQ.hex(seed)};
      const env=await V.encryptVault(pw,payload);
      await writeVaultEnv(g,env);
      setSession(pw,payload);
    }finally{seed.fill(0);}
    if($('fyx-browser-seed'))$('fyx-browser-seed').value='';
    output('fyx-vault-status',tr('w.vault.created','金庫を作成し、解錠中です。'));
    output('fyx-browser-status',tr('w.status.imported','インポート済み [ML-DSA-65（耐量子）・金庫に暗号化保存]: {address}',{address:active.address}));
    await refresh();
  }
  async function importEcdsaScalar(){
    if(!EC||!V)throw Error(tr('w.err.noEcdsaLib','ECDSAライブラリが読み込まれていません'));
    if(!indexedDB)throw Error(tr('w.err.noIndexedDb','このブラウザはIndexedDB非対応'));
    const raw=($('fyx-browser-ecdsa-scalar')?.value||'').trim().toLowerCase().replace(/\s+/g,'');
    if(!/^[0-9a-f]{64}$/.test(raw))throw Error(tr('w.err.scalarFormat','スカラー形式が不正（32バイトhex）'));
    const scalar=V.unhex(raw);
    try{
      EC.walletFromScalar(scalar); // 有効なスカラーか（0以上・曲線位数未満）を保存前に検証
    }catch(e){scalar.fill(0);throw Error(tr('w.err.scalarInvalid','有効なsecp256k1秘密鍵スカラーではありません'));}
    try{
      network=await profile();
      const g=network.genesis_hash;
      if(await readVaultEnv(g))throw Error(session?tr('w.err.walletExists','このネットのウォレットは既にあります'):tr('w.err.importVaultExists','このネットには金庫があります。インポートは新規作成時のみ可能です（先に金庫を解錠してください）'));
      if(await dbAction('readonly',g))throw Error(tr('w.err.keyExists','このネット用の鍵は既に登録されています'));
      const pw=vaultPassword(true);
      const payload={kind:'ecdsa',scalarHex:PQ.hex(scalar)};
      const env=await V.encryptVault(pw,payload);
      await writeVaultEnv(g,env);
      setEcdsaSession(pw,payload);
    }finally{scalar.fill(0);}
    if($('fyx-browser-ecdsa-scalar'))$('fyx-browser-ecdsa-scalar').value='';
    output('fyx-vault-status',tr('w.vault.created','金庫を作成し、解錠中です。'));
    output('fyx-browser-status',tr('w.status.importedEcdsa','インポート済み [ECDSA-secp256k1（NOT POST-QUANTUM・耐量子ではありません）・金庫に暗号化保存]: {address}',{address:active.address}));
    await refresh();
  }
  async function importPhrase(){
    if(!V)throw Error(tr('w.err.noVaultLib','金庫ライブラリが読み込まれていません'));
    const text=($('fyx-vault-phrase-import')?.value||'').trim();
    if(!text)throw Error(tr('w.err.phraseRequired','復旧フレーズを入力してください'));
    // Word-count auto-detection (design §2.3): 12 words (16-byte
    // entropy) restore a master12 wallet, 24 words (32 bytes) restore
    // the legacy master wallet. mnemonicEntropy validates the words
    // and the checksum; the user never picks a format.
    const entropy=V.mnemonicEntropy(text);
    let payload;
    if(entropy.length===16){
      payload={kind:'master12',entropy:V.hex(entropy),index:0,backedUpAt:Date.now()};
    }else if(entropy.length===32){
      payload={kind:'master',master:V.hex(entropy),index:0};
    }else{
      entropy.fill(0);
      throw Error(tr('w.err.phraseLength','復旧フレーズは12単語または24単語で入力してください'));
    }
    try{
      network=await profile();
      const g=network.genesis_hash;
      if(await readVaultEnv(g))throw Error(session?tr('w.err.walletExists','このネットのウォレットは既にあります'):tr('w.err.restoreVaultExists','このネットには金庫があります。復元は新規作成時のみ可能です'));
      if(await dbAction('readonly',g))throw Error(tr('w.err.keyExists','このネット用の鍵は既に登録されています'));
      const pw=vaultPassword(true);
      const env=await V.encryptVault(pw,payload);
      await writeVaultEnv(g,env);
      await setSessionAsync(pw,payload);
    }finally{entropy.fill(0);}
    if($('fyx-vault-phrase-import'))$('fyx-vault-phrase-import').value='';
    hideCreateCta();
    output('fyx-vault-status',tr('w.vault.created','金庫を作成し、解錠中です。'));
    output('fyx-browser-status',tr('w.status.restored','復元済み [ML-DSA-65（耐量子）・金庫に暗号化保存]: {address}',{address:active.address}));
    await refresh();
  }
  async function unlockWallet(){
    if(!V)throw Error(tr('w.err.noVaultLib','金庫ライブラリが読み込まれていません'));
    network=await profile();
    const g=network.genesis_hash;
    const env=await readVaultEnv(g);
    if(!env)throw Error(tr('w.err.noVault','このネットに金庫はありません'));
    if(V.isDeviceEnvelope(env)){
      // v2: device-key unlock — no password, no backoff (nothing to
      // brute-force locally; the root of protection is the profile).
      const payload=await openDeviceVault(g,env);
      output('fyx-vault-status',tr('w2.vault.unlockedDevice','解錠しました（このブラウザのデバイスキーで自動解錠）。無操作5分／タブ非表示60秒で自動ロックします。'));
      output('fyx-browser-status',payload.kind==='ecdsa'
        ?tr('w.status.connectedDev','接続済み（開発ネット専用） [{alg}]: {address}',{alg:algLabel(active.algorithm),address:active.address})
        :tr('w.status.connected','接続済み（金庫・解錠中） [ML-DSA-65（耐量子）]: {address}',{address:active.address}));
      syncVaultFormMode();
      await refresh();
      return;
    }
    const wait=V.backoffWaitSeconds(failStore,Date.now());
    if(wait>0)throw Error(tr('w.err.unlockBackoff','解錠失敗が続いています。あと {wait} 秒待ってから再試行してください',{wait:wait}));
    const pw=$('fyx-vault-password')?.value||'';
    let payload;
    try{
      payload=await V.decryptVault(env,pw);
    }catch(e){
      const f=V.recordUnlockFailure(failStore,Date.now());
      throw Error(e.message+(f.delaySeconds?tr('w.err.unlockFailNote','（連続失敗 {count} 回。次回の試行は {delay} 秒後まで不可）',{count:f.count,delay:f.delaySeconds}):''));
    }
    V.clearUnlockFails(failStore);
    if(payload.kind==='ecdsa'){
      setEcdsaSession(pw,payload);
      output('fyx-vault-status',tr('w.vault.unlocked','解錠しました。無操作5分／タブ非表示60秒で自動ロックします。'));
      output('fyx-browser-status',tr('w.status.connectedDev','接続済み（開発ネット専用） [{alg}]: {address}',{alg:algLabel(active.algorithm),address:active.address}));
    }else{
      await setSessionAsync(pw,payload);
      output('fyx-vault-status',tr('w.vault.unlocked','解錠しました。無操作5分／タブ非表示60秒で自動ロックします。'));
      output('fyx-browser-status',tr('w.status.connected','接続済み（金庫・解錠中） [ML-DSA-65（耐量子）]: {address}',{address:active.address}));
    }
    syncVaultFormMode();
    await refresh();
  }
  async function migrateWallet(){
    if(!V)throw Error(tr('w.err.noVaultLib','金庫ライブラリが読み込まれていません'));
    network=await profile();
    const g=network.genesis_hash;
    if(await readVaultEnv(g))throw Error(tr('w.err.vaultExistsPlain','このネットには既に金庫があります'));
    const record=await dbAction('readonly',g);
    if(!record)throw Error(tr('w.err.noLegacyKey','移行対象の保存鍵がありません'));
    const payload=V.payloadFromLegacyRecord(record); // Ed25519レコードは対象外（例外）
    const pw=vaultPassword(true);
    const env=await V.encryptVault(pw,payload);
    await writeVaultEnv(g,env);
    const check=await V.decryptVault(await readVaultEnv(g),pw);
    if(check.kind!=='seed'||check.seedHex!==payload.seedHex)
      throw Error(tr('w.err.migrateVerify','移行の検証に失敗しました（平文レコードは削除していません）'));
    await dbDelete(g); // 平文コピーを削除し、金庫だけを残す
    setSession(pw,payload);
    output('fyx-vault-status',tr('w.vault.migrated','移行完了：平文の保存鍵を削除し、暗号化金庫のみにしました。'));
    output('fyx-browser-status',tr('w.status.connected','接続済み（金庫・解錠中） [ML-DSA-65（耐量子）]: {address}',{address:active.address}));
    await refresh();
  }
  async function backupExport(){
    if(!V)throw Error(tr('w.err.noVaultLib','金庫ライブラリが読み込まれていません'));
    if(!session)throw Error(tr('w.err.unlockFirst','先に金庫を解錠してください'));
    const bpw=$('fyx-vault-backup-password')?.value||'';
    const text=await V.exportBackup(bpw,session.payload); // バックアップ用パスワード（12文字以上）を強制
    if($('fyx-vault-backup-text'))$('fyx-vault-backup-text').value=text;
    output('fyx-vault-status',tr('w.vault.backupCreated','暗号化バックアップを作成しました（下の欄）。バックアップ用パスワードはウォレットのパスワードとは別です。改ざんされたファイルは読み込めません。'));
  }
  async function backupImport(){
    if(!V)throw Error(tr('w.err.noVaultLib','金庫ライブラリが読み込まれていません'));
    const text=($('fyx-vault-backup-text')?.value||'').trim();
    if(!text)throw Error(tr('w.err.backupRequired','バックアップJSONを貼り付けてください'));
    const bpw=$('fyx-vault-backup-password')?.value||'';
    const payload=await V.importBackup(text,bpw); // 間違ったパスワード・改ざんはここで例外
    network=await profile();
    const g=network.genesis_hash;
    await assertNoWallet(g);
    const pw=vaultPassword(true);
    const env=await V.encryptVault(pw,payload);
    await writeVaultEnv(g,env);
    if(payload.kind==='ecdsa'){
      setEcdsaSession(pw,payload);
      output('fyx-vault-status',tr('w.vault.backupRestored','バックアップから金庫を作成し、解錠中です。'));
      output('fyx-browser-status',tr('w.status.restoredEcdsa','復元済み [ECDSA-secp256k1（NOT POST-QUANTUM・耐量子ではありません）・金庫に暗号化保存]: {address}',{address:active.address}));
    }else{
      await setSessionAsync(pw,payload);
      output('fyx-vault-status',tr('w.vault.backupRestored','バックアップから金庫を作成し、解錠中です。'));
      output('fyx-browser-status',tr('w.status.restored','復元済み [ML-DSA-65（耐量子）・金庫に暗号化保存]: {address}',{address:active.address}));
    }
    hideCreateCta();
    await refresh();
  }
  async function copyAddress(){
    if(!active)throw Error(tr('w.err.createOrUnlock','まずウォレットを作成／解錠してください'));
    if(!navigator.clipboard?.writeText)throw Error(tr('w.err.noClipboard','このブラウザはクリップボードに非対応です'));
    await navigator.clipboard.writeText(active.address);
    if(V)V.scheduleClipboardClear({clipboard:navigator.clipboard,text:active.address});
    output('fyx-browser-status',tr('w.status.addressCopied','アドレスをコピーしました（30秒後に自動消去します）: {address}',{address:active.address}));
  }
  async function loadWallet(){
    network=await profile();const g=network.genesis_hash;
    const env=await readVaultEnv(g);
    if(env){
      nativeVaultExists=true;
      hideCreateCta();
      if(session){
        if(session.activeAlg===ALG_ECDSA&&session.ecdsa){
          const wallet=EC.walletFromScalar(session.ecdsa);
          active={algorithm:ALG_ECDSA,address:wallet.address,publicHex:wallet.public_key};
          syncAccountSelect();
          output('fyx-browser-status',tr('w.status.connectedDev','接続済み（開発ネット専用） [{alg}]: {address}',{alg:algLabel(active.algorithm),address:active.address}));
        }else{
          const wallet=PQ.walletFromSeed(session.seed);
          active={algorithm:ALG_PQ,address:wallet.address,publicHex:wallet.public_key,seedHex:PQ.hex(session.seed)};
          syncAccountSelect();
          output('fyx-browser-status',tr('w.status.connected','接続済み（金庫・解錠中） [ML-DSA-65（耐量子）]: {address}',{address:active.address}));
        }
        await refresh();
      }else if(V.isDeviceEnvelope(env)){
        output('fyx-vault-status',tr('w2.vault.lockedDevice','金庫はロックされています。「金庫を解錠」を押すと、このブラウザのデバイスキーで開けます（パスワードは不要です）。'));
        output('fyx-browser-status',tr('w2.status.vaultLockedDevice','金庫がロックされています。「金庫を解錠」を押してください（パスワードは不要です）。'));
      }else{
        output('fyx-vault-status',tr('w.vault.lockedNote','金庫はロックされています。パスワードはメモリにのみ保持され、保存されません。'));
        output('fyx-browser-status',tr('w.status.vaultLocked','金庫がロックされています。パスワードを入力して「金庫を解錠」を押してください。'));
      }
      syncVaultFormMode();
      publishNativeState();
      return;
    }
    const record=await dbAction('readonly',g);
    if(!record){output('fyx-browser-status',tr('w.status.noBrowserKey','このネットに保存されたブラウザ鍵はありません。'));showCreateCta();publishNativeState();return;}
    hideCreateCta();
    if(record.algorithm===ALG_PQ&&record.seedHex){
      output('fyx-vault-status',tr('w.vault.migratePending','移行待ち：旧形式の平文シードがIndexedDBに残っています'));
      output('fyx-browser-status',tr('w.status.legacyKeyFound','平文の保存鍵（旧形式）が見つかりました。新しいパスワードを設定して「金庫へ移行」を押してください。移行すると平文コピーは削除されます。'));
      publishNativeState();
      return;
    }
    // v13以前のEd25519レコード（algorithm欄なし）
    active={algorithm:ALG_DEMO,address:record.address,publicHex:record.publicHex,privateKey:record.privateKey};
    output('fyx-browser-status',tr('w.status.connectedDev','接続済み（開発ネット専用） [{alg}]: {address}',{alg:algLabel(active.algorithm),address:active.address}));
    await refresh();
    publishNativeState();
  }
  async function refresh(){
    if(!active)return;
    const [a,h]=await Promise.all([get('/api/account/'+active.address),get('/api/wallet/history/'+active.address)]);
    output('fyx-browser-balance',tr('w.balance.line','残高: {balance} FYX   手数料: 1 FYX/取引   nonce: {nonce}',{balance:a.balance,nonce:a.nonce}));
    syncBackupBanner(a.balance);
    output('fyx-browser-history',h.items.length?
      h.items.slice(0,10).map(t=>tr('w.history.item','#{height}  {kind}  {amount} FYX  手数料 {fee}  {hash}…',{height:t.height,kind:t.kind,amount:t.amount,fee:t.fee,hash:t.hash.slice(0,16)})).join('\n'):
      tr('w.history.empty','このアドレスに確定済み取引はありません。'));
    await refreshStakingPosition();
  }
  async function refreshStakingPosition(){
    const target=$('fyx-browser-delegate-position');
    if(!active||!target)return;
    try{
      const v=await get('/api/staking/'+active.address);
      const none=tr('w.position.none','なし');
      const unbTotal=(v.unbonding||[]).reduce((sum,x)=>sum+x.amount,0);
      const delItems=Object.entries(v.delegations||{}).filter(([,x])=>x>0)
        .map(([id,x])=>`${id}: ${x} FYX`).join(', ');
      const unbItems=(v.delegation_unbonding||[])
        .map(x=>tr('w.position.unlockItem','{amount} FYX（{height} ブロックで解放）',{amount:x.amount,height:x.unlock_height})).join(', ');
      output('fyx-browser-delegate-position',[
        tr('w.position.title','あなたのステーキング状況'),
        tr('w.position.escrow','エスクロー: ロック {locked} FYX / 引出可能 {withdrawable} FYX / 解除待ち {unbonding} FYX',{locked:v.locked||0,withdrawable:v.withdrawable||0,unbonding:unbTotal}),
        tr('w.position.delegations','委任: {items}',{items:delItems||none}),
        tr('w.position.delegationUnbonding','委任解除待ち: {items}',{items:unbItems||none}),
        tr('w.position.claimable','請求可能報酬: {amount} FYX',{amount:v.claimable_rewards||0})
      ].join('\n'));
    }catch(e){/* informational only; keep the previous display */}
  }
  async function signAndSend(kind,to,amount,policy={}){
    if(!writeEnabled)throw Error(tr('w.err.apiDisabled','接続先が署名済み取引APIを受け付けていません'));
    if(!active)throw Error(tr('w.err.createOrLoad','まず開発専用ウォレットを作成／読み込み（金庫は解錠が必要）'));
    if(active.algorithm===ALG_PQ&&!session)throw Error(tr('w.err.vaultLockedUnlock','金庫がロックされています。解錠してください'));
    if(active.algorithm===ALG_ECDSA&&!(session&&session.ecdsa&&session.activeAlg===ALG_ECDSA))throw Error(tr('w.err.vaultLockedUnlock','金庫がロックされています。解錠してください'));
    const p=await profile();if(p.genesis_hash!==network.genesis_hash)throw Error(tr('w.err.genesisChanged','ネットワークのジェネシスが変わりました'));
    if(!isAddress(to))throw Error(tr('w.err.badRecipient','送金先アドレスが無効'));
    if(!Number.isSafeInteger(amount)||amount<0||amount>1000000)throw Error(tr('w.err.amountInteger','FYX整数単位で入力してください'));
    const account=await get('/api/account/'+active.address);
    const tx={chain_id:p.chain_id,kind,sender:active.address,recipient:to,amount,
              nonce:account.nonce+1,fee:1,policy};
    // TX-SLIM v2 (design §6.1): the signing domain comes from the chain
    // profile; on a slim-v2 chain a registered account omits public_key
    // from auth (the ledger resolves the key from state).  Registration
    // status comes from the account endpoint's key_registered, falling
    // back to the next-nonce inference for older dashboards.
    const slimV2=p.tx_format==='slim-v2';
    const registered=account.key_registered!==undefined?!!account.key_registered:account.nonce>0;
    const domain=slimV2?'FORTRESS/DEVNET/TX/V2\0':'FORTRESS/DEVNET/TX/V1\0';
    const message=encoder.encode(domain+stable(tx));
    let auth;
    if(active.algorithm===ALG_PQ){
      const signature=PQ.signHex(PQ.unhex(active.seedHex),message);
      auth={algorithm:ALG_PQ,public_key:active.publicHex,signature};
    }else if(active.algorithm===ALG_ECDSA){
      // Scheme-bound: this branch is reachable only with the ECDSA
      // account active and its scalar held by the unlocked session
      // (checked above); the ML-DSA seed is never used here, and the
      // ECDSA scalar is never used by the ML-DSA branch.
      const signature=EC.signHex(session.ecdsa,message);
      auth={algorithm:ALG_ECDSA,public_key:active.publicHex,signature};
    }else{
      const signature=hex(await crypto.subtle.sign('Ed25519',active.privateKey,message));
      auth={algorithm:ALG_DEMO,public_key:active.publicHex,signature};
    }
    if(slimV2&&registered)delete auth.public_key;
    const signed={...tx,auth};
    const receipt=await post('/api/transactions/submit',{tx:signed});
    await refresh();return receipt;
  }
  // ------------------------------------------------------------ send review
  let reviewResolver=null;
  function reviewSend(d){
    const lines=[
      tr('w.review.title','送信内容の確認（署名前に必ず確認してください）'),
      tr('w.review.kind','種別: {kind}',{kind:d.kind}),
      tr('w.review.to','宛先: {to}',{to:d.to}),
      tr('w.review.amount','金額: {amount} FYX',{amount:d.amount}),
      tr('w.review.fee','手数料: {fee} FYX',{fee:d.fee??1}),
      tr('w.review.sigMethod','署名方式: {alg}',{alg:algLabel(active?.algorithm)}),
      d.note||'',
      tr('w.review.note','※開発ネット専用。確定後の取り消しはできません。')
    ].filter(Boolean).join('\n');
    const panel=$('fyx-review'),body=$('fyx-review-body');
    if(!panel||!body)return Promise.resolve(confirm(lines));
    return new Promise(resolve=>{
      if(reviewResolver)reviewResolver(false);
      body.textContent=lines;
      panel.classList.remove('hidden');
      reviewResolver=resolve;
    });
  }
  function settleReview(ok){
    const panel=$('fyx-review');
    if(panel)panel.classList.add('hidden');
    if(reviewResolver){const r=reviewResolver;reviewResolver=null;r(ok);}
  }
  // ============================================================ redesign
  // Wallet-creation redesign (2026-11-30, design WALLET_CREATION_UX_
  // AUDIT; owner decisions D1-D5 as recommended): a dedicated in-
  // dashboard creation flow F0-F5 with zero required input until the
  // phrase check, device-key vault sealing (envelope v2), an
  // incomplete-backup banner (warnings only, no send restriction),
  // an optional password re-seal, and file-based keystore backup.
  let vaultEnvForm='unknown';
  function showCreateCta(){const el=$('fyx-create-cta');if(el)el.classList.remove('hidden');}
  function hideCreateCta(){const el=$('fyx-create-cta');if(el)el.classList.add('hidden');}
  async function syncVaultFormMode(){
    try{
      if(!network)network=await profile();
      const env=await readVaultEnv(network.genesis_hash);
      vaultEnvForm=!env?'none':(V&&V.isDeviceEnvelope(env)?'v2':'v1');
    }catch(e){return;}
    const pwBlock=$('fyx-vault-password-block');
    if(pwBlock)pwBlock.classList.toggle('hidden',vaultEnvForm==='v2');
    const note=$('fyx-vault-device-note');
    if(note)note.classList.toggle('hidden',vaultEnvForm!=='v2');
    const setPw=$('fyx-vault-set-password');
    if(setPw)setPw.classList.toggle('hidden',vaultEnvForm!=='v2');
  }
  function backupIncomplete(){
    return !!(session&&session.payload&&session.payload.kind==='master12'&&!session.payload.backedUpAt);
  }
  function syncBackupBanner(balance){
    const banner=$('fyx-backup-banner');
    if(!banner)return;
    if(!backupIncomplete()){banner.classList.add('hidden');return;}
    banner.classList.remove('hidden');
    let strong=false;
    try{
      if(active&&typeof balance==='number'){
        const key='fortyx.wallet.lastBalance:'+active.address;
        const prev=localStorage.getItem(key);
        if(prev!==null&&balance>Number(prev))strong=true;
        localStorage.setItem(key,String(balance));
      }
    }catch(e){/* storage unavailable: plain banner */}
    banner.classList.toggle('fyx-banner-strong',strong);
    const text=$('fyx-backup-banner-text');
    if(text)text.textContent=strong
      ?tr('w2.banner.strong','残高が増えています。バックアップがまだ終わっていません。今すぐ済ませてください。')
      :tr('w2.banner.text','バックアップがまだ終わっていません。ブラウザのデータを消すとウォレットを失います。');
  }
  async function markBackedUp(){
    if(!session||session.payload.kind!=='master12')return;
    session.payload=V.validatePayload({...session.payload,backedUpAt:Date.now()});
    await resealSessionVault();
    syncBackupBanner();
  }
  // D1 mitigation: upgrade a device-key (v2) vault to a password (v1)
  // vault. Two taps: the first reveals the password fields, the second
  // confirms and re-seals. The reverse direction is never offered.
  async function setVaultPassword(){
    if(!session)throw Error(tr('w.err.lockFirst','先に金庫を解錠してください'));
    const pwBlock=$('fyx-vault-password-block');
    if(pwBlock&&pwBlock.classList.contains('hidden')){
      pwBlock.classList.remove('hidden');
      output('fyx-vault-status',tr('w2.vault.setPasswordHint','新しい金庫パスワード（12文字以上）を入力して、もう一度「パスワードを設定」を押してください。'));
      $('fyx-vault-password')?.focus();
      return;
    }
    network=network||await profile();
    const g=network.genesis_hash;
    const env=await readVaultEnv(g);
    if(!env||!V.isDeviceEnvelope(env))throw Error(tr('w2.err.notDeviceVault','この金庫は既にパスワードで保護されています'));
    const pw=vaultPassword(true);
    await writeVaultEnv(g,await V.encryptVault(pw,session.payload));
    session.password=pw;
    output('fyx-vault-status',tr('w2.vault.passwordSet','パスワードを設定しました。次回からはパスワードで解錠します。大切に保管してください。'));
    syncVaultFormMode();
  }
  async function backupDownload(){
    if(!session)throw Error(tr('w.err.lockFirst','先に金庫を解錠してください'));
    const bpw=backupPassword(true);
    const text=await V.exportBackup(bpw,session.payload);
    const name='fortyx-wallet-backup-'+String(active&&active.address||'').slice(0,8)+'.json';
    const blob=new Blob([text],{type:'application/json'});
    const url=URL.createObjectURL(blob);
    const a=document.createElement('a');
    a.href=url;a.download=name;document.body.appendChild(a);a.click();a.remove();
    setTimeout(()=>URL.revokeObjectURL(url),4000);
    output('fyx-vault-status',tr('w2.backup.downloaded','バックアップファイルを保存しました。パスワードと一緒に安全な場所に保管してください。'));
  }
  function backupFileChosen(file){
    if(!file)return;
    file.text().then(text=>{
      const area=$('fyx-vault-backup-text');
      if(area){area.value=text;output('fyx-vault-status',tr('w2.backup.fileLoaded','ファイルを読み込みました。「バックアップから復元」を押してください。'));}
    }).catch(()=>output('fyx-vault-status',tr('w.err.generic','処理に失敗しました: {message}',{message:'file read failed'})));
  }
  // ------------------------------------------------------------ flow F0-F5
  const flowEscape=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  let flow=null;
  function openCreateFlow(resume){
    flow={step:resume?'f3':'f0',phrase:null,address:active?active.address:null,
      balance:null,registered:false,faucetOk:false,faucetError:null,
      quiz:null,progress:null,existsError:false,resume:!!resume};
    if(resume&&session){
      if(session.payload.kind==='master12')flow.phrase=V.mnemonicFromEntropy16(V.unhex(session.payload.entropy)).split(' ');
      else if(session.payload.kind==='master')flow.phrase=V.mnemonicFromMaster(V.unhex(session.payload.master)).split(' ');
    }
    document.querySelectorAll('.view').forEach(el=>el.classList.add('hidden'));
    $('view-wallet-create')?.classList.remove('hidden');
    document.body.classList.add('fyx-flow-open');
    window.scrollTo({top:0,behavior:'instant'});
    renderFlow();
  }
  function closeCreateFlow(){
    document.body.classList.remove('fyx-flow-open');
    document.querySelectorAll('.view').forEach(el=>el.classList.add('hidden'));
    $('view-wallet')?.classList.remove('hidden');
    document.querySelectorAll('[data-view]').forEach(el=>el.classList.toggle('active',el.dataset.view==='wallet'));
    try{history.replaceState(null,'','#wallet');}catch(e){/* history unavailable */}
    flow=null;
    loadWallet().catch(()=>{});
  }
  function resumeBackupFlow(){
    if(!session||!active){output('fyx-vault-status',tr('w2.banner.needUnlock','バックアップするには、まず金庫を解錠してください。'));return;}
    if(session.payload.kind!=='master12'&&session.payload.kind!=='master'){
      output('fyx-vault-status',tr('w2.banner.needUnlock','バックアップするには、まず金庫を解錠してください。'));return;
    }
    openCreateFlow(true);
  }
  function flowStepRow(key,label){
    const state=flow.progress?flow.progress[key]:'wait';
    const mark=state==='done'?'✓':state==='error'?'!':state==='active'?'…':'·';
    return '<li class="fyx-flow-step" data-state="'+state+'"><span class="fyx-flow-mark">'+mark+'</span>'+flowEscape(label)+'</li>';
  }
  function renderFlow(){
    const body=$('fyx-flow-body');
    if(!body||!flow)return;
    let html='';
    if(flow.step==='f0'){
      html='<h3>'+flowEscape(tr('w2.flow.title','ウォレットを作成'))+'</h3>'
        +(flow.existsError?'<p class="notice error" role="alert">'+flowEscape(tr('w2.flow.exists','このブラウザには既にウォレットがあります。'))+'</p>':'')
        +'<p>'+flowEscape(tr('w2.flow.f0.body','パスワードも入力欄もありません。ボタンを押すだけで、鍵の作成からテスト用コインの受け取りまで自動で進みます。'))+'</p>'
        +'<div class="button-row"><button class="primary-action" type="button" data-flow-action="start">'+flowEscape(tr('w2.flow.f0.start','ウォレットを作成する'))+'</button></div>'
        +'<p class="small">'+flowEscape(tr('w2.flow.f0.note','作成の最後に、復旧用の12単語を確認します（1分ほど）。'))+'</p>';
    }else if(flow.step==='f1'){
      html='<h3>'+flowEscape(tr('w2.flow.title','ウォレットを作成'))+'</h3>'
        +'<p>'+flowEscape(tr('w2.flow.working','作成中です。そのままお待ちください…'))+'</p>'
        +'<ul class="fyx-flow-steps">'
        +flowStepRow('create',tr('w2.flow.step.create','鍵を作成しています'))
        +flowStepRow('save',tr('w2.flow.step.save','このブラウザに安全に保存しています'))
        +flowStepRow('faucet',tr('w2.flow.step.faucet','テスト用コインを受け取っています'))
        +flowStepRow('register',tr('w2.flow.step.register','鍵をチェーンに登録しています'))
        +'</ul>';
    }else if(flow.step==='f2'){
      html='<h3>'+flowEscape(tr('w2.flow.done.title','ウォレットができました'))+'</h3>'
        +'<p class="small">'+flowEscape(tr('w2.flow.done.address','あなたのアドレス'))+'</p>'
        +'<p class="mono fyx-flow-address">'+flowEscape(flow.address||'')+'</p>'
        +(flow.balance!==null?'<p>'+flowEscape(tr('w2.flow.done.balance','残高: {balance} FYX',{balance:flow.balance}))+'</p>':'')
        +'<p>'+flowEscape(flow.registered
          ?tr('w2.flow.done.registered','鍵の登録: 完了')
          :tr('w2.flow.done.unregistered','鍵の登録: 初回の送金時に自動で登録されます'))+'</p>'
        +(flow.faucetError?'<p class="notice error" role="alert">'+flowEscape(tr('w2.flow.done.faucetRetry','コインの受け取りに失敗しました。あとでもう一度試せます。'))+'</p>'
          +'<div class="button-row"><button type="button" data-flow-action="retry-faucet">'+flowEscape(tr('w2.flow.done.retry','もう一度受け取る'))+'</button></div>':'')
        +'<div class="button-row"><button class="primary-action" type="button" data-flow-action="backup">'+flowEscape(tr('w2.flow.backupNow','バックアップする（おすすめ）'))+'</button>'
        +'<button type="button" data-flow-action="later">'+flowEscape(tr('w2.flow.later','あとで'))+'</button></div>';
    }else if(flow.step==='f3'&&flow.phrase){
      html='<h3>'+flowEscape(tr('w2.flow.f3.title','復旧フレーズを書き留めてください'))+'</h3>'
        +'<p class="notice error" role="alert">'+flowEscape(tr('w2.flow.f3.warn','この12単語があれば、別の端末でもウォレットを復元できます。失くすと二度と復元できません。紙に書いて、他人に見せないでください。'))+'</p>'
        +'<ol class="fyx-flow-words">'+flow.phrase.map((w,i)=>'<li><span class="fyx-flow-word-n">'+(i+1)+'</span>'+flowEscape(w)+'</li>').join('')+'</ol>'
        +'<div class="button-row"><button type="button" data-flow-action="copy-phrase">'+flowEscape(tr('w2.flow.f3.copy','フレーズをコピー'))+'</button>'
        +'<button class="primary-action" type="button" data-flow-action="to-quiz">'+flowEscape(tr('w2.flow.f3.next','書き留めたので次へ'))+'</button>'
        +'<button type="button" data-flow-action="later">'+flowEscape(tr('w2.flow.later','あとで'))+'</button></div>'
        +'<p class="small" id="fyx-flow-copy-note"></p>';
    }else if(flow.step==='f4'&&flow.quiz){
      const q=flow.quiz;
      const finished=q.step>=q.positions.length;
      html='<h3>'+flowEscape(tr('w2.flow.f4.title','確認のため、指定の単語を選んでください'))+'</h3>'
        +(finished
          ?'<p>'+flowEscape(tr('w2.flow.f4.done','確認できました'))+'</p>'
          :'<p>'+flowEscape(tr('w2.flow.f4.pick','{n} 番目の単語はどれですか？',{n:q.positions[q.step]+1}))+'</p>')
        +(q.wrong?'<p class="notice error" role="alert">'+flowEscape(tr('w2.flow.f4.wrong','違います。フレーズを見直してください。'))+'</p>':'')
        +'<div class="fyx-flow-chips">'+q.chips.map(idx=>'<button type="button" class="fyx-flow-chip" data-flow-action="chip" data-idx="'+idx+'"'+(q.used.has(idx)?' disabled':'')+'>'+flowEscape(flow.phrase[idx])+'</button>').join('')+'</div>'
        +'<div class="button-row"><button type="button" data-flow-action="back-phrase">'+flowEscape(tr('w2.flow.f4.back','フレーズに戻る'))+'</button>'
        +'<button class="primary-action" type="button" data-flow-action="quiz-finish"'+(finished?'':' disabled')+'>'+flowEscape(tr('w2.flow.f4.finish','完了'))+'</button></div>';
    }else if(flow.step==='f5'){
      html='<h3>'+flowEscape(tr('w2.flow.f5.title','バックアップ完了'))+'</h3>'
        +'<p>'+flowEscape(tr('w2.flow.f5.body','これで準備は万全です。復旧フレーズは大切に保管してください。'))+'</p>'
        +'<div class="button-row"><button class="primary-action" type="button" data-flow-action="open-wallet">'+flowEscape(tr('w2.flow.open','ウォレットを開く'))+'</button></div>';
    }
    body.innerHTML=html;
  }
  async function flowClaimAndRegister(){
    flow.faucetOk=false;flow.faucetError=null;
    try{
      await post('/api/faucet/claim',{address:flow.address});
      flow.faucetOk=true;
    }catch(e){flow.faucetError=e;}
    if(flow.progress){flow.progress.faucet=flow.faucetOk?'done':'error';flow.progress.register='active';}
    if(flow.step==='f1')renderFlow();
    flow.registered=false;
    if(flow.faucetOk&&writeEnabled){
      try{await signAndSend('transfer',flow.address,1,{});flow.registered=true;}
      catch(e){flow.registered=false;/* first-send carriage is the fallback */}
    }
    try{
      const a=await get('/api/account/'+encodeURIComponent(flow.address));
      flow.balance=a.balance;
      if(a.key_registered)flow.registered=true;
    }catch(e){/* balance stays unknown; F2 omits the line */}
    if(flow.progress)flow.progress.register=flow.registered?'done':'error';
  }
  async function runAutoCreate(){
    if(!V||!PQ)throw Error(tr('w.err.noVaultLib','金庫ライブラリが読み込まれていません'));
    flow.step='f1';
    flow.progress={create:'active',save:'wait',faucet:'wait',register:'wait'};
    flow.existsError=false;
    renderFlow();
    network=await profile();
    const g=network.genesis_hash;
    if(await readVaultEnv(g)||await dbAction('readonly',g)){
      flow.step='f0';flow.existsError=true;flow.progress=null;renderFlow();return;
    }
    const entropy=new Uint8Array(16);
    crypto.getRandomValues(entropy);
    const phrase=V.mnemonicFromEntropy16(entropy);
    const payload={kind:'master12',entropy:V.hex(entropy),index:0,backedUpAt:null};
    entropy.fill(0);
    flow.progress.create='done';flow.progress.save='active';renderFlow();
    const deviceKey=await getOrCreateDeviceKey(g);
    await writeVaultEnv(g,await V.encryptVaultDevice(deviceKey,payload));
    await setSessionAsync(null,payload);
    nativeVaultExists=true;
    hideCreateCta();
    publishNativeState();
    flow.phrase=phrase.split(' ');
    flow.address=active.address;
    flow.progress.save='done';flow.progress.faucet='active';renderFlow();
    await flowClaimAndRegister();
    output('fyx-vault-status',tr('w2.vault.unlockedDevice','解錠しました（このブラウザのデバイスキーで自動解錠）。無操作5分／タブ非表示60秒で自動ロックします。'));
    flow.step='f2';
    renderFlow();
    refresh().catch(()=>{});
  }
  function startQuiz(){
    const positions=new Set();
    while(positions.size<3)positions.add(Math.floor(Math.random()*12));
    const order=[0,1,2,3,4,5,6,7,8,9,10,11];
    for(let i=order.length-1;i>0;i--){const j=Math.floor(Math.random()*(i+1));const tmp=order[i];order[i]=order[j];order[j]=tmp;}
    flow.quiz={positions:[...positions].sort((a,b)=>a-b),step:0,chips:order,used:new Set(),wrong:false};
    flow.step='f4';
    renderFlow();
  }
  async function handleFlowAction(event){
    const el=event.target.closest('[data-flow-action]');
    if(!el||!flow||el.disabled)return;
    const action=el.dataset.flowAction;
    try{
      if(action==='start'){el.disabled=true;await runAutoCreate();}
      else if(action==='retry-faucet'){
        el.disabled=true;
        await flowClaimAndRegister();
        renderFlow();
        refresh().catch(()=>{});
      }
      else if(action==='backup'){flow.step='f3';renderFlow();}
      else if(action==='later'){closeCreateFlow();}
      else if(action==='copy-phrase'){
        if(flow.phrase&&navigator.clipboard?.writeText){
          await navigator.clipboard.writeText(flow.phrase.join(' '));
          scheduleClipboardClear();
          const note=$('fyx-flow-copy-note');
          if(note)note.textContent=tr('w2.flow.f3.copied','コピーしました（30秒後に自動で消去します）');
        }
      }
      else if(action==='to-quiz'){startQuiz();}
      else if(action==='chip'){
        const q=flow.quiz;
        if(!q||q.step>=q.positions.length)return;
        const idx=Number(el.dataset.idx);
        if(flow.phrase[idx]===flow.phrase[q.positions[q.step]]){q.used.add(idx);q.step+=1;q.wrong=false;}
        else q.wrong=true;
        renderFlow();
      }
      else if(action==='back-phrase'){flow.step='f3';renderFlow();}
      else if(action==='quiz-finish'){await markBackedUp();flow.step='f5';renderFlow();}
      else if(action==='open-wallet'){closeCreateFlow();}
    }catch(e){
      if(flow&&flow.step==='f1'){flow.step='f0';flow.progress=null;renderFlow();}
      const note=$('fyx-flow-body');
      if(note&&flow&&flow.step!=='f1')renderFlow();
      throw e;
    }
  }
  async function setup(){
    try{
      const s=await get('/api/services');writeEnabled=!!s.web_signed_transactions;
      output('fyx-browser-api-status',writeEnabled?
        tr('w.api.on','署名送信API: ON（公開経路から送信できます。署名はこのブラウザ内で行います）'):tr('w.api.off','署名送信API: OFF（接続先が署名済み取引の送信を受け付けていません）'));
    }catch(e){output('fyx-browser-api-status',tr('w.api.unreachable','接続不可: {message}',{message:e.message}));}
    $('fyx-browser-generate')?.addEventListener('click',()=>createWallet().catch(e=>output('fyx-browser-status',tr('w.fail.create','作成失敗: {message}',{message:e.message}))));
    $('fyx-browser-import')?.addEventListener('click',()=>importSeed().catch(e=>output('fyx-browser-status',tr('w.fail.import','インポート失敗: {message}',{message:e.message}))));
    $('fyx-browser-import-ecdsa')?.addEventListener('click',()=>importEcdsaScalar().catch(e=>output('fyx-browser-status',tr('w.fail.import','インポート失敗: {message}',{message:e.message}))));
    $('fyx-account-alg')?.addEventListener('change',()=>switchAccount());
    $('fyx-browser-load')?.addEventListener('click',()=>loadWallet().catch(e=>output('fyx-browser-status',tr('w.fail.load','読込失敗: {message}',{message:e.message}))));
    $('fyx-browser-refresh')?.addEventListener('click',()=>refresh().catch(e=>output('fyx-browser-status',tr('w.fail.refresh','更新失敗: {message}',{message:e.message}))));
    $('fyx-browser-copy-address')?.addEventListener('click',()=>copyAddress().catch(e=>output('fyx-browser-status',tr('w.fail.copy','コピー失敗: {message}',{message:e.message}))));
    $('fyx-vault-unlock')?.addEventListener('click',()=>unlockWallet().catch(e=>output('fyx-vault-status',tr('w.fail.unlock','解錠失敗: {message}',{message:e.message}))));
    $('fyx-vault-lock')?.addEventListener('click',()=>lockWallet());
    $('fyx-vault-migrate')?.addEventListener('click',()=>migrateWallet().catch(e=>output('fyx-vault-status',tr('w.fail.migrate','移行失敗: {message}',{message:e.message}))));
    $('fyx-vault-import-phrase')?.addEventListener('click',()=>importPhrase().catch(e=>output('fyx-vault-status',tr('w.fail.restore','復元失敗: {message}',{message:e.message}))));
    $('fyx-vault-backup-export')?.addEventListener('click',()=>backupExport().catch(e=>output('fyx-vault-status',tr('w.fail.backup','バックアップ失敗: {message}',{message:e.message}))));
    $('fyx-vault-backup-import')?.addEventListener('click',()=>backupImport().catch(e=>output('fyx-vault-status',tr('w.fail.restore','復元失敗: {message}',{message:e.message}))));
    $('fyx-review-confirm')?.addEventListener('click',()=>settleReview(true));
    $('fyx-review-cancel')?.addEventListener('click',()=>settleReview(false));
    if(V&&typeof setInterval==='function'){
      const tracker=V.createIdleTracker({timeoutMs:5*60*1000,hiddenLockMs:60*1000,startAt:Date.now()});
      const onActivity=()=>tracker.activity(Date.now());
      document.addEventListener('pointerdown',onActivity,{passive:true});
      document.addEventListener('keydown',onActivity);
      document.addEventListener('visibilitychange',()=>{
        if(document.visibilityState==='hidden'){tracker.hidden(Date.now());return;}
        if(session&&tracker.shouldLock(Date.now()))lockWallet(tr('w.lockReason.hidden','タブが非表示だったため自動ロック'));
        tracker.visible(Date.now());
      });
      setInterval(()=>{if(session&&tracker.shouldLock(Date.now()))lockWallet(tr('w.lockReason.idle','無操作のため自動ロック'));},1000);
    }
    $('fyx-browser-send-form')?.addEventListener('submit',async e=>{
      e.preventDefault();const to=$('fyx-browser-to').value.trim(),amount=Number($('fyx-browser-amount').value);
      if(!isAddress(to)||!Number.isSafeInteger(amount)||amount<=0){output('fyx-browser-result',tr('w.send.checkInput','送金先・数量を確認'));return;}
      if(!active){output('fyx-browser-result',tr('w.err.createOrUnlock','まずウォレットを作成／解錠してください'));return;}
      if(!await reviewSend({kind:tr('w.kind.transfer','送金'),to,amount,fee:1})){output('fyx-browser-result',tr('w.send.cancelled','キャンセルしました（署名していません）'));return;}
      output('fyx-browser-result',tr('w.send.submitting','署名してBFTへ提出中…'));
      try{const r=await signAndSend('transfer',to,amount);output('fyx-browser-result',tr('w.send.confirmed','確定 #{height} : {hash} [署名方式: {alg}]',{height:r.height,hash:r.tx_hash,alg:algLabel(active.algorithm)}));}
      catch(err){output('fyx-browser-result',tr('w.send.failed','送信失敗/不明: {message}（履歴を確認してください）',{message:err.message}));}
    });
    $('fyx-browser-faucet-form')?.addEventListener('submit',async e=>{
      e.preventDefault();const addr=$('fyx-browser-faucet-address').value.trim();
      if(!isAddress(addr)){output('fyx-browser-faucet-result',tr('w.faucet.badAddress','受取アドレスの形式が不正'));return;}
      output('fyx-browser-faucet-result',tr('w.faucet.claiming','申請中…'));
      const fLink=$('fyx-browser-faucet-link');if(fLink)fLink.hidden=true;
      try{const r=await post('/api/faucet/claim',{address:addr});output('fyx-browser-faucet-result',tr('w.faucet.confirmed','確定 #{height}: {hash}',{height:r.height,hash:r.tx_hash}));
        const ex=document.querySelector('meta[name="fyx-explorer"]')?.content;if(fLink&&r.tx_hash){fLink.href=(ex||'')+'/tx/'+encodeURIComponent(r.tx_hash);fLink.hidden=!ex;}
        if(active?.address===addr)await refresh();}
      catch(err){const hrs=String(Math.max(1,Math.ceil((err.retry||0)/3600)));
        const msg=err.code==='ip_cooldown'?tr('w.faucet.errIp','同じネットワークからの申請は24時間に1回までです。あと約{hours}時間お待ちください。',{hours:hrs})
          :err.code==='address_cooldown'||err.code==='already_claimed'?tr('w.faucet.errAddress','このアドレスは24時間以内に受け取り済みです。あと約{hours}時間で再度申請できます。',{hours:hrs})
          :err.code==='burst'?tr('w.faucet.errBurst','申請が多すぎます。数分待ってから再度お試しください。')
          :err.code==='global_cap'?tr('w.faucet.errCap','本日の公開フォーセットの上限に達しました。あと約{hours}時間で再開します。',{hours:hrs})
          :err.code==='bad_address'?tr('w.faucet.badAddress','受取アドレスの形式が不正')
          :tr('w.faucet.failed','申請不可/結果不明: {message}',{message:err.message});
        output('fyx-browser-faucet-result',msg);}
    });
    $('fyx-yield-form')?.addEventListener('submit',e=>{
      e.preventDefault();
      const principal=Number($('fyx-yield-principal').value),reward=Number($('fyx-yield-reward').value);
      if(!Number.isSafeInteger(principal)||principal<=0||!Number.isSafeInteger(reward)||reward<0){
        output('fyx-yield-result',tr('w.yield.invalid','入力が不正です'));return;
      }
      const annual=reward/principal;
      if(annual>100){output('fyx-yield-result',tr('w.yield.tooLarge','仮定の年率が大きすぎます'));return;}
      const apr=100*annual;
      const apy=100*(Math.pow(1+annual/365,365)-1);
      output('fyx-yield-result',tr('w.yield.result','仮定のAPR {apr}% / APY {apy}%（日次複利仮定）\n※実際の委任報酬・期待利回りではありません。',{apr:apr.toFixed(4),apy:apy.toFixed(4)}));
    });
    $('fyx-browser-delegate-form')?.addEventListener('submit',async e=>{
      e.preventDefault();const op=$('fyx-browser-delegate-action').value;
      if(!['delegate','undelegate','withdraw_delegated','claim_staking_rewards'].includes(op))return;
      try{
        if(!active)throw Error(tr('w.err.walletLoadRequired','ウォレットの読み込みが必要'));
        const amount=['delegate','undelegate'].includes(op)?Number($('fyx-browser-delegate-amount').value):0;
        const validatorId=$('fyx-browser-validator').value;
        const policy=['delegate','undelegate'].includes(op)?{'validator_id':validatorId}:{};
        if(!Number.isSafeInteger(amount)||amount<0||amount>1000000)throw Error(tr('w.err.badAmount','数量が不正'));
        const ok=await reviewSend({kind:tr('w.kind.staking','ステーキング操作: {op}',{op:op}),to:['delegate','undelegate'].includes(op)?tr('w.delegate.validator','バリデータ {id}',{id:validatorId}):active.address,amount,fee:1});
        if(!ok){output('fyx-browser-delegate-result',tr('w.send.cancelled','キャンセルしました（署名していません）'));return;}
        const r=await signAndSend(op,active.address,amount,policy);
        output('fyx-browser-delegate-result',tr('w.send.confirmed','確定 #{height} : {hash} [署名方式: {alg}]',{height:r.height,hash:r.tx_hash,alg:algLabel(active.algorithm)}));
      }catch(err){output('fyx-browser-delegate-result',tr('w.delegate.failed','操作失敗/不明: {message}',{message:err.message}));}
    });
    $('fyx-browser-escrow-form')?.addEventListener('submit',async e=>{
      e.preventDefault();const op=$('fyx-browser-escrow-action').value;
      if(!['stake','unstake','withdraw_stake','distribute_staking_rewards'].includes(op))return;
      try{
        if(!active)throw Error(tr('w.err.walletLoadRequired','ウォレットの読み込みが必要'));
        const amount=['stake','unstake'].includes(op)?Number($('fyx-browser-escrow-amount').value):0;
        if(!Number.isSafeInteger(amount)||amount<0||amount>1000000)throw Error(tr('w.err.badAmount','数量が不正'));
        const ok=await reviewSend({kind:tr('w.kind.staking','ステーキング操作: {op}',{op:op}),to:active.address,amount,fee:1});
        if(!ok){output('fyx-browser-escrow-result',tr('w.send.cancelled','キャンセルしました（署名していません）'));return;}
        const r=await signAndSend(op,active.address,amount,{});
        output('fyx-browser-escrow-result',tr('w.send.confirmed','確定 #{height} : {hash} [署名方式: {alg}]',{height:r.height,hash:r.tx_hash,alg:algLabel(active.algorithm)}));
      }catch(err){output('fyx-browser-escrow-result',tr('w.delegate.failed','操作失敗/不明: {message}',{message:err.message}));}
    });
    try{
      const s=await get('/api/staking');const select=$('fyx-browser-validator');
      if(select){select.replaceChildren();for(const v of s.validator_registry||[]){
        const option=document.createElement('option');option.value=v.validator_id;option.textContent=tr('w.delegate.option','{id} (ロック {amount} FYX)',{id:v.validator_id,amount:v.active_delegation});select.append(option);
      }}
      output('fyx-browser-delegate-summary',tr('w.delegate.summary','委任総額: {total} FYX\n手数料分配: {count}回\nAPR/APY: 実績不足で未算出（報酬保証なし）',{total:s.total_delegated||0,count:s.fee_funded_distributions?.length||0}));
    }catch(e){output('fyx-browser-delegate-summary',tr('w.delegate.noData','委任データ未取得: {message}',{message:e.message}));}
    // Wallet-creation redesign wiring (2026-11-30).
    $('fyx-create-start')?.addEventListener('click',()=>{try{openCreateFlow(false);}catch(e){console.error(e);}});
    $('fyx-flow-close')?.addEventListener('click',()=>closeCreateFlow());
    $('fyx-flow-body')?.addEventListener('click',event=>{handleFlowAction(event).catch(e=>console.error(e));});
    $('fyx-backup-banner-btn')?.addEventListener('click',()=>{try{resumeBackupFlow();}catch(e){console.error(e);}});
    $('fyx-vault-set-password')?.addEventListener('click',()=>setVaultPassword().catch(e=>output('fyx-vault-status',tr('w.err.generic','処理に失敗しました: {message}',{message:e.message}))));
    $('fyx-vault-backup-download')?.addEventListener('click',()=>backupDownload().catch(e=>output('fyx-vault-status',tr('w.fail.backup','バックアップ失敗: {message}',{message:e.message}))));
    $('fyx-vault-backup-file-btn')?.addEventListener('click',()=>$('fyx-vault-backup-file')?.click());
    $('fyx-vault-backup-file')?.addEventListener('change',event=>{backupFileChosen(event.target.files&&event.target.files[0]);event.target.value='';});
    if(typeof MutationObserver==='function'){
      // Keep the flow screens and the backup banner in the language the
      // user just switched to (their strings are rendered via tr()).
      new MutationObserver(()=>{if(flow)renderFlow();syncBackupBanner();})
        .observe(document.documentElement,{attributes:true,attributeFilter:['lang']});
    }
    loadWallet().catch(()=>{});
  }
  if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',setup);else setup();
})();
