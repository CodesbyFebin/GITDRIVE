'use strict';
// Only numeric calls on import-free user-supplied modules; no WASI, file/network host APIs.
async function runNumericWasm(bytes,name,args){
 if(!(bytes instanceof ArrayBuffer)||bytes.byteLength>1024*1024)throw Error('Module must be at most 1 MiB.');
 if(typeof name!=='string'||!name||name.length>100||!Array.isArray(args)||args.length>16||args.some(x=>typeof x!=='number'||!Number.isFinite(x)))throw Error('Supply an export name and up to 16 finite numbers.');
 const module=await WebAssembly.compile(bytes);
 if(WebAssembly.Module.imports(module).length)throw Error('Imported functions, memory and WASI are not supported.');
 const instance=await WebAssembly.instantiate(module,{});
 const target=instance.exports[name];if(typeof target!=='function')throw Error('Exported function not found.');
 const result=target(...args);
 if(result!==undefined&&typeof result!=='number'&&typeof result!=='bigint')throw Error('Only scalar numeric or void results are supported.');
 return {export:name,result:result===undefined?null:String(result),result_type:typeof result};
}
if(typeof self!=='undefined'&&typeof self.postMessage==='function')self.onmessage=async e=>{try{self.postMessage({ok:true,...await runNumericWasm(e.data.bytes,e.data.name,e.data.args)})}catch(err){self.postMessage({ok:false,error:String(err.message||err)})}};
if(typeof module!=='undefined')module.exports=runNumericWasm;
