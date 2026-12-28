// Managed Node web app: real persistent Python service via private framed IPC.
// Requests and responses use the same Python HTTP handler as standalone mode.
import {spawn} from 'node:child_process';
import {createServer} from 'node:http';
import {createReadStream, createWriteStream, mkdtempSync, rmSync, lstatSync, promises as fs} from 'node:fs';
import {tmpdir} from 'node:os';
import {resolve, dirname, isAbsolute, join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {preparePinnedPython} from './runtime-integrity.mjs';
import {randomBytes} from 'node:crypto';
import {createInterface} from 'node:readline';
import {Transform} from 'node:stream';
import {pipeline} from 'node:stream/promises';
const root=dirname(fileURLToPath(import.meta.url));
if(!process.env.DRIVE_PASSWORD||process.env.DRIVE_PASSWORD.length<12){console.error('Set strong DRIVE_PASSWORD privately.');process.exit(1)}
if(!process.env.DRIVE_DATA||!isAbsolute(process.env.DRIVE_DATA)){console.error('Set DRIVE_DATA to an absolute persistent directory outside the release.');process.exit(1)}
const data=resolve(process.env.DRIVE_DATA);
if(data===root||data.startsWith(root+'/')){console.error('DRIVE_DATA must survive redeploy outside source directory.');process.exit(1)}
const port=Number(process.env.PORT||8080);
if(!Number.isInteger(port)||port<1||port>65535){console.error('Invalid allocated PORT');process.exit(1)}
let python=process.env.PYTHON_BIN;
if(!python){
 const tree=resolve(root,'vendor-python');
 let present=false;
 try{lstatSync(tree);present=true}catch(e){if(e.code!=='ENOENT'){console.error('Portable runtime lookup failed:',e.code||e.message);process.exit(1)}}
 try{python=present?preparePinnedPython(tree):'python3'}catch(e){console.error('Pinned CPython runtime integrity or permissions failed:',e.code||e.message);process.exit(1)}
}
const spool=mkdtempSync(join(tmpdir(),'gitdrive-')),MAX=64*1024*1024,MAX_PENDING=128*1024*1024,waiting=new Map();
let pendingBytes=0;
let child,ready=false,closing=false;
process.on('exit',()=>{try{rmSync(spool,{recursive:true,force:true})}catch{}});
const hop=new Set(['connection','keep-alive','proxy-authenticate','proxy-authorization','te','trailer','transfer-encoding','upgrade','expect']);
function fail(res,code,message){if(!res.headersSent&&!res.destroyed){res.writeHead(code,{'content-type':'application/json','cache-control':'no-store','connection':'close'});res.end(JSON.stringify({error:message}))}else if(!res.writableEnded)res.destroy()}
async function cleanup(id){const rec=waiting.get(id);if(rec){pendingBytes-=rec.len;waiting.delete(id)}for(const suffix of ['.req','.res'])try{await fs.unlink(join(spool,id+suffix))}catch{}}
async function deliver(id,ok){
 const rec=waiting.get(id);if(!rec)return;const {res}=rec;const out=join(spool,id+'.res');
 try{
  if(!ok)throw Error('Python failed to process request');
  if(res.destroyed)return;
  const f=await fs.open(out,'r');let bytes,n;
  try{bytes=Buffer.alloc(65536);n=(await f.read(bytes,0,bytes.length,0)).bytesRead}finally{await f.close()}
  const at=bytes.subarray(0,n).indexOf('\r\n\r\n');if(at<0)throw Error('Invalid backend HTTP response');
  const lines=bytes.subarray(0,at).toString('latin1').split('\r\n'),status=Number(lines.shift().split(' ')[1]);
  if(!Number.isInteger(status)||status<200||status>599)throw Error('Invalid backend HTTP status');
  const hs=Object.create(null);
  for(const line of lines){const i=line.indexOf(':');if(i<=0)throw Error('Invalid backend header');const k=line.slice(0,i).toLowerCase(),v=line.slice(i+1).trim();if(!hop.has(k)){if(k==='set-cookie')hs[k]=[...(hs[k]||[]),v];else {if(k==='content-length'&&hs[k]!==undefined)throw Error('Duplicate backend response length');hs[k]=v}}}
  const noBody=rec.method==='HEAD'||[204,304].includes(status);
  const size=(await fs.stat(out)).size-at-4;
  if(noBody?size!==0:(!/^[0-9]+$/.test(hs['content-length']||'')||Number(hs['content-length'])!==size))throw Error('Backend response length mismatch');
  res.writeHead(status,hs);
  if(noBody){res.end();return}
  await pipeline(createReadStream(out,{start:at+4}),res)
 }catch(e){if(!res.writableFinished){console.error('Python IPC response failed:',e.code||e.message);fail(res,502,'Real Python response unavailable')}}
 finally{clearTimeout(rec.timer);await cleanup(id)}
}
async function handle(req,res,expectContinue=false){
 if(!ready||closing){req.resume();return fail(res,503,'Real Python backend not ready')}
 if(waiting.size>=16){req.resume();return fail(res,503,'Backend queue full')}
 if(!req.url?.startsWith('/')||req.url.startsWith('//')||/[\r\n]/.test(req.url)){req.resume();return fail(res,400,'Invalid request path')}
 const singular=['host','content-length','authorization','cookie','origin','x-csrf-token','transfer-encoding','expect'];
 const rawNames=req.rawHeaders.filter((_,i)=>i%2===0).map(x=>x.toLowerCase());
 if(!req.headers.host||singular.some(k=>rawNames.filter(x=>x===k).length>1)){req.resume();return fail(res,400,'Missing Host or ambiguous request headers')}
 if(req.headers['transfer-encoding']){req.resume();return fail(res,400,'Content-Length required')}
 const len=Number(req.headers['content-length']||0),path=req.url.split('?',1)[0];
 const bound=path.startsWith('/v2/')&&path.includes('/blobs/uploads')?MAX:path.match(/^\/api\/uploads\/[a-f0-9]{32}\/parts\/[0-9]+$/)?4*1024*1024:1024*1024;
 if(!Number.isSafeInteger(len)||len<0||len>bound){req.resume();return fail(res,413,'Request exceeds IPC limit')}
 if(['GET','HEAD'].includes(req.method)&&len!==0){req.resume();return fail(res,400,'Unexpected request body')}
 if(pendingBytes+len>MAX_PENDING){req.resume();return fail(res,503,'Backend spool capacity reached')}
 const id=randomBytes(16).toString('hex'),file=join(spool,id+'.req'),rec={res,method:req.method,len,timer:null};waiting.set(id,rec);pendingBytes+=len;
 try{
  const deny=new Set([...hop,'x-gitdrive-transport-peer']);for(const k of String(req.headers.connection||'').split(',')){const name=k.trim().toLowerCase();if(singular.includes(name))throw Error('Invalid Connection nominated header');deny.add(name)}
  if(expectContinue)res.writeContinue();
  let pre=req.method+' '+req.url+' HTTP/1.1\r\n';
  for(let i=0;i<req.rawHeaders.length;i+=2)if(!deny.has(req.rawHeaders[i].toLowerCase()))pre+=req.rawHeaders[i]+': '+req.rawHeaders[i+1]+'\r\n';pre+='X-GitDrive-Transport-Peer: '+req.socket.remoteAddress+'\r\nConnection: close\r\n\r\n';
  const h=await fs.open(file,'wx',0o600);try{await h.writeFile(pre,'latin1')}finally{await h.close()}
  let count=0;await pipeline(req,new Transform({transform(b,enc,cb){count+=b.length;cb(count>len?Error('Body exceeds declared length'):null,b)}}),createWriteStream(file,{flags:'a'}));
  if(count!==len)throw Error('Incomplete request');
  rec.timer=setTimeout(()=>{fail(res,504,'Real Python request deadline exceeded')},180000);
  child.stdin.write(id+'\n')
 }catch(e){clearTimeout(rec.timer);await cleanup(id);fail(res,400,'Unable to receive complete request')}
}
const proxy=createServer({requestTimeout:60000,headersTimeout:15000,maxHeaderSize:16384},(req,res)=>void handle(req,res));
proxy.on('checkContinue',(req,res)=>void handle(req,res,true));
proxy.on('checkExpectation',(req,res)=>{req.resume();fail(res,417,'Expectation not supported')});
proxy.on('error',e=>{console.error('Node listener failed:',e.code||e.message);if(child)child.kill();process.exit(1)});
proxy.listen(port,'0.0.0.0',()=>console.log('GitDrive Node listener active; starting real Python IPC backend'));
child=spawn(python,['-u',resolve(root,'server.py')],{cwd:root,env:{...process.env,HOST:'127.0.0.1',PORT:'8080',DRIVE_IPC_DIR:spool,DRIVE_DATA:data,DRIVE_SECURE_COOKIE:process.env.DRIVE_SECURE_COOKIE??'1'},stdio:['pipe','pipe','inherit']});
createInterface({input:child.stdout}).on('line',line=>{if(/^READY [0-9]+\.[0-9]+\.[0-9]+$/.test(line)){ready=true;console.log('Real Python IPC backend is ready (Python '+line.slice(6)+')')}else{const m=/^(OK|ERR) ([a-f0-9]{32})$/.exec(line);if(m)void deliver(m[2],m[1]==='OK');else console.error('Unexpected Python IPC frame')}});
child.stdin.on('error',()=>{ready=false});
child.on('error',e=>{console.error('Python backend failed to start:',e.code||e.message,'; install pinned portable runtime via npm run hostinger:build or set PYTHON_BIN');proxy.close();process.exit(1)});
child.on('exit',(code,signal)=>{ready=false;proxy.close();process.exit(code??(signal?1:0))});
for(const signal of ['SIGTERM','SIGINT'])process.on(signal,()=>{closing=true;proxy.close();if(child)child.kill(signal);else process.exit(0)});
