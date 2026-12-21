// Managed Node host: stream HTTP to the genuine local Python backend.
// The proxy never fabricates health, auth, files or integration responses.
import {spawn} from 'node:child_process';
import {createServer, request} from 'node:http';
import {createServer as reservePort} from 'node:net';
import {resolve, dirname, isAbsolute} from 'node:path';
import {fileURLToPath} from 'node:url';
const root=dirname(fileURLToPath(import.meta.url));
if(!process.env.DRIVE_PASSWORD||process.env.DRIVE_PASSWORD.length<12){console.error('Set strong DRIVE_PASSWORD privately.');process.exit(1)}
if(!process.env.DRIVE_DATA||!isAbsolute(process.env.DRIVE_DATA)){console.error('Set DRIVE_DATA to an absolute persistent directory outside the release.');process.exit(1)}
const data=resolve(process.env.DRIVE_DATA);
if(data===root||data.startsWith(root+'/')){console.error('DRIVE_DATA must survive redeploy outside source directory.');process.exit(1)}
const port=Number(process.env.PORT||8080);
if(!Number.isInteger(port)||port<1||port>65535){console.error('Invalid allocated PORT');process.exit(1)}
let internalPort=0,child,closing=false;
const hop=new Set(['connection','keep-alive','proxy-authenticate','proxy-authorization','te','trailer','transfer-encoding','upgrade']);
function headers(input){const deny=new Set(hop);for(const n of String(input.connection||'').split(','))deny.add(n.trim().toLowerCase());return Object.fromEntries(Object.entries(input).filter(([k,v])=>!deny.has(k)&&v!==undefined))}
function unavailable(res){if(!res.headersSent){res.writeHead(503,{'content-type':'application/json','cache-control':'no-store','connection':'close'});res.end(JSON.stringify({error:'Real Python backend not ready'}))}else res.destroy()}
const proxy=createServer((req,res)=>{
 if(!internalPort||!child||child.exitCode!==null){unavailable(res);req.resume();return}
 // Never proxy arbitrary URLs: use only the loopback backend and origin-form path.
 if(!req.url?.startsWith('/')||req.url.startsWith('//')){res.writeHead(400);res.end();return}
 const upstream=request({hostname:'127.0.0.1',port:internalPort,path:req.url,method:req.method,headers:headers(req.headers)},r=>{res.writeHead(r.statusCode||502,headers(r.headers));r.pipe(res)});
 upstream.setTimeout(180000,()=>upstream.destroy(new Error('Backend deadline')));
 upstream.on('error',()=>{unavailable(res);req.resume()});req.on('aborted',()=>upstream.destroy());res.on('close',()=>{if(!res.writableEnded)upstream.destroy()});req.pipe(upstream)
});
proxy.on('error',e=>{console.error('Node listener failed:',e.code||e.message);if(child)child.kill();process.exit(1)});
proxy.listen(port,'0.0.0.0',()=>console.log('GitDrive Node proxy listening; awaiting real Python backend'));
const reservation=reservePort();
reservation.on('error',e=>{console.error('Internal port reservation failed:',e.code);process.exit(1)});
reservation.listen(0,'127.0.0.1',()=>{
 internalPort=reservation.address().port;reservation.close(()=>{
  if(closing)return;
  child=spawn(process.env.PYTHON_BIN||'python3',['-u',resolve(root,'server.py')],{cwd:root,env:{...process.env,HOST:'127.0.0.1',PORT:String(internalPort),DRIVE_DATA:data,DRIVE_SECURE_COOKIE:process.env.DRIVE_SECURE_COOKIE??'1'},stdio:'inherit'});
  child.on('error',e=>{console.error('Python backend failed to start:',e.code||e.message);proxy.close();process.exit(1)});
  child.on('exit',(code,signal)=>{proxy.close();process.exit(code??(signal?1:0))})
 });
});
for(const signal of ['SIGTERM','SIGINT'])process.on(signal,()=>{closing=true;proxy.close();if(child)child.kill(signal);else process.exit(0)});
