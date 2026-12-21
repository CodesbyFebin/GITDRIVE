// Hostinger Node Web App entrypoint: genuine Python service, no substitute server.
import {spawn} from 'node:child_process';
import {resolve, dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
const root=dirname(fileURLToPath(import.meta.url));
if (!process.env.DRIVE_PASSWORD || process.env.DRIVE_PASSWORD.length<12) {
  console.error('Set DRIVE_PASSWORD in private hosting environment variables.');process.exit(1);
}
if (!process.env.DRIVE_DATA) {
  console.error('Set DRIVE_DATA to an absolute persistent directory outside the deployed source.');process.exit(1);
}
const data=resolve(process.env.DRIVE_DATA);
if(data===root||data.startsWith(root+'/')) {console.error('DRIVE_DATA must survive redeploy outside source directory.');process.exit(1);}
const child=spawn(process.env.PYTHON_BIN||'python3',['-u',resolve(root,'server.py')],{cwd:root,env:{...process.env,HOST:'0.0.0.0',PORT:process.env.PORT||'8080',DRIVE_DATA:data,DRIVE_SECURE_COOKIE:process.env.DRIVE_SECURE_COOKIE??'1'},stdio:'inherit'});
child.on('error',e=>{console.error('Python backend failed to start:',e.code||e.message);process.exit(1)});
for(const signal of ['SIGTERM','SIGINT'])process.on(signal,()=>child.kill(signal));
child.on('exit',(code,signal)=>process.exit(code??(signal?1:0)));
