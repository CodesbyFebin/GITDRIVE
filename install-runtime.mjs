// Install the exact upstream Linux x86-64 CPython runtime, not a substitute backend.
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {createReadStream,existsSync,mkdtempSync,readFileSync,renameSync,rmSync,writeFileSync} from 'node:fs';
import {dirname,join,resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import {preparePinnedPython} from './runtime-integrity.mjs';
const root=dirname(fileURLToPath(import.meta.url));
const version='3.12.16',release='20261215';
const sha='482ab7e324d42b0701f9ae88a8a86e9591b84a9a89d69e91d760796474609aad';
const url='https://github.com/astral-sh/python-build-standalone/releases/download/'+release+'/cpython-'+version+'%2B'+release+'-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz';
const size=31010528, dest=join(root,'vendor-python'), args=process.argv.slice(2);
const auto=args.length===1&&args[0]==='--auto';
if(auto&&(process.env.GITDRIVE_SKIP_PORTABLE_PYTHON==='1'||process.env.PYTHON_BIN||process.platform!=='linux'||process.arch!=='x64')){
 console.log('Portable runtime skipped; use a supported system Python or PYTHON_BIN.');process.exit(0)
}
if(process.platform!=='linux'||process.arch!=='x64')throw Error('Pinned runtime targets Linux x86-64 glibc only');
if(!auto&&args.length&&!(args.length===2&&args[0]==='--archive'))throw Error('Usage: node install-runtime.mjs [--archive /path/to/pinned.tar.gz]');
function run(binary,argv,options={}){const p=spawnSync(binary,argv,{stdio:'inherit',timeout:180000,...options});if(p.error||p.status!==0)throw Error(binary+' failed: '+(p.error?.message||p.status));return p}
function check(tree){run(preparePinnedPython(tree),['-I','-c','import sys,ssl,sqlite3; assert sys.version_info[:3]==(3,12,16); c=sqlite3.connect(":memory:"); c.execute("CREATE VIRTUAL TABLE f USING fts5(text)"); print("Verified portable",sys.version.split()[0],ssl.OPENSSL_VERSION,"SQLite",sqlite3.sqlite_version)'])}
const marker=JSON.stringify({version,release,sha});
if(existsSync(dest)){
 if(readFileSync(join(dest,'runtime-pin.json'),'utf8')!==marker)throw Error('Existing vendor-python has a different pin; remove only the generated runtime then retry');
 check(dest);console.log('Existing pinned portable runtime passed execution check');process.exit(0)
}
const temp=mkdtempSync(join(root,'.runtime-install-'));
try{
 const archive=args[0]==='--archive'?resolve(args[1]):join(temp,'cpython.tar.gz');
 if(args[0]!=='--archive')run('curl',['--fail','--silent','--show-error','--location','--proto','=https','--proto-redir','=https','--max-time','180','--max-filesize',String(size),'--output',archive,url]);
 const hash=createHash('sha256');let length=0;for await(const chunk of createReadStream(archive)){length+=chunk.length;if(length>size)throw Error('Runtime exceeds pinned size');hash.update(chunk)}
 if(length!==size||hash.digest('hex')!==sha)throw Error('Pinned CPython archive checksum mismatch');
 run('tar',['-xzf',archive,'-C',temp,'--no-same-owner','--no-same-permissions']);
 if(args[0]!=='--archive')rmSync(archive);
 check(temp);writeFileSync(join(temp,'runtime-pin.json'),marker,{flag:'wx'});
 renameSync(temp,dest);console.log('Installed checksum-pinned CPython '+version+' ('+sha+')');
}finally{rmSync(temp,{recursive:true,force:true})}
