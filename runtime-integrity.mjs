// Restore execution only for the exact CPython binary from the pinned upstream
// archive. A mutable marker is not a trust anchor; verify bytes before chmod.
import {createHash} from 'node:crypto';
import {accessSync,closeSync,constants,fchmodSync,fstatSync,lstatSync,openSync,readSync,realpathSync} from 'node:fs';
import {join} from 'node:path';

export const PYTHON_EXECUTABLE_SHA256='9a073c8d6862d78257f05069dbc1b426903e394403c0666d28a8ed2a33839976';
export const PYTHON_EXECUTABLE_SIZE=21233368;

export function preparePinnedPython(tree){
 const base=realpathSync(tree);
 if(lstatSync(tree).isSymbolicLink())throw Error('Pinned runtime directory must not be a symlink');
 let dir=base;
 for(const name of ['python','bin']){
  dir=join(dir,name);
  const st=lstatSync(dir);
  if(!st.isDirectory()||st.isSymbolicLink())throw Error('Unexpected pinned runtime directory');
 }
 const path=join(dir,'python3.12');
 const before=lstatSync(path);
 if(!before.isFile()||before.isSymbolicLink()||before.nlink!==1)throw Error('Pinned interpreter must be a regular, single-link file');
 const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW);
 try{
  const st=fstatSync(fd);
  if(!st.isFile()||st.dev!==before.dev||st.ino!==before.ino||st.nlink!==1||st.size!==PYTHON_EXECUTABLE_SIZE)throw Error('Pinned interpreter identity or size mismatch');
  if(st.mode&0o7022)throw Error('Unsafe pinned interpreter mode (special or group/other writable)');
  const hash=createHash('sha256'),buf=Buffer.allocUnsafe(1024*1024);
  let total=0,n;
  while((n=readSync(fd,buf,0,buf.length,null))>0){
   total+=n;if(total>PYTHON_EXECUTABLE_SIZE)throw Error('Pinned interpreter length changed');
   hash.update(buf.subarray(0,n));
  }
  const after=fstatSync(fd);
  if(total!==PYTHON_EXECUTABLE_SIZE||hash.digest('hex')!==PYTHON_EXECUTABLE_SHA256||after.size!==st.size||after.mtimeMs!==st.mtimeMs||after.ctimeMs!==st.ctimeMs||after.mode!==st.mode)throw Error('Pinned interpreter SHA-256 mismatch or concurrent modification');
  let current=lstatSync(path);
  if(current.dev!==st.dev||current.ino!==st.ino||current.nlink!==1)throw Error('Pinned interpreter path changed');
  const mode=st.mode&0o777;
  if(!(mode&0o100)){
   // Only owner execute; never make other files executable, widen group/other
   // access or bypass a filesystem/hosting execution restriction.
   fchmodSync(fd,mode|0o100);
   console.log('Pinned CPython executable SHA-256 verified; restored owner execute permission ('+mode.toString(8)+' -> '+(mode|0o100).toString(8)+')');
  }else console.log('Pinned CPython executable SHA-256 verified; owner execute permission already present');
  current=lstatSync(path);
  if(current.dev!==st.dev||current.ino!==st.ino||current.nlink!==1||(current.mode&0o777)!==(mode|0o100))throw Error('Pinned interpreter changed during permission check');
  accessSync(path,constants.X_OK);
  return path;
 }finally{closeSync(fd)}
}
