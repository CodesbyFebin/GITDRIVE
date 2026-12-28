// Real pinned executable tests, invoked after npm run hostinger:build.
import test from 'node:test';
import assert from 'node:assert/strict';
import {chmodSync,copyFileSync,linkSync,lstatSync,mkdirSync,mkdtempSync,openSync,closeSync,writeSync,rmSync,symlinkSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {tmpdir} from 'node:os';
import {preparePinnedPython} from '../runtime-integrity.mjs';
const actual=resolve('vendor-python/python/bin/python3.12');
function fixture(fn){
 const tree=mkdtempSync(join(tmpdir(),'gd-permissions-'));
 try{
  const bin=join(tree,'python','bin');mkdirSync(bin,{recursive:true});
  const p=join(bin,'python3.12');copyFileSync(actual,p);chmodSync(p,0o644);
  fn(tree,p);
 }finally{rmSync(tree,{recursive:true,force:true})}
}
test('actual publisher-stripped 0644 verified, owner execute only restored to 0744',()=>fixture((tree,p)=>{
 assert.equal(preparePinnedPython(tree),p);
 assert.equal(lstatSync(p).mode&0o777,0o744);
 assert.equal(preparePinnedPython(tree),p);
 assert.equal(lstatSync(p).mode&0o777,0o744)
}));
test('same-size corrupted real binary never receives execute permission',()=>fixture((tree,p)=>{
 const fd=openSync(p,'r+');try{writeSync(fd,Buffer.from([0]),0,1,0)}finally{closeSync(fd)}
 assert.throws(()=>preparePinnedPython(tree),/SHA-256 mismatch/);
 assert.equal(lstatSync(p).mode&0o777,0o644)
}));
test('refuses symlink and hardlink without changing original',()=>fixture((tree,p)=>{
 const target=p+'.original';copyFileSync(p,target);chmodSync(target,0o644);rmSync(p);symlinkSync(target,p);
 assert.throws(()=>preparePinnedPython(tree),/regular, single-link/);
 assert.equal(lstatSync(target).mode&0o777,0o644);
 rmSync(p);linkSync(target,p);
 assert.throws(()=>preparePinnedPython(tree),/regular, single-link/);
 assert.equal(lstatSync(target).mode&0o777,0o644)
}));
test('rejects group-writable mode without making executable',()=>fixture((tree,p)=>{
 chmodSync(p,0o664);
 assert.throws(()=>preparePinnedPython(tree),/Unsafe pinned interpreter mode/);
 assert.equal(lstatSync(p).mode&0o777,0o664)
}));
