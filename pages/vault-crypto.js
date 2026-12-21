'use strict';
// Browser-local encryption envelope. Only ciphertext is sent to the vault.
const VaultCrypto=(()=>{
 const enc=new TextEncoder(),dec=new TextDecoder('utf-8',{fatal:true});
 const b64=bytes=>{let out='';for(let i=0;i<bytes.length;i+=8192)out+=String.fromCharCode(...bytes.subarray(i,i+8192));return btoa(out)};
 const un64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
 const key=async(pass,salt)=>{if(typeof pass!=='string'||pass.length<12||pass.length>1024)throw Error('Use a passphrase of 12–1024 characters.');const k=await crypto.subtle.importKey('raw',enc.encode(pass),'PBKDF2',false,['deriveKey']);return crypto.subtle.deriveKey({name:'PBKDF2',salt,iterations:600000,hash:'SHA-256'},k,{name:'AES-GCM',length:256},false,['encrypt','decrypt'])};
 const aad=enc.encode('GitDrive encrypted text v1');
 async function encrypt(text,pass){const raw=enc.encode(text);if(raw.length>256*1024)throw Error('Plaintext limit: 256 KiB.');const salt=crypto.getRandomValues(new Uint8Array(16)),iv=crypto.getRandomValues(new Uint8Array(12));const k=await key(pass,salt);const ct=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:aad},k,raw));return JSON.stringify({format:'gitdrive-encrypted-text/v1',kdf:'PBKDF2-SHA256',iterations:600000,cipher:'AES-256-GCM',salt:b64(salt),iv:b64(iv),ciphertext:b64(ct)})}
 async function decrypt(envelope,pass){if(envelope.length>512*1024)throw Error('Envelope too large.');const j=JSON.parse(envelope);if(j.format!=='gitdrive-encrypted-text/v1'||j.kdf!=='PBKDF2-SHA256'||j.iterations!==600000||j.cipher!=='AES-256-GCM')throw Error('Unsupported envelope.');const salt=un64(j.salt),iv=un64(j.iv),ct=un64(j.ciphertext);if(salt.length!==16||iv.length!==12||ct.length<16||ct.length>256*1024+16)throw Error('Invalid envelope.');const k=await key(pass,salt);return dec.decode(await crypto.subtle.decrypt({name:'AES-GCM',iv,additionalData:aad},k,ct))}
 return {encrypt,decrypt};
})();
if(typeof module!=='undefined')module.exports=VaultCrypto;
