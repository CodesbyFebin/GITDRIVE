'use strict';
// Cache public shell assets only. Never cache API responses, private files, shares, or auth pages with data.
const CACHE='gitdrive-shell-7.0.0',ASSETS=['/','/app.js','/ultimate.js','/v6.js','/v7.js','/sync.html','/sync-offline.js','/vault-crypto.js','/wasm-worker.js','/v6.css','/style.css','/ultimate.css','/favicon.svg','/manifest.webmanifest','/icon-192.png','/icon-512.png'];
self.addEventListener('install',e=>e.waitUntil(caches.open(CACHE).then(c=>c.addAll(ASSETS)).then(()=>self.skipWaiting())));
self.addEventListener('activate',e=>e.waitUntil(caches.keys().then(keys=>Promise.all(keys.filter(k=>k.startsWith('gitdrive-shell-')&&k!==CACHE).map(k=>caches.delete(k)))).then(()=>self.clients.claim())));
self.addEventListener('fetch',e=>{const u=new URL(e.request.url);if(e.request.method!=='GET'||u.origin!==self.location.origin||!ASSETS.includes(u.pathname)||u.search)return;e.respondWith(fetch(e.request).then(r=>{if(r.ok){const copy=r.clone();caches.open(CACHE).then(c=>c.put(e.request,copy));}return r}).catch(()=>caches.match(e.request)))});
