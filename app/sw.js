/* JJOONI encrypted site service worker v1.
 * Public hosting only ever holds ciphertext (site.bin). The device keeps a
 * non-extractable AES key in IndexedDB and the ciphertext in Cache Storage.
 * Decrypted files exist only in this worker's memory and are served under ./v/. */
'use strict';
const VERSION = 'gh-site-v4-bounded-download';
const RAW = 'https://raw.githubusercontent.com/mauveplace/jjooni-dashboard-web/enc-site/';
const SCOPE = new URL('./', self.registration.scope).href;
// The two installed apps have disjoint start URLs/scopes. A single trusted
// decryptor shares device enrollment and ciphertext, never the launch target.
const ROUTES = ['ct','obs','legacy'].map(app => ({app, prefix:new URL(app==='legacy'?'v/':app+'/v/',SCOPE).pathname}));
function routeFor(url){return ROUTES.find(r=>url.pathname.startsWith(r.prefix))}
function appFor(name){return name==='market-observatory'||name.startsWith('market-observatory/')?'obs':'ct'}
function appURL(app, suffix=''){return new URL(app+'/'+suffix,SCOPE).href}
function appManifest(name){
  const app=appFor(name),base=new URL(app+'/',SCOPE).pathname;
  const isObs=app==='obs';
  const icons=base+'v/'+(isObs?'market-observatory/':'')+'icons/'+(isObs?'obs':'ct')+'-symbol-';
  return {id:base,name:isObs?'JJOONI Market Observatory':'JJOONI Investment Control Tower',short_name:isObs?'JJOONI Markets':'JJOONI Tower',lang:'ko',start_url:base+'?source=pwa',scope:base,display:'standalone',background_color:isObs?'#f4f7fb':'#08111c',theme_color:isObs?'#071b35':'#08111c',icons:[192,512].map(size=>({src:icons+size+'.png',sizes:size+'x'+size,type:'image/png',purpose:'any maskable'}))};
}
const CACHE = 'jjooni-gh-site-v1';
const BIN_KEY = SCOPE + '__site.bin';
const META_KEY = SCOPE + '__site.json';
const AAD = new TextEncoder().encode('jjooni-gh-site-v1');
const MAGIC = 'JJGS1';
const TYPES = {html:'text/html; charset=utf-8',js:'application/javascript; charset=utf-8',mjs:'application/javascript; charset=utf-8',css:'text/css; charset=utf-8',json:'application/json; charset=utf-8',webmanifest:'application/manifest+json',png:'image/png',svg:'image/svg+xml',ico:'image/x-icon',jpg:'image/jpeg',jpeg:'image/jpeg',webp:'image/webp',gif:'image/gif',woff2:'font/woff2',woff:'font/woff',md:'text/plain; charset=utf-8',txt:'text/plain; charset=utf-8',csv:'text/csv; charset=utf-8',gz:'application/gzip',map:'application/json'};

let site = null;          // {sha, entries: Map, buf: Uint8Array}
let pending = null;       // newer verified site, applied on the next navigation
let loading = null;
let lastCheck = 0, updateFlight = null, lastUpdateError = null, generation = 0;

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));

function idb() {
  return new Promise((res, rej) => {
    const r = indexedDB.open('jjooni-gh', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('kv');
    r.onsuccess = () => res(r.result);
    r.onerror = () => rej(r.error);
  });
}
async function kvGet(k) {
  const db = await idb();
  return new Promise((res, rej) => { const t = db.transaction('kv').objectStore('kv').get(k); t.onsuccess = () => res(t.result); t.onerror = () => rej(t.error); });
}

const hex = b => Array.from(new Uint8Array(b), x => x.toString(16).padStart(2, '0')).join('');

async function decryptBin(bin, key) {
  const u = new Uint8Array(bin);
  if (new TextDecoder().decode(u.subarray(0, 5)) !== MAGIC) throw Error('SITE_FORMAT');
  const plain = await crypto.subtle.decrypt({name: 'AES-GCM', iv: u.subarray(5, 17), additionalData: AAD, tagLength: 128}, key, u.subarray(17));
  return new Uint8Array(plain);
}

function parseZip(buf) {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65557); i--) { if (dv.getUint32(i, true) === 0x06054b50) { eocd = i; break; } }
  if (eocd < 0) throw Error('ZIP_EOCD');
  const count = dv.getUint16(eocd + 10, true);
  let p = dv.getUint32(eocd + 16, true);
  const entries = new Map();
  const dec = new TextDecoder();
  for (let n = 0; n < count; n++) {
    if (dv.getUint32(p, true) !== 0x02014b50) throw Error('ZIP_CD');
    const method = dv.getUint16(p + 10, true), csize = dv.getUint32(p + 20, true), usize = dv.getUint32(p + 24, true);
    const nl = dv.getUint16(p + 28, true), el = dv.getUint16(p + 30, true), cl = dv.getUint16(p + 32, true), off = dv.getUint32(p + 42, true);
    const name = dec.decode(buf.subarray(p + 46, p + 46 + nl));
    entries.set(name, {method, csize, usize, off});
    p += 46 + nl + el + cl;
  }
  return entries;
}

async function readEntry(e, bundle) {
  const dv = new DataView(bundle.buf.buffer, bundle.buf.byteOffset, bundle.buf.byteLength);
  if (dv.getUint32(e.off, true) !== 0x04034b50) throw Error('ZIP_LOCAL');
  const start = e.off + 30 + dv.getUint16(e.off + 26, true) + dv.getUint16(e.off + 28, true);
  const raw = bundle.buf.subarray(start, start + e.csize);
  if (e.method === 0) return raw;
  if (e.method !== 8) throw Error('ZIP_METHOD');
  const stream = new Blob([raw]).stream().pipeThrough(new DecompressionStream('deflate-raw'));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

async function loadFromCache() {
  const key = await kvGet('key');
  if (!key) return null;
  const cache = await caches.open(CACHE);
  const r = await cache.match(BIN_KEY), m = await cache.match(META_KEY);
  if (!r) return null;
  const bin = await r.arrayBuffer();
  const buf = await decryptBin(bin, key);
  const meta = m ? await m.json() : {};
  return {sha: meta.sha256 || hex(await crypto.subtle.digest('SHA-256', bin)), entries: parseZip(buf), buf};
}

function ensureSite() {
  if (site) return Promise.resolve(site);
  if (!loading) {
    const epoch = generation;
    const flight = loadFromCache().then(s => { if(epoch!==generation)return null; site = s; return s; });
    loading=flight;
    flight.then(()=>{if(loading===flight)loading=null},()=>{if(loading===flight)loading=null});
  }
  return loading;
}

function checkUpdate(force) {
  if(updateFlight)return updateFlight;
  const now=Date.now();
  if(!force&&now-lastCheck<60000)return lastUpdateError?Promise.reject(lastUpdateError):Promise.resolve('SKIPPED');
  lastCheck=now;
  const epoch=generation;
  const flight=performUpdate(now,epoch).then(state=>{if(epoch===generation)lastUpdateError=null;return state},err=>{if(epoch===generation)lastUpdateError=err;throw err});
  updateFlight=flight;
  flight.then(()=>{if(updateFlight===flight)updateFlight=null},()=>{if(updateFlight===flight)updateFlight=null});
  return flight;
}
// Retry only transport or transient HTTP failures, including body download.
 // Integrity and authentication are checked outside this helper and never retried.
async function fetchBounded(url,timeout,read,label,request=fetch) {
  for(let attempt=0;attempt<2;attempt++){
    try {
      const response=await request(url,{cache:'no-store',signal:AbortSignal.timeout(timeout)});
      if(!response.ok){
        const err=Error(label+'_HTTP_'+response.status);
        err.transient=response.status===408||response.status===429||response.status>=500&&response.status<=599;
        throw err;
      }
      return await read(response);
    } catch(err) {
      const retry=err?.transient===true||['TypeError','TimeoutError','AbortError'].includes(err?.name);
      if(attempt||!retry)throw err;
    }
  }
}
async function performUpdate(now,epoch) {
  const key = await kvGet('key');
  if (!key) return 'LOCKED';
  const meta=await fetchBounded(RAW+'manifest.json?t='+now,10000,r=>r.json(),'MANIFEST');
  if(epoch!==generation)throw Error('SITE_GENERATION_CHANGED');
  if (!/^[0-9a-f]{64}$/.test(meta.sha256 || '')) throw Error('MANIFEST');
  if ((pending || site) && (pending || site).sha === meta.sha256) return 'CURRENT';
  const bin=await fetchBounded(RAW+'site.bin?s='+meta.sha256,30000,r=>r.arrayBuffer(),'SITE');
  if (hex(await crypto.subtle.digest('SHA-256', bin)) !== meta.sha256) throw Error('SITE_SHA');
  const buf = await decryptBin(bin, key);
  const entries = parseZip(buf);
  if(epoch!==generation)throw Error('SITE_GENERATION_CHANGED');
  const cache = await caches.open(CACHE);
  if(epoch!==generation)throw Error('SITE_GENERATION_CHANGED');
  await cache.put(BIN_KEY, new Response(bin));
  await cache.put(META_KEY, new Response(JSON.stringify(meta), {headers: {'Content-Type': 'application/json'}}));
  if(epoch!==generation)throw Error('SITE_GENERATION_CHANGED');
  if (site) pending = {sha: meta.sha256, entries, buf}; else site = {sha: meta.sha256, entries, buf};
  return 'UPDATED';
}

self.addEventListener('message', e => {
  const port = e.ports && e.ports[0];
  const reply = v => port && port.postMessage(v);
  if (e.data === 'reload') { generation++; site = null; pending = null; loading=null; updateFlight=null; lastCheck=0; lastUpdateError=null; e.waitUntil(ensureSite().then(s => reply({ok: !!s, sha: s && s.sha}), err => reply({ok: false, error: String(err && err.message || err)}))); }
  else if (e.data === 'update') { e.waitUntil(checkUpdate(true).then(state => reply({ok: true, state, sha: site && site.sha}), err => reply({ok: false, error: String(err && err.message || err)}))); }
  else if (e.data === 'lock') { generation++; site = null; pending = null; loading=null; updateFlight=null; lastCheck=0; lastUpdateError=null; reply({ok: true}); }
  else if (e.data === 'status') { reply({ok: true, version: VERSION, loaded: !!site, sha: site && site.sha, files: site ? site.entries.size : 0}); }
});

async function serve(url, request, route) {
  const epoch=generation;
  let s;
  try { s = await ensureSite(); } catch (_) { s = null; }
  let name;
  try { name = decodeURIComponent(url.pathname.slice(route.prefix.length)); } catch (_) { return new Response('BAD_PATH', {status:400}); }
  const dest=appFor(name);
  if (!s) return request.mode === 'navigate' ? Response.redirect(appURL(dest,'?locked=1'), 302) : new Response('LOCKED', {status: 401});
  // Old OBS shortcuts and cross-app top-level navigations are sent to the correct
  // independent app. Relative subresources still resolve within the same archive.
  if(request.mode==='navigate' && ((route.app==='legacy'&&dest==='obs')||(route.app!=='legacy'&&route.app!==dest))){
    return Response.redirect(appURL(dest,'v/'+name)+url.search,302);
  }
  // Never install a nested network-only PWA worker over this decrypting worker.
  if(name==='pwa-install.js')return new Response('/* PWA is owned by the authenticated outer worker. */',{headers:{'Content-Type':TYPES.js,'Cache-Control':'no-store'}});
  if(name==='manifest.webmanifest'||name==='market-observatory/manifest.webmanifest')return new Response(JSON.stringify(appManifest(name)),{headers:{'Content-Type':TYPES.webmanifest,'Cache-Control':'no-store'}});
  if (name === '' || name.endsWith('/')) name += 'index.html';
  // Only the existing public daily market projection may advance independently.
  // Code, private account payload and all other assets stay on the active bundle.
  if(name==='public-market-daily.json'&&request.mode!=='navigate'&&url.searchParams.has('_')){
    try{const state=await checkUpdate(false);if(state==='LOCKED'||epoch!==generation||!site)return new Response('LOCKED',{status:401});s=pending||site;}
    catch(_){return new Response('MARKET_REFRESH_UNAVAILABLE',{status:503,headers:{'Cache-Control':'no-store'}});}
  }
  let e = s.entries.get(name);
  if (!e && !/\.[a-z0-9]+$/i.test(name) && s.entries.get(name + '/index.html')) return Response.redirect(url.pathname + '/' + url.search, 301);
  if (!e) return new Response('NOT_FOUND', {status: 404, headers: {'Content-Type': 'text/plain'}});
  const body = await readEntry(e,s);
  if(epoch!==generation)return new Response('LOCKED',{status:401});
  const ext = (name.split('.').pop() || '').toLowerCase();
  return new Response(body, {status: 200, headers: {'Content-Type': TYPES[ext] || 'application/octet-stream', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff'}});
}

self.addEventListener('fetch', e => {
  const url = new URL(e.request.url);
  const route=routeFor(url);
  if (url.origin !== self.location.origin || !route || e.request.method !== 'GET') return;
  if (e.request.mode === 'navigate' && pending) { site = pending; pending = null; }
  e.respondWith(serve(url, e.request, route));
  if (e.request.mode === 'navigate') e.waitUntil(checkUpdate(false).catch(() => {}));
});
