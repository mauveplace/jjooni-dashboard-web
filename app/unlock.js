'use strict';
(() => {
  const $ = id => document.getElementById(id);
  const ROOT = new URL('./', document.currentScript.src);
  const params = new URLSearchParams(location.search);
  const relative = location.pathname.slice(ROOT.pathname.length);
  const target = relative.startsWith('obs/') || params.get('target') === 'obs' ? 'obs' : relative.startsWith('ct/') || params.get('target') === 'ct' ? 'ct' : 'legacy';
  const landing = new URL(target === 'obs' ? 'obs/v/market-observatory/' : target === 'ct' ? 'ct/v/' : 'v/', ROOT).href;
  const appName = target === 'obs' ? '옵저버토리' : '컨트롤타워';
  const msg = (t, cls) => { const m = $('msg'); m.textContent = t; m.className = cls || ''; };
  const INFO = new TextEncoder().encode('jjooni-gh-site-v1');
  // Service worker builds this launcher can drive. Must include app/sw.js VERSION (enforced by tests).
  const COMPATIBLE_WORKERS = ['gh-site-v2-pwa', 'gh-site-v3-market-recovery', 'gh-site-v4-bounded-download'];

  function idb() {
    return new Promise((res, rej) => {
      const r = indexedDB.open('jjooni-gh', 1);
      r.onupgradeneeded = () => r.result.createObjectStore('kv');
      r.onsuccess = () => res(r.result);
      r.onerror = () => rej(r.error);
    });
  }
  async function kv(mode, fn) {
    const db = await idb();
    return new Promise((res, rej) => { const t = fn(db.transaction('kv', mode).objectStore('kv')); t.onsuccess = () => res(t.result); t.onerror = () => rej(t.error); });
  }
  const getKey = () => kv('readonly', s => s.get('key'));
  const putKey = k => kv('readwrite', s => s.put(k, 'key'));
  const delKey = () => kv('readwrite', s => s.delete('key'));

  async function worker() {
    if (!('serviceWorker' in navigator)) throw Error('이 브라우저는 서비스워커를 지원하지 않습니다.');
    const reg = await navigator.serviceWorker.register(new URL('sw.js', ROOT), {scope: ROOT.pathname, updateViaCache: 'none'});
    // An existing device may still have v1 active while the new worker installs.
    // Do not navigate into new virtual routes until the compatible worker responds.
    if (target === 'legacy') return (await navigator.serviceWorker.ready).active;
    await reg.update().catch(() => {});
    const until = Date.now() + 25000;
    while (Date.now() < until) {
      const w = reg.active;
      if (w?.state === 'activated') {
        const status = await ask(w, 'status', 1500).catch(() => null);
        if (COMPATIBLE_WORKERS.includes(status?.version)) return w;
      }
      await new Promise(resolve => setTimeout(resolve, 200));
    }
    throw Error('APP_WORKER_UPDATE_REQUIRED');
  }
  function ask(w, data, ms) {
    return new Promise((res, rej) => {
      const ch = new MessageChannel();
      const t = setTimeout(() => rej(Error('TIMEOUT')), ms || 105000);
      ch.port1.onmessage = e => { clearTimeout(t); res(e.data); };
      w.postMessage(data, [ch.port2]);
    });
  }

  async function refreshRegisteredSite(w, send) {
    // Load local ciphertext once after worker restart, avoiding repeat downloads.
    // A successful cached load must NEVER skip the authenticated update check.
    const status = await send(w, 'status', 5000).catch(() => null);
    if (!status?.loaded) await send(w, 'reload', 30000).catch(() => null);
    return send(w, 'update');
  }

  async function deriveLegacyKey(text) {
    const clean = text.replace(/\s+/g, '').toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(clean)) throw Error('FORMAT');
    const raw = new Uint8Array(clean.match(/../g).map(h => parseInt(h, 16)));
    const base = await crypto.subtle.importKey('raw', raw, 'HKDF', false, ['deriveKey']);
    raw.fill(0);
    return crypto.subtle.deriveKey({name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: INFO}, base, {name: 'AES-GCM', length: 256}, false, ['decrypt']);
  }

  const RAW = 'https://raw.githubusercontent.com/mauveplace/jjooni-dashboard-web/enc-site/';
  const WRAP_INFO = new TextEncoder().encode('jjooni-gh-password-wrap-v1');
  function hexBytes(value, bytes) {
    if (typeof value !== 'string' || value.length !== bytes*2 || !/^[0-9a-f]+$/.test(value)) throw Error('PASSWORD_ENVELOPE_INVALID');
    return new Uint8Array(value.match(/../g).map(x => parseInt(x,16)));
  }
  async function unwrapPassword(password, e) {
    if (!e || e.v !== 1 || e.kdf !== 'PBKDF2-SHA256' || e.iterations !== 600000) throw Error('PASSWORD_ENROLLMENT_UNAVAILABLE');
    const salt=hexBytes(e.salt,16), nonce=hexBytes(e.nonce,12), wrapped=hexBytes(e.wrapped_key,48);
    const encoded=new TextEncoder().encode(password.trim());
    if (!encoded.length || encoded.length>1024) throw Error('PASSWORD_FORMAT');
    try {
      const base=await crypto.subtle.importKey('raw',encoded,'PBKDF2',false,['deriveKey']);
      const wrapping=await crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt,iterations:e.iterations},base,{name:'AES-GCM',length:256},false,['decrypt']);
      const raw=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:nonce,additionalData:WRAP_INFO,tagLength:128},wrapping,wrapped));
      try{return await crypto.subtle.importKey('raw',raw,{name:'AES-GCM'},false,['decrypt']);}
      finally{raw.fill(0);}
    }finally{encoded.fill(0);}
  }
  async function deriveKey(text) {
    // Keep old enrollment credentials working without displaying a key prompt.
    if (/^[0-9a-f]{64}$/.test(text.replace(/\s+/g,'').toLowerCase())) return deriveLegacyKey(text);
    const r=await fetch(RAW+'manifest.json?t='+Date.now(),{cache:'no-store',credentials:'omit',referrerPolicy:'no-referrer'});
    if (!r.ok) throw Error('PASSWORD_ENROLLMENT_UNAVAILABLE');
    const meta=await r.json();
    return unwrapPassword(text,meta.password_enrollment);
  }
  async function register() {
    const btn = $('go'); btn.disabled = true;
    try {
      const entered=$('key').value; $('key').value='';
      msg('비밀번호 확인 중…');
      const key = await deriveKey(entered);
      msg('암호화된 화면을 내려받아 확인하는 중… (처음 한 번 약 10MB)');
      const w = await worker();
      await ask(w, 'lock', 5000);
      await putKey(key);
      const r = await ask(w, 'update');
      if (!r.ok) { await delKey(); throw Error(r.error || 'UPDATE'); }
      msg('등록 완료. '+appName+'를 엽니다.', 'good');
      location.replace(landing);
    } catch (e) {
      const m = String(e && e.message || e);
      msg(m === 'PASSWORD_ENROLLMENT_UNAVAILABLE' ? '비밀번호 연결이 아직 준비되지 않았습니다. 기존 등록 정보는 유지됩니다.' : /OperationError|decrypt/i.test(m) || (e && e.name === 'OperationError') ? '비밀번호가 맞지 않습니다.' : m === 'PASSWORD_FORMAT' || m === 'FORMAT' ? '비밀번호를 확인해 주세요.' : '기기 등록 실패. 네트워크를 확인하고 다시 시도하세요.', 'bad');
    } finally { btn.disabled = false; }
  }

  async function refresh() {
    try { msg('최신 데이터 확인 중…'); const r = await ask(await worker(), 'update'); msg(r.ok ? (r.state === 'UPDATED' ? '새 데이터를 받았습니다. 화면을 다시 열면 적용됩니다.' : '최신 상태입니다.') : '확인 실패: ' + r.error, r.ok ? 'good' : 'bad'); }
    catch (e) { msg('확인 실패: ' + (e && e.message || e), 'bad'); }
  }
  async function lock() {
    try { const w = await worker(); await ask(w, 'lock', 5000); } catch (_) {}
    await delKey(); await caches.delete('jjooni-gh-site-v1');
    msg('이 기기에서 등록을 해제했습니다.', 'good'); show(false);
  }
  function show(ready) { $('unlock').hidden = ready; $('ready').hidden = !ready; }

  $('go').addEventListener('click', register);
  $('key').addEventListener('keydown',e=>{if(e.key==='Enter'&&!$('go').disabled){e.preventDefault();register();}});
  $('refresh').addEventListener('click', refresh);
  $('lock').addEventListener('click', lock);

  (async () => {
    let has = false;
    try { has = !!(await getKey()); } catch (_) {}
    show(has);
    if (has && (target !== 'legacy' || !params.has('locked'))) {
      try {
        const w = await worker();
        // A cached reload is not a freshness check. Fetch and authenticate
        // the newest bundle BEFORE navigating; the worker activates pending
        // content atomically at the next top-level navigation.
        msg('최신 화면 확인 중…');
        const r = await refreshRegisteredSite(w, ask);
        if (r.ok && r.state !== 'LOCKED') { location.replace(landing); return; }
        msg('최신 화면을 받지 못했습니다. 최신 데이터 확인으로 재시도하거나 기존 화면을 열 수 있습니다.', 'bad');
        return;
      } catch (_) {}
      msg('저장된 화면을 열지 못했습니다. 최신 데이터 확인을 눌러주세요.', 'bad');
    }
  })();
})();
