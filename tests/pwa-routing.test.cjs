const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm');
const base='https://mauveplace.github.io/jjooni-dashboard-web/app/';
const code=fs.readFileSync('app/sw.js','utf8');
function load(){
 const handlers={};
 const context={AbortSignal,URL,TextEncoder,TextDecoder,Response,Map,Uint8Array,DataView,Date,Promise,console,self:{registration:{scope:base},location:{origin:new URL(base).origin},addEventListener:(k,v)=>handlers[k]=v}};
 vm.createContext(context);vm.runInContext(code+'\n;globalThis.api={fetchBounded,appManifest,routeFor,appFor,appURL,serve,checkUpdate,setSite:s=>{site=s},setPending:s=>{pending=s},setUpdate:f=>{performUpdate=f},state:()=>({site,pending}),reset:()=>{generation++;site=null;pending=null}};',context);
 return context.api;
}
const api=load();
const manifests=['ct','obs'].map(app=>JSON.parse(fs.readFileSync('app/'+app+'/manifest.webmanifest')));
const resolved=(m,app,k)=>new URL(m[k],k==='id'?new URL(base).origin:base+app+'/manifest.webmanifest').href;
test('physical and virtual manifests share canonical identities, independent scopes and icons',()=>{
 const a=api.appManifest('manifest.webmanifest'),b=api.appManifest('market-observatory/manifest.webmanifest');
 for(const [i,app,m] of [[0,'ct',a],[1,'obs',b]]) {
  for(const k of ['id','scope','start_url'])assert.equal(resolved(manifests[i],app,k),new URL(m[k],base).href);
  assert.equal(m.name,manifests[i].name);
  for(let j=0;j<2;j++)assert.equal(new URL(manifests[i].icons[j].src,base+app+'/manifest.webmanifest').href,new URL(m.icons[j].src,base).href);
 }
 assert.notEqual(a.id,b.id);
 assert.ok(!a.scope.startsWith(b.scope)&&!b.scope.startsWith(a.scope));
 assert.ok(a.start_url.startsWith(a.scope)&&b.start_url.startsWith(b.scope));
});
test('unregistered device cannot read protected assets; locked navigation retains destination',async()=>{
 const a=load(); // no IndexedDB in this synthetic environment -> locked
 for(const [suffix,app] of [['ct/v/','ct'],['obs/v/market-observatory/','obs'],['v/market-observatory/','obs']]){
  const u=new URL(suffix,base),r=await a.serve(u,{mode:'navigate'},a.routeFor(u));
  assert.equal(r.status,302);assert.equal(r.headers.get('location'),base+app+'/?locked=1');
 }
 const u=new URL('obs/v/market-observatory/data/freshness-status.json',base);
 assert.equal((await a.serve(u,{mode:'cors'},a.routeFor(u))).status,401);
});
test('legacy OBS navigation and cross-app navigation canonicalize without mixing',async()=>{
 const a=load();a.setSite({entries:new Map(),buf:new Uint8Array()});
 for(const [from,to] of [['v/market-observatory/','obs/v/market-observatory/'],['ct/v/market-observatory/','obs/v/market-observatory/'],['obs/v/','ct/v/']]){
  const u=new URL(from,base),r=await a.serve(u,{mode:'navigate'},a.routeFor(u));
  assert.equal(r.status,302);assert.equal(r.headers.get('location'),base+to);
 }
 const u=new URL('obs/v/pwa-install.js',base),r=await a.serve(u,{mode:'cors'},a.routeFor(u));
 assert.equal(r.status,200);assert.ok(!(await r.text()).includes('register('));
});
test('no protected routes are needed to load either independent launcher',()=>{
 for(const app of ['ct','obs']){
  const h=fs.readFileSync('app/'+app+'/index.html','utf8');
  assert.match(h,/href="\.\/manifest\.webmanifest"/);assert.match(h,/src="\.\.\/unlock\.js"/);
 }
 assert.match(fs.readFileSync('app/unlock.js','utf8'),/location\.replace\(landing\)/);
});

test('all launchers request a masked password rather than the old key prompt',()=>{
 for(const p of ['app/index.html','app/ct/index.html','app/obs/index.html']){
  const h=fs.readFileSync(p,'utf8');
  assert.match(h,/<input id="key" type="password"/);
  assert.doesNotMatch(h,/64자리/);
 }
});
test('password envelope opens the same AES key as the Python publisher; rejects wrong password',async()=>{
 const {webcrypto}=require('node:crypto');
 const src=fs.readFileSync('app/unlock.js','utf8');
 const start=src.indexOf('  const WRAP_INFO'),end=src.indexOf('  async function deriveKey',start);
 assert.ok(start>=0&&end>start);
 const ctx={TextEncoder,Uint8Array,crypto:webcrypto};
 vm.createContext(ctx);vm.runInContext(src.slice(start,end)+';globalThis.unwrap=unwrapPassword;',ctx);
 const e={v:1,kdf:'PBKDF2-SHA256',iterations:600000,salt:'000102030405060708090a0b0c0d0e0f',nonce:'000102030405060708090a0b',wrapped_key:'5d833f34e6e7bb869f193fcd4355fae5c4f11691630a3778e6ace37f50e1079edec31f0a36c4cc8896c236f8cce9a715'};
 const k=await ctx.unwrap('synthetic-only-password-42',e);
 assert.equal(k.extractable,false);
 const ref=await webcrypto.subtle.importKey('raw',Uint8Array.from({length:32},(_,i)=>i),'AES-GCM',false,['encrypt']);
 const iv=new Uint8Array(12),data=new TextEncoder().encode('synthetic check');
 const cipher=await webcrypto.subtle.encrypt({name:'AES-GCM',iv},ref,data);
 assert.equal(new TextDecoder().decode(await webcrypto.subtle.decrypt({name:'AES-GCM',iv},k,cipher)),'synthetic check');
 await assert.rejects(ctx.unwrap('synthetic-wrong-password',e));
 await assert.rejects(ctx.unwrap('synthetic-only-password-42',{...e,iterations:1}));
 await assert.rejects(ctx.unwrap('synthetic-only-password-42',null));
});

function bundle(values){let size=0;const entries=new Map(),parts=[];for(const [name,value] of Object.entries(values)){const body=new TextEncoder().encode(value),part=new Uint8Array(30+body.length);new DataView(part.buffer).setUint32(0,0x04034b50,true);part.set(body,30);entries.set(name,{off:size,method:0,csize:body.length});parts.push(part);size+=part.length}const buf=new Uint8Array(size);let off=0;for(const p of parts){buf.set(p,off);off+=p.length}return{entries,buf}}
test('market-only refresh reads the verified pending bundle without switching private/code assets',async()=>{const a=load(),old=bundle({'public-market-daily.json':'old','payload.json':'private-old'}),fresh=bundle({'public-market-daily.json':'new','payload.json':'private-new'});a.setSite(old);let calls=0;a.setUpdate(async()=>{calls++;a.setPending(fresh);return 'UPDATED'});const u=new URL('ct/v/public-market-daily.json?_=1',base),p=new URL('ct/v/payload.json?_=1',base);const rs=await Promise.all([a.serve(u,{mode:'cors'},a.routeFor(u)),a.serve(u,{mode:'cors'},a.routeFor(u))]);assert.equal(calls,1);for(const r of rs)assert.equal(await r.text(),'new');assert.equal(await (await a.serve(p,{mode:'cors'},a.routeFor(p))).text(),'private-old');assert.equal(a.state().site,old);});
test('market refresh failure does not falsely serve old data as a new response; locked device cannot get pending data',async()=>{const a=load();a.setSite(bundle({'public-market-daily.json':'old'}));let calls=0;a.setUpdate(async()=>{calls++;throw Error('NETWORK')});const u=new URL('ct/v/public-market-daily.json?_=1',base);assert.equal((await a.serve(u,{mode:'cors'},a.routeFor(u))).status,503);assert.equal((await a.serve(u,{mode:'cors'},a.routeFor(u))).status,503);assert.equal(calls,1);a.reset();assert.equal((await a.serve(u,{mode:'cors'},a.routeFor(u))).status,401);});

test('launcher accepts the deployed service worker version (obs/ct launchers must not stall)',()=>{
 const unlock=fs.readFileSync('app/unlock.js','utf8');
 const swVersion=code.match(/const VERSION = '([^']+)'/)[1];
 const list=unlock.match(/COMPATIBLE_WORKERS = (\[[^\]]*\])/);
 assert.ok(list,'launcher declares compatible worker versions');
 assert.ok(JSON.parse(list[1].replace(/'/g,'"')).includes(swVersion),'unlock.js must accept sw.js VERSION '+swVersion);
});

test('encrypted download retries transient body failure once and preserves HTTP denial',async()=>{
 const a=load();let calls=0;
 const data=await a.fetchBounded('https://fixture.test',100,r=>r.arrayBuffer(),'SITE',async()=>{
  calls++;return calls===1?{ok:true,arrayBuffer:async()=>{const e=Error('body timeout');e.name='TimeoutError';throw e}}:new Response('ciphertext');
 });
 assert.equal(calls,2);assert.equal(new TextDecoder().decode(data),'ciphertext');
 calls=0;await assert.rejects(a.fetchBounded('https://fixture.test',100,r=>r.json(),'MANIFEST',async()=>{calls++;return new Response('',{status:403})}),/MANIFEST_HTTP_403/);assert.equal(calls,1);
 calls=0;await assert.rejects(a.fetchBounded('https://fixture.test',100,r=>r.json(),'MANIFEST',async()=>{calls++;return new Response('',{status:503})}),/MANIFEST_HTTP_503/);assert.equal(calls,2);
 calls=0;await assert.rejects(a.fetchBounded('https://fixture.test',100,r=>r.json(),'MANIFEST',async()=>{calls++;return new Response('bad json')}));assert.equal(calls,1);
});


test('registered launcher checks authenticated latest bundle even when a saved screen exists',async()=>{
 const src=fs.readFileSync('app/unlock.js','utf8');
 const start=src.indexOf('  async function refreshRegisteredSite'),end=src.indexOf('  async function deriveLegacyKey',start);
 assert.ok(start>=0&&end>start);const ctx={};vm.createContext(ctx);
 vm.runInContext(src.slice(start,end)+';globalThis.refresh=refreshRegisteredSite;',ctx);
 const worker={},calls=[];const send=async(w,cmd)=>{assert.equal(w,worker);calls.push(cmd);return cmd==='status'?{loaded:true}:{ok:true,state:'UPDATED'}};
 assert.equal((await ctx.refresh(worker,send)).state,'UPDATED');assert.deepEqual(calls,['status','update']);
 calls.length=0;await ctx.refresh(worker,async(w,cmd)=>{calls.push(cmd);return {ok:true,loaded:false}});assert.deepEqual(calls,['status','reload','update']);
 const fail=await ctx.refresh(worker,async()=>({ok:false,error:'NETWORK'}));assert.equal(fail.ok,false);
 await assert.rejects(ctx.refresh(worker,async()=>{throw Error('NETWORK')}));
 assert.match(src,/const r = await refreshRegisteredSite\(w, ask\);\s*if \(r.ok && r.state !== 'LOCKED'\) \{ location.replace\(landing\); return; \}/);
 assert.doesNotMatch(src,/let r = await ask\(w, 'reload', 30000\)/);
});
