const { test } = require('node:test');
const assert = require('node:assert/strict');
const { buildSync } = require('esbuild');
const { createElement } = require('react');
const { renderToStaticMarkup } = require('react-dom/server');

function load(file, resolve = require) {
  const { outputFiles } = buildSync({entryPoints:['src/components/'+file], bundle:true,
    platform:'node', packages:'external', jsx:'automatic', write:false});
  const mod = {};
  new Function('module','require',outputFiles[0].text)(mod,resolve);
  return mod.exports;
}
const flow = load('upgradeFlow.ts');
const {UpgradeControls}=load('UpgradeControls.tsx');
const {RecoveryAlert}=load('UpgradeStatusProvider.tsx');
const {UpgradeSession}=load('upgradeSession.ts');
const ready={phase:'idle',execution_enabled:true,trust_anchor_configured:true,available_backups:[],job_id:''};
const id='a'.repeat(32);
const active={...ready,job_id:id,phase:'verifying'};
const failure={...active,phase:flow.manual,execution_enabled:false};
function storage(){
  const values=new Map();
  return {values,getItem:k=>values.get(k),setItem:(k,v)=>values.set(k,v),removeItem:k=>values.delete(k)};
}
function prepared(opts){
  return Response.json({confirm_token:'private',job_id:opts.headers.get('X-Operation-ID')});
}

test('disabled UI, root status only, cross-tab messages never carry credentials',async t=>{
  const calls=[];
  t.mock.method(globalThis,'fetch',async(path,opts)=>{
    calls.push([path,opts.method||'GET',opts.mode]);return Response.json(ready);
  });
  const html=renderToStaticMarkup(createElement(UpgradeControls,{canCheck:true}));
  assert.equal((html.match(/<button[^>]*disabled/g)||[]).length,3);
  assert.match(html,/操作已禁用/);
  assert.match(flow.reason({...ready,execution_enabled:false}),/未开放/);
  assert.match(flow.reason({...ready,trust_anchor_configured:false}),/公钥/);
  const effects=[],messages=[];
  let channel,session;
  globalThis.window={sessionStorage:storage(),addEventListener(){},removeEventListener(){}};
  const old=globalThis.BroadcastChannel;
  globalThis.BroadcastChannel=class{constructor(){channel=this}postMessage(m){messages.push(m)}close(){}};
  t.after(()=>{delete globalThis.window;globalThis.BroadcastChannel=old});
  const hooks={...require('react'),useEffect:fn=>effects.push(fn),useState:init=>[session=init()],useSyncExternalStore:(_,get)=>get()};
  const provider=load('UpgradeStatusProvider.tsx',name=>name==='react'?hooks:require(name));
  provider.UpgradeStatusProvider({authenticated:true});
  const cleanup=effects.map(fn=>fn());
  await new Promise(r=>setImmediate(r));
  assert.deepEqual(calls,[['/api/system/upgrade/status','GET','same-origin']]);
  session.notify();assert.deepEqual(messages,['refresh']);
  channel.onmessage({data:{phase:'completed',confirm_token:'private'}});
  await new Promise(r=>setImmediate(r));
  assert.equal(session.view.state.phase,'idle');
  cleanup.forEach(fn=>fn?.());
});

test('missing files or cancellation send nothing; three actions bind ID before first POST',async t=>{
  const events=[];
  const budgets=[];
  const timer=globalThis.setTimeout;
  t.mock.method(globalThis,"setTimeout",(fn,ms,...args)=>{budgets.push(ms);return timer(fn,ms,...args)});
  let operation;
  t.mock.method(globalThis,'fetch',async(path,opts)=>{
    const job_id=opts.headers.get('X-Operation-ID');
    assert.match(job_id,/^[a-f0-9]{32}$/);
    events.push(path);
    if(path.endsWith('prepare-token')){operation=job_id;return prepared(opts)}
    assert.equal(operation,job_id);
    assert.equal(opts.headers.get('X-Confirm-Token'),'private');
    if(path.endsWith('offline'))assert.deepEqual([...opts.body.keys()],['binary','manifest','signature']);
    return Response.json({job_id},{status:202});
  });
  const file=new File(['abc'],'test');
  await flow.submit('offline','',{binary:file,manifest:file},()=>true,()=>{});
  await flow.submit('upgrade','test',{},()=>false,()=>{});
  assert.deepEqual(events,[]);
  for(const action of ['upgrade','rollback','offline']){
    const op=await flow.submit(action,'test',{binary:file,manifest:file,signature:file},
      ()=>{events.push('confirm');return true},job=>events.push(job));
    assert.deepEqual(budgets.splice(0),[15000,{upgrade:60000,rollback:30000,offline:180000}[action]]);
    assert.deepEqual(events.splice(0),['confirm','/api/system/upgrade/prepare-token',op,'/api/system/upgrade/'+action]);
  }
});

for(const fault of ['prepare','execute','lost202']){
  test(fault+' locks before POST, no duplicate; reload resolves same operation',async t=>{
    const store=storage();
    let view=ready,posts=0;
    const read=async()=>view;
    const session=new UpgradeSession(store,read,15);
    await session.refresh();
    t.mock.method(globalThis,'fetch',async(path,opts)=>{
      assert.ok(session.locked);posts++;
      if(path.endsWith('prepare-token')&&fault!=='prepare')return prepared(opts);
      if(fault==='lost202')throw Error('lost');
      return new Promise(()=>{});
    });
    const run=()=>session.run('upgrade','digest',{},()=>true);
    await Promise.all([run(),run()]);
    assert.equal(posts,fault==='prepare'?1:2);
    if(fault==='prepare'){
      assert.match(session.view.message,/尚未发送执行/);assert.equal(store.values.size,0);return;
    }
    assert.ok(session.locked&&session.view.unknown);
    const op=session.view.job;
    assert.deepEqual([...store.values.values()],[op]);
    const refreshed=new UpgradeSession(store,read);
    await refreshed.refresh();assert.ok(refreshed.locked);
    view={...active,phase:'completed'};await refreshed.refresh();assert.ok(refreshed.locked);
    view={...active,job_id:op};await refreshed.refresh();assert.ok(refreshed.locked);
    view={...view,phase:'completed'};await refreshed.refresh();assert.ok(!refreshed.locked);
    assert.equal(posts,2);
  });
}

test('1/2/4 backoff and 60s unknown retain lock until exact terminal',async()=>{
  let ms=0,offline=false;
  const delays=[];
  const s=new UpgradeSession(storage(),async()=>{if(offline)throw Error();return active});
  await s.refresh();offline=true;
  await s.follow(new AbortController().signal,()=>ms,async d=>{delays.push(d);ms+=d});
  assert.equal(ms,60000);assert.deepEqual(delays.slice(0,4),[1000,2000,4000,4000]);
  assert.ok(s.locked&&s.view.unknown);
});

for(const code of [409,423]){
  test(code+' refreshes root and keeps manual alert across stale replies and idle',async t=>{
    let view=ready;
    const s=new UpgradeSession(storage(),async()=>view);
    await s.refresh();
    t.mock.method(globalThis,'fetch',async()=>{view=failure;return new Response(null,{status:code})});
    await s.run('upgrade','digest',{},()=>true);
    view=ready;await s.refresh();
    assert.ok(s.locked);assert.equal(s.view.state.phase,flow.manual);
    const html=renderToStaticMarkup(createElement(RecoveryAlert,{state:s.view.state}));
    assert.match(html,/role="alert"/);assert.match(html,/text-red-800/);assert.doesNotMatch(html,/button/);
  });
}
test('late completed response cannot unlock a newer active snapshot',async()=>{
  let resolve;
  const s=new UpgradeSession(storage(),async()=>active);
  await s.refresh();
  s.read=()=>new Promise(r=>{resolve=r});
  const stale=s.refresh();
  s.read=async()=>active;
  await s.refresh();
  resolve({...active,phase:'completed'});await stale;
  assert.ok(s.locked);assert.equal(s.view.state.phase,'verifying');
});

for (const stage of ['prepare','execute']) for (const timing of ['fast','slow','idle']) {
  test('two tabs converge after '+stage+' conflict, '+timing,async t=>{
    let view=ready,posts=0;
    const read=async()=>view;
    const store=storage();
    const winner=new UpgradeSession(storage(),read);
    const loser=new UpgradeSession(store,read);
    await Promise.all([winner.refresh(),loser.refresh()]);
    t.mock.method(globalThis,'fetch',async(path,opts)=>{
      posts++;
      if(posts===1 || (posts===3 && stage==='execute')) return prepared(opts);
      if(posts===2){
        view={...active,job_id:opts.headers.get('X-Operation-ID')};
        return Response.json(view,{status:202});
      }
      if(timing==='fast') view={...view,phase:'completed'};
      if(timing==='idle') view=ready;
      return new Response(null,{status:409});
    });
    for(const tab of [winner,loser]) await tab.run('upgrade','digest',{},()=>true);
    assert.equal(loser.locked,timing!=='fast');
    assert.equal(loser.view.job,timing==='idle'?'':winner.view.job);
    const reload=new UpgradeSession(store,read);
    await reload.refresh();
    assert.equal(reload.locked,timing!=='fast');
    view={...active,job_id:winner.view.job,phase:'completed'};
    for(const tab of [winner,loser,reload]){
      await tab.refresh();
      assert.equal(tab.locked,false);
    }
    assert.equal(posts,stage==='prepare'?3:4);
  });
}

test('global B supersedes a delayed terminal lookup for A across tabs',async()=>{
  let resolve;
  const old={...active,phase:'completed'};
  const next={...active,job_id:'b'.repeat(32)};
  let view=active;
  const first=new UpgradeSession(storage(),async job=>job?new Promise(r=>{resolve=r}):view);
  const second=new UpgradeSession(storage(),async()=>view);
  await first.refresh();
  view=ready;
  const stale=first.refresh();
  await Promise.resolve();
  view=next;
  await Promise.all([second.refresh(),first.refresh()]);
  resolve(old);
  await stale;
  assert.equal(first.view.job,second.view.job);
  assert.ok(first.locked && second.locked);
  view=failure;
  await first.refresh();
  view=old;
  await first.refresh();
  assert.equal(first.view.state.phase,flow.manual);
});
