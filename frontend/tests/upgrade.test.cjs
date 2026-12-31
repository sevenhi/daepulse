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
const { UpgradeControls, RecoveryAlert } = load('UpgradeControls.tsx');
const ready = {phase:'idle', execution_enabled:true, trust_anchor_configured:true, available_backups:[]};

test('disabled by default and only local status on mount', async t => {
  const calls=[];
  t.mock.method(globalThis,'fetch',async (path,opts)=>{
    calls.push([path,opts.method||'GET',opts.mode]);
    return Response.json(ready);
  });
  const html=renderToStaticMarkup(createElement(UpgradeControls,{canCheck:true}));
  assert.equal((html.match(/<button[^>]*disabled/g)||[]).length,3);
  assert.match(html,/操作已禁用/);
  assert.deepEqual(calls,[]);
  // Execute the actual mount effect under a hook harness. No browser or network.
  const effects = [];
  const mockReact = {useEffect: fn => effects.push(fn), useState: initial => [initial, () => {}]};
  const mounted = load('UpgradeControls.tsx', name => name === 'react' ? mockReact : require(name));
  mounted.UpgradeControls({canCheck:true});
  const cleanup = effects.map(fn => fn());
  await new Promise(resolve => setImmediate(resolve));
  cleanup.forEach(fn => fn?.());
  assert.deepEqual(calls,[['/api/system/upgrade/status','GET','same-origin']]);
  assert.match(flow.reason({...ready,execution_enabled:false}),/未开放/);
  assert.match(flow.reason({...ready,trust_anchor_configured:false}),/公钥/);
  assert.equal(flow.reason(ready),'');
});

test('missing files and cancelled confirmation never POST; confirmation precedes ticket and submission', async t=>{
  const events=[];
  t.mock.method(globalThis,'fetch',async (path,opts)=>{
    events.push(path);
    assert.equal(opts.method,'POST');
    if(path.endsWith('prepare-token'))return Response.json({confirm_token:'once',job_id:'job'});
    assert.equal(opts.headers.get('X-Confirm-Token'),'once');
    if(path.endsWith('offline'))assert.deepEqual([...opts.body.keys()],['binary','manifest','signature']);
    return Response.json({job_id:'job'},{status:202});
  });
  for(const action of ['upgrade','rollback']) await flow.submit(action,'test',{},()=>false,()=>{});
  const file=new File(['abc'],'test');
  await flow.submit('offline','',{binary:file,manifest:file},()=>true,()=>{});
  assert.deepEqual(events,[]);
  for(const action of ['upgrade','rollback','offline']){
    const id=await flow.submit(action,'test',{binary:file,manifest:file,signature:file},
      ()=>{events.push('confirm');return true},id=>events.push(id));
    assert.equal(id,'job');
    assert.deepEqual(events.splice(0),['confirm','/api/system/upgrade/prepare-token','job','/api/system/upgrade/'+action]);
  }
});

test('reconnect uses 1,2,4 seconds and returns on completion',async()=>{
  let ms=0;const delays=[];let tries=0;
  const ok=await flow.poll('job',()=>{},()=>ms,async d=>{ms+=d;delays.push(d)},async job=>{
    assert.equal(job,'job');if(++tries<3)throw Error();return {phase:'completed'};
  });
  assert.ok(ok);assert.deepEqual(delays,[1000,2000,4000]);
});

test('60s unknown and manual recovery are GET-only, never retry POST',async t=>{
  let ms=0,online=false;
  t.mock.method(globalThis,'fetch',async(path,opts)=>{
    assert.equal(path,'/api/system/upgrade/status?job_id=job');
    assert.equal(opts.method||'GET','GET');
    if(!online)throw Error('offline');
    return Response.json({...ready,job_id:'job',phase:flow.manual,execution_enabled:false});
  });
  assert.equal(await flow.poll('job',()=>{},()=>ms,async d=>{ms+=d}),false);
  assert.equal(ms,60000);
  online=true;
  const failure=await flow.status('job');
  const retained = flow.retain(failure,ready);
  assert.equal(retained,failure);
  const alert = renderToStaticMarkup(createElement(RecoveryAlert,{state:retained}));
  assert.match(alert,/role="alert"/);
  assert.match(alert,/text-red-800/);
  assert.match(alert,/需要人工恢复/);
  assert.match(flow.reason(failure),/人工恢复/);
  let reads=0;
  assert.ok(await flow.poll('job',()=>{},()=>ms,async d=>{ms+=d},async()=>{reads++;return failure}));
  assert.equal(reads,1);
});
