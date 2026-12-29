const { test } = require('node:test');
const assert = require('node:assert/strict');
const { buildSync } = require('esbuild');
const { createElement } = require('react');
const { renderToStaticMarkup } = require('react-dom/server');

function component(path, name) {
  const { outputFiles } = buildSync({
    entryPoints: ['src/' + path + '.tsx'], bundle: true, platform: 'node',
    packages: 'external', jsx: 'automatic', write: false,
  });
  const mod = {};
  new Function('module', 'require', outputFiles[0].text)(mod, require);
  return props => renderToStaticMarkup(createElement(mod.exports[name], props));
}
const overview = component('pages/OverviewPage', 'OverviewPage');
const layout = component('components/Layout', 'Layout');
const chart = component('components/SparkChart', 'DualAreaChart');
const snapshot = {
  connected: true,
  runtime: { rates: { download_bps: 123 }, connections: { total: 12 }, bytes: {} },
  groups: [{ name: '出口', id: '1', member_count: 12, selection: { tcp_member_name: '节点甲' } }],
};

test('health and trends precede topology, unknown is not healthy', () => {
  const html = overview({ overview: snapshot });
  assert.match(html, /暂无样本/);
  assert.match(html, /节点甲/);
  assert.ok(html.indexOf('速率走势') < html.indexOf('实时流量拓扑'));
  assert.doesNotMatch(html, /<animate/);
});
test('offline and transport failures suppress old live metrics', () => {
  for (const error of ['stream', 'offline']) {
    const html = overview({ overview: snapshot, tick: { connected: false, error } });
    assert.doesNotMatch(html, /节点甲|123 /);
    assert.match(html, error === 'stream' ? /实时通道已中断/ : /无法连接 DAE/);
  }
});
test('guest cannot render protected children', () => {
  const props = { themeMode: 'system', children: 'protected-data' };
  assert.doesNotMatch(layout({ ...props, admin: { canRead: false } }), /protected-data/);
  assert.match(layout({ ...props, admin: { canRead: true } }), /protected-data/);
});
test('single point chart has accessible data and finite coordinates', () => {
  const html = chart({ points: [{ at: 1000, a: 23, b: 10 }], unit: 'rate', labelA: '下行', labelB: '上行' });
  assert.match(html, /aria-valuetext="[^"]*下行 23 B\/s/);
  assert.doesNotMatch(html, /NaN|Infinity/);
});

test('a reachable but slow node is labelled as high latency', () => {
  const group = snapshot.groups[0];
  const selection = { ...group.selection, tcp_health: { state: 'healthy', moving_avg_ms: 1459 } };
  const html = overview({ overview: { ...snapshot, groups: [{ ...group, selection }] } });
  assert.match(html, /高延迟 · 1459 ms/);
  assert.doesNotMatch(html, /正常 · 1459 ms/);
});

test('observer subscription page does not invite secret entry', () => {
  const subscriptions = component('pages/SubscriptionsPage', 'SubscriptionsPage');
  assert.doesNotMatch(subscriptions({ adminUnlocked: false }), /添加订阅源或手动节点/);
  assert.match(subscriptions({ adminUnlocked: true }), /添加订阅源或手动节点/);
});

const routes = (() => {
  const mod = {};
  const { outputFiles } = buildSync({entryPoints:['src/pages/routing.ts'], bundle:true, platform:'node', write:false});
  new Function('module', 'require', outputFiles[0].text)(mod, require);
  return mod.exports;
})();

test('rule snapshot rejects mixed generations and distinguishes QUIC from ad blocking', () => {
  const data = {connected:true, generation_id:20, request:[{index:2,expression:'qname(geosite: category-ads-all) -> reject'}],response:[],
    rules:[{index:15,expression:'l4proto(udp) && dport(443) && !dip(geoip: cn) -> block'}]};
  assert.equal(routes.inspect(data, {...data,generation_id:21}), null);
  const partial = routes.inspect(data,data);
  assert.equal(partial.quic,'境外限制');
  assert.equal(partial.dns.index,2);
  assert.equal(partial.ads,undefined);
  data.rules.unshift({index:14,expression:'domain(geosite: category-ads-all) -> block'});
  assert.equal(routes.inspect(data,data).ads.index,14);
});

test('domain tests respect label boundaries and exact exceptions', () => {
  const d={allow:'api.test.com',deny:'',malware:'',targets:{}};
  const services=[{id:'test',name:'test',match:'suffix: test.com',target:'streaming'}];
  assert.match(routes.checkDomain('api.test.com',d,services),/白名单/);
  assert.match(routes.checkDomain('m.test.com',d,services),/流媒体/);
  assert.match(routes.checkDomain('notest.com',d,services),/未命中/);
  const scoped={index:2,expression:'dport(443) && domain(suffix: test.com) -> direct'};
  assert.equal(routes.relatedRules(services[0],[scoped]),'');
  assert.match(routes.relatedRules(services[0],[{index:3,expression:'domain(suffix: test.com) -> proxy'}]),/proxy/);
});

test('parseDraftJSON validates roundtrip and rejects malformed payloads', () => {
  const valid = {
    dnsAds: true, trafficAds: false, quic: 'foreign', limited: [],
    groups: {}, targets: { github: 'proxy' }, allow: 'a.example.com', deny: '', malware: '',
  };
  assert.deepEqual(routes.parseDraftJSON(JSON.stringify(valid)), valid);
  assert.equal(routes.parseDraftJSON('{bad json'), null);
  assert.equal(routes.parseDraftJSON(JSON.stringify({ ...valid, quic: 'invalid' })), null);
  assert.equal(routes.parseDraftJSON(JSON.stringify({ ...valid, groups: [] })), null);
});

test('telemetry disabled view shows 1-click toggle for admin without config.yaml hint', () => {
  const telemetry = component('pages/TelemetryPage', 'TelemetryPage');
  const html = telemetry({
    adminUnlocked: true,
    summary: { enabled: false, available: false, builtin: true, can_toggle: true, interval_minutes: 10 },
    onReload: () => {},
  });
  assert.match(html, /开启定时巡检/);
  assert.doesNotMatch(html, /config\.yaml/);
  const viewerHtml = telemetry({
    adminUnlocked: false,
    summary: { enabled: false, available: false, builtin: true, can_toggle: true, interval_minutes: 10 },
    onReload: () => {},
  });
  assert.doesNotMatch(viewerHtml, /开启定时巡检/);
  assert.match(viewerHtml, /解锁管理模式后可开启/);
});

test('AI score rows distinguish TCP equivalence, repeat results and household evidence', () => {
  const scores = component('components/studio/NodeScoresTab', 'NodeScoresTab');
  const entry = {
    name: 'Sample', proto: 'ss', alias: 'NodeA', identity: 'tcp', ai_repeat: 'failed',
    alive: true, p50_ms: 70, p95_ms: 110, uptime_ewma: 100, group_scores: { ai_service: 100 },
  };
  const props = { coreReady: true, scores: [entry], groupTab: 'ai_service', household: { NodeA: 24 }, query: '' };
  const html = scores(props);
  assert.match(html, /TCP 参数核对一致 · NodeA/);
  assert.match(html, /复测未通过/);
  assert.match(html, /无法据此推算对话成功率/);
  assert.doesNotMatch(html, /同出口复测通过|AI 推荐/);
  assert.match(scores({ ...props, scores: [{ ...entry, ai_repeat: 'passed' }] }), /同出口复测通过/);
});
