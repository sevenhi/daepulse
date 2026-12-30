const { test } = require('node:test');
const assert = require('node:assert/strict');
const { buildSync } = require('esbuild');
const { createElement } = require('react');
const { renderToStaticMarkup } = require('react-dom/server');

function loadComponent(path) {
  const { outputFiles } = buildSync({
    entryPoints: ['src/' + path + '.tsx'], bundle: true, platform: 'node',
    packages: 'external', jsx: 'automatic', write: false,
  });
  const mod = {};
  new Function('module', 'require', outputFiles[0].text)(mod, require);
  return mod.exports;
}

const readinessModule = loadComponent('components/studio/AutoSafeReadinessCard');
const { AutoSafeReadinessCard, READINESS_STATUS_LABELS, RECOMMENDED_SCHEDULE_LABEL, recommendedSchedulePatch, buildAutoSafePolicyPayload } = readinessModule;

const readiness = {
  generated_at: '2026-12-30T12:00:00Z',
  read_only: true,
  summary_only: true,
  authorizes_publish: false,
  notice: '就绪清单仅为只读内存摘要，不等于自动发布授权；真正发布仍由实时门禁在提交锁内重新校验',
  publish_mode: 'manual',
  auto_paused: false,
  evidence_tier: 'builtin_reachability',
  raw_evidence_tier: 'builtin_reachability',
  evidence_tier_confirmed: true,
  evidence_capability_note: '仅证明 5 项服务匿名可达，StreamDone 恒为 false',
  timezone: 'Asia/Shanghai',
  schedule_mode: 'interval',
  status_counts: {},
  items: [
    { id: 'mode_auto_pause', title: '发布模式与自动暂停', status: 'warn', detail: '当前发布模式为 manual（仅手动发布，未启用自动发布）' },
    { id: 'evidence_tier', title: '证据等级与能力说明', status: 'warn', detail: '仅证明 5 项服务匿名可达，StreamDone 恒为 false（管理员已显式确认弱证据说明）' },
    { id: 'subscriptions_candidates_l3', title: '订阅与候选/L3 摘要', status: 'pass', detail: '订阅源 2 个（启用 2 个），候选节点 18 个；候选摘要差异组 1 个' },
    { id: 'schedule_72h', title: '调度与 72h 相位兼容', status: 'pass', detail: '调度 interval 可在 72h 内形成 3 个连续窗口并覆盖晚高峰' },
    { id: 'best_candidate_windows', title: '最佳候选业务窗口', status: 'pending', detail: '最佳候选仅积累 2/3 个连续业务窗口', current_windows: 2, required_windows: 3 },
    { id: 'evening_peak', title: '晚高峰窗口状态', status: 'pending', detail: '最佳候选尚未包含策略时区晚高峰样本' },
    { id: 'publish_blackout', title: '发布禁区状态', status: 'pending_commit_recheck', detail: '当前不在发布禁区；最终提交前仍会在提交锁内重新校验' },
    { id: 'monitor_status', title: 'daepulse-monitor 状态', status: 'not_applicable', detail: 'builtin_reachability 仅使用内置 5 项匿名可达性探测' },
  ],
};

const policy = {
  enabled: true,
  substore_configured: true,
  core_type: 'sing-box',
  download_mirror: '',
  bypass_dscp: 0,
  batch_size: 3,
  schedule_mode: 'interval',
  schedule_weekdays: [6],
  schedule_time_hhmm: '03:00',
  schedule_interval_h: 6,
  schedule_anchor_hhmm: '02:30',
  timezone: 'Asia/Shanghai',
  evidence_tier: 'builtin_reachability',
  evidence_tier_confirmed: true,
  blackout_windows: [],
  publish_mode: 'manual',
  excluded_ai_countries: [],
  pinned_ai_nodes: [],
  min_score_delta: 5,
  replace_after_fails: 2,
  max_runs_retained: 50,
  enable_speed_test: false,
};

test('config management renders all 8 read-only readiness items and honest status labels', () => {
  const html = renderToStaticMarkup(createElement(AutoSafeReadinessCard, {
    readiness,
    policy,
    adminUnlocked: true,
    onSave: () => {},
    onReload: () => {},
  }));
  assert.equal((html.match(/data-readiness-id=/g) || []).length, 8);
  for (const item of readiness.items) {
    assert.ok(html.includes(`data-readiness-id="${item.id}"`), item.id);
    assert.ok(html.includes(item.title), item.title);
  }
  assert.match(html, /自动托管就绪清单（只读）/);
  assert.match(html, /只读摘要 · 不构成发布授权/);
  assert.match(html, /不等于自动发布授权/);
  assert.match(html, /2\/3 窗口/);
  assert.match(html, /提交前复核/);
  assert.match(html, /不适用/);
  assert.equal(READINESS_STATUS_LABELS.pending_commit_recheck, '提交前复核');
});

test('evidence tier selector includes explicit builtin disclosure, acknowledgement and safe defaults', () => {
  const html = renderToStaticMarkup(createElement(AutoSafeReadinessCard, {
    readiness,
    policy,
    adminUnlocked: true,
    onSave: () => {},
  }));
  assert.match(html, /<select[^>]*id="autosafe-evidence-tier"/);
  assert.match(html, /<option value="monitor_streaming"[^>]*>/);
  assert.match(html, /<option value="builtin_reachability"[^>]*>/);
  assert.match(html, /弱证据等级诚实披露/);
  assert.match(html, /仅证明 ChatGPT\/OpenAI、Gemini、Cloud Code、Claude 五项服务的匿名可达性/);
  assert.match(html, /不代表登录、模型调用或流式响应，StreamDone 恒为 false/);
  assert.match(html, /<input[^>]*type="checkbox"/);
  assert.match(html, /我已知悉并确认：builtin_reachability/);
  assert.match(html, /当前策略证据等级：builtin_reachability/);
  assert.match(html, /已显式确认/);
});

test('recommended schedule shortcut is a form-only button with the exact required label', () => {
  assert.equal(RECOMMENDED_SCHEDULE_LABEL, '填入推荐周期（每 6 小时、锚点 02:30）');
  assert.deepEqual(recommendedSchedulePatch(), {
    schedule_mode: 'interval',
    schedule_interval_h: 6,
    schedule_anchor_hhmm: '02:30',
  });
  const html = renderToStaticMarkup(createElement(AutoSafeReadinessCard, {
    readiness,
    policy,
    adminUnlocked: true,
    onSave: () => {},
  }));
  assert.match(html, /<button[^>]*type="button"[^>]*>填入推荐周期（每 6 小时、锚点 02:30）<\/button>/);
});

test('policy payload only sends explicit builtin confirmation and never switches publish mode', () => {
  const base = {
    selectedTier: 'builtin_reachability',
    confirmBuiltin: false,
    scheduleMode: 'interval',
    intervalH: 6,
    anchorHHMM: '02:30',
    timezone: ' Asia/Shanghai ',
    weekdays: [6],
    timeHHMM: '03:00',
  };
  const unconfirmed = buildAutoSafePolicyPayload(base);
  assert.equal(unconfirmed.evidence_tier, 'builtin_reachability');
  assert.equal('confirm_builtin_reachability' in unconfirmed, false);
  assert.equal('publish_mode' in unconfirmed, false);
  assert.equal(unconfirmed.timezone, 'Asia/Shanghai');
  const confirmed = buildAutoSafePolicyPayload({ ...base, confirmBuiltin: true });
  assert.equal(confirmed.confirm_builtin_reachability, true);
  const monitor = buildAutoSafePolicyPayload({ ...base, selectedTier: 'monitor_streaming', confirmBuiltin: true });
  assert.equal(monitor.evidence_tier, 'monitor_streaming');
  assert.equal('confirm_builtin_reachability' in monitor, false);
  assert.equal('publish_mode' in monitor, false);
});
