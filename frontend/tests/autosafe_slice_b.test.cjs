const { test } = require('node:test');
const assert = require('node:assert/strict');
const { buildSync } = require('esbuild');
const { createElement } = require('react');
const { renderToStaticMarkup } = require('react-dom/server');

const fs = require('node:fs');
function loadComponent(path) {
  const entry = fs.existsSync('src/' + path + '.tsx') ? 'src/' + path + '.tsx' : 'src/' + path + '.ts';
  const { outputFiles } = buildSync({
    entryPoints: [entry], bundle: true, platform: 'node',
    packages: 'external', jsx: 'automatic', write: false,
  });
  const mod = {};
  new Function('module', 'require', outputFiles[0].text)(mod, require);
  return mod.exports;
}

const readinessModule = loadComponent('components/studio/AutoSafeReadinessCard');
const { AutoSafeReadinessCard, READINESS_STATUS_LABELS, RECOMMENDED_SCHEDULE_LABEL, recommendedSchedulePatch, buildAutoSafePolicyPayload, isAutoSafeSaveEnabled } = readinessModule;
const dataModule = loadComponent('components/studio/autosafeData');
const { loadAutoSafeData } = dataModule;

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
    baseline: { ...policy, evidence_tier: 'monitor_streaming', evidence_generation: 12, auth_revision: 32 },
    selectedTier: 'builtin_reachability',
    confirmBuiltin: false,
    includeEvidenceTier: true,
    scheduleMode: 'interval',
    intervalH: 6,
    anchorHHMM: '02:30',
    timezone: ' Asia/Shanghai ',
    weekdays: [6],
    timeHHMM: '03:00',
  };
  const unconfirmed = buildAutoSafePolicyPayload(base);
  assert.equal(unconfirmed.evidence_tier, 'builtin_reachability');
  assert.equal(unconfirmed.expected_evidence_tier, 'monitor_streaming');
  assert.equal(unconfirmed.expected_evidence_generation, 12);
  assert.equal('confirm_builtin_reachability' in unconfirmed, false);
  assert.equal('publish_mode' in unconfirmed, false);
  assert.ok(!('timezone' in unconfirmed));
  const confirmed = buildAutoSafePolicyPayload({ ...base, confirmBuiltin: true });
  assert.deepEqual(confirmed, { evidence_tier: 'builtin_reachability', confirm_builtin_reachability: true,
    expected_evidence_tier: 'monitor_streaming', expected_evidence_generation: 12, expected_auth_revision: 32 });
  assert.throws(() => buildAutoSafePolicyPayload({ ...base, baseline: policy, confirmBuiltin: true }), /刷新/);
  const monitor = buildAutoSafePolicyPayload({ ...base, baseline: { ...policy, evidence_generation: 13, auth_revision: 33 }, selectedTier: 'monitor_streaming', confirmBuiltin: true });
  assert.equal(monitor.evidence_tier, 'monitor_streaming');
  assert.equal(monitor.expected_auth_revision, 33);
  assert.equal('confirm_builtin_reachability' in monitor, false);
  assert.equal('publish_mode' in monitor, false);
});

test('schedule-only save omits evidence_tier by default, including unknown raw tiers', () => {
  const base = {
    selectedTier: 'future_unknown_tier',
    confirmBuiltin: true,
    scheduleMode: 'interval',
    intervalH: 6,
    anchorHHMM: '02:30',
    timezone: 'Asia/Shanghai',
    weekdays: [6],
    timeHHMM: '03:00',
  };
  const untouched = buildAutoSafePolicyPayload(base);
  assert.equal('evidence_tier' in untouched, false);
  assert.equal('confirm_builtin_reachability' in untouched, false);
  assert.equal('publish_mode' in untouched, false);
  assert.deepEqual(untouched, {});
  const explicit = buildAutoSafePolicyPayload({ ...base, baseline: { ...policy, evidence_generation: 5, auth_revision: 6 }, includeEvidenceTier: true });
  assert.equal(explicit.evidence_tier, 'future_unknown_tier');
  assert.equal('confirm_builtin_reachability' in explicit, false);
});

test('admin policy 403/failure keeps viewer readiness summary and disables save', async () => {
  const viewerPolicy = { ...policy, evidence_tier: 'future_unknown_tier' };
  const unknownReadiness = {
    ...readiness,
    evidence_tier: 'unknown',
    raw_evidence_tier: 'unknown',
    evidence_capability_note: '未知证据等级：禁止自动发布，且不会静默降级',
    items: readiness.items.map((it) =>
      it.id === 'evidence_tier'
        ? { ...it, status: 'block', detail: '未知证据等级：禁止自动发布，且不会静默降级（原始值已隐去）' }
        : it.id === 'monitor_status'
        ? { ...it, status: 'unknown', detail: '证据等级未知，无法判断对 daepulse-monitor 的依赖' }
        : it,
    ),
  };
  let readinessFetched = false;
  const result = await loadAutoSafeData(
    () => Promise.reject(new Error('HTTP 403')),
    async () => {
      readinessFetched = true;
      return unknownReadiness;
    },
  );
  assert.equal(readinessFetched, true);
  assert.equal(result.policyOk, false);
  assert.equal(result.policy, null);
  assert.match(result.policyError, /403/);
  assert.equal(result.readinessOk, true);
  assert.equal(result.readiness.raw_evidence_tier, 'unknown');

  const html = renderToStaticMarkup(createElement(AutoSafeReadinessCard, {
    readiness: result.readiness,
    policy: result.policy,
    policyLoaded: false,
    policyError: result.policyError,
    adminUnlocked: true,
    saving: false,
    onSave: () => {},
  }));
  assert.equal((html.match(/data-readiness-id=/g) || []).length, 8);
  assert.match(html, /未知证据等级：禁止自动发布/);
  assert.match(html, /保存已禁用/);
  assert.match(html, /<button[^>]*disabled=""[^>]*>保存证据等级与调度策略<\/button>/);
  assert.equal(isAutoSafeSaveEnabled({
    adminUnlocked: true, saving: false, policyLoaded: false, policyError: result.policyError, hasPolicy: false,
  }), false);
  assert.equal(isAutoSafeSaveEnabled({
    adminUnlocked: true, saving: false, policyLoaded: true, policyError: null, hasPolicy: true,
  }), true);
  void viewerPolicy;
});

test('policy load failure disables save even when readiness succeeds; ready admin can save', async () => {
  const result = await loadAutoSafeData(
    async () => policy,
    async () => readiness,
  );
  assert.equal(result.policyOk, true);
  assert.equal(result.readinessOk, true);
  assert.equal(result.policy.evidence_tier, 'builtin_reachability');
  assert.equal(isAutoSafeSaveEnabled({
    adminUnlocked: true, saving: false, policyLoaded: result.policyOk, policyError: result.policyError, hasPolicy: Boolean(result.policy),
  }), true);
  const html = renderToStaticMarkup(createElement(AutoSafeReadinessCard, {
    readiness: result.readiness,
    policy: result.policy,
    policyLoaded: result.policyOk,
    policyError: result.policyError,
    adminUnlocked: true,
    saving: false,
    onSave: () => {},
  }));
  assert.doesNotMatch(html, /<button[^>]*disabled=""[^>]*>保存证据等级与调度策略<\/button>/);
  const failed = await loadAutoSafeData(
    () => Promise.reject(new Error('HTTP 500')),
    async () => readiness,
  );
  assert.equal(failed.policyOk, false);
  assert.equal(failed.readinessOk, true);
  assert.equal(isAutoSafeSaveEnabled({
    adminUnlocked: true, saving: false, policyLoaded: failed.policyOk, policyError: failed.policyError, hasPolicy: Boolean(failed.policy),
  }), false);
});

// Run the card's hooks in a real React root. Capture its JSX before host
// rendering so node:test needs neither a browser nor a DOM dependency.
for (const publish_mode of ['manual', 'auto_safe']) {
  for (const checked of [true, false]) {
    test(`card save in ${publish_mode}, standalone confirmation ${checked}`, async (t) => {
      const { act, Children, isValidElement } = require('react');
      const { createRoot } = require('react-dom/client');
      const previous = global.window;
      const previousAct = global.IS_REACT_ACT_ENVIRONMENT;
      global.window = { HTMLIFrameElement: class {} };
      global.IS_REACT_ACT_ENVIRONMENT = true;
      t.after(() => {
        act(() => root.unmount());
        global.window = previous;
        global.IS_REACT_ACT_ENVIRONMENT = previousAct;
      });
      const root = createRoot({
        nodeType: 1, tagName: 'DIV', addEventListener() {},
        ownerDocument: { addEventListener() {} },
      });
      const initial = { ...policy, timezone: undefined, evidence_generation: 7, auth_revision: 27, publish_mode, evidence_tier_confirmed: false };
      let latest = initial;
      let resolvePut;
      const saves = [];
      let elements;
      function Capture() {
        elements = [];
        function visit(child) {
          if (!isValidElement(child)) return;
          elements.push(child);
          Children.forEach(child.props.children, visit);
        }
        visit(AutoSafeReadinessCard({
          policy: latest, readiness: { ...readiness, publish_mode, evidence_tier_confirmed: false },
          adminUnlocked: true,
          onSave: async body => {
            saves.push(body);
            if (saves.length === 2) return new Promise(resolve => { resolvePut = resolve; });
            return { ...initial, evidence_tier: 'monitor_streaming' };
          },
        }));
        return null;
      }
      await act(async () => root.render(createElement(Capture)));
      const checkbox = elements.find(e => e.type === 'input' && e.props.type === 'checkbox');
      assert.equal(checkbox.props.checked, false);
      if (checked) {
        await act(async () => checkbox.props.onChange({ target: { checked } }));
      } else {
        const interval = elements.find(e => e.type === 'input' && e.props.type === 'number');
        await act(async () => interval.props.onChange({ target: { value: '8' } }));
      }
      const save = elements.find(e => e.type === 'button' && e.props.children === '保存证据等级与调度策略');
      assert.equal(save.props.disabled, false);
      await act(async () => save.props.onClick());
      assert.equal(saves.length, 1);
      if (checked) {
        assert.equal(saves[0].confirm_builtin_reachability, true);
        assert.deepEqual(saves[0], { confirm_builtin_reachability: true, expected_evidence_tier: 'builtin_reachability', expected_evidence_generation: 7, expected_auth_revision: 27 });
      } else {
        assert.deepEqual(saves[0], { schedule_interval_h: 8 });
        assert.ok(!('confirm_builtin_reachability' in saves[0]));
        assert.ok(!('evidence_tier' in saves[0]));
      }
      assert.ok(elements.some(e => typeof e.props.children === 'string' &&
        e.props.children.includes('服务端当前证据等级为 monitor_streaming，确认状态：未确认')));
      // A newer GET must supersede a delayed PUT even inside the mounted card.
      await act(async () => elements.find(e => e.type === 'button' && e.props.children === '保存证据等级与调度策略').props.onClick());
      latest = { ...initial, evidence_tier: 'monitor_streaming', evidence_generation: 9, auth_revision: 29 };
      await act(async () => root.render(createElement(Capture)));
      await act(async () => resolvePut({ ...initial, evidence_tier_confirmed: true }));
      assert.equal(elements.find(e => e.type === 'select').props.value, 'monitor_streaming');
      assert.ok(!elements.some(e => e.type === 'input' && e.props.type === 'checkbox'));
    });
  }
}

test('newer policy GET supersedes an outstanding PUT', async () => {
  const begin = dataModule.policyRequestSequence();
  const putCurrent = begin();
  let finish;
  let displayed;
  const delayed = new Promise(resolve => { finish = resolve; }).then(value => {
    if (putCurrent()) displayed = value;
  });
  const getCurrent = begin();
  if (getCurrent()) displayed = 'monitor_streaming';
  finish('builtin_reachability');
  await delayed;
  assert.equal(displayed, 'monitor_streaming');
});

test('slow candidate build completes before readiness is fetched', async () => {
  const calls = [];
  let finish;
  const refresh = dataModule.refreshAfterCandidate(
    () => new Promise(resolve => { finish = () => { calls.push('built'); resolve(); }; }),
    async () => { calls.push('readiness'); },
  );
  await Promise.resolve();
  assert.deepEqual(calls, []);
  finish();
  await refresh;
  assert.deepEqual(calls, ['built', 'readiness']);
});

for (const timing of ['before commit', 'after commit']) {
  test(`policy GET requested ${timing} sees committed revocation`, async () => {
    const requests = dataModule.policyRequestSequence();
    let serverConfirmed = true;
    let displayed = true;
    const oldRead = await requests.read();
    const stale = serverConfirmed;
    const put = requests.write();
    let reads = 0;
    const refresh = async () => {
      const current = await requests.read();
      if (!current()) return;
      reads++;
      displayed = serverConfirmed;
    };
    if (timing === 'after commit') serverConfirmed = false;
    const reading = refresh();
    await Promise.resolve();
    assert.equal(reads, 0);
    serverConfirmed = false;
    put.finish();
    await reading;
    if (oldRead()) displayed = stale;
    assert.equal(reads, 1);
    assert.equal(displayed, false);
    assert.equal(put.current(), false);
  });
}

test('mode enable uses only refreshed authorization and never guesses a generation', () => {
  const { modePayload } = dataModule;
  assert.throws(() => modePayload('auto_safe', null, true), /刷新/);
  assert.throws(() => modePayload('auto_safe', policy, true), /刷新/);
  const fresh = { ...policy, evidence_generation: 15, auth_revision: 35 };
  assert.throws(() => modePayload('auto_safe', fresh, false), /确认/);
  assert.deepEqual(modePayload('auto_safe', fresh, true), {
    publish_mode: 'auto_safe', confirm_builtin_reachability: true,
    expected_evidence_tier: 'builtin_reachability', expected_evidence_generation: 15, expected_auth_revision: 35,
  });
  assert.deepEqual(modePayload('auto_safe', { ...fresh, evidence_tier: undefined }, false), {
    publish_mode: 'auto_safe', expected_evidence_tier: '', expected_evidence_generation: 15, expected_auth_revision: 35,
  });
  assert.throws(() => modePayload('auto_safe', { ...fresh, auth_revision: undefined }, true), /刷新/);
  assert.deepEqual(modePayload('manual', fresh, false), { publish_mode: 'manual',
    expected_evidence_tier: 'builtin_reachability', expected_evidence_generation: 15, expected_auth_revision: 35 });
  assert.equal(modePayload('auto_safe', { ...fresh, auth_revision: 37 }, true).expected_auth_revision, 37);
});

function mountPolicyCard(t, props) {
  const { act, Children, isValidElement } = require('react');
  const { createRoot } = require('react-dom/client');
  const previous = global.window;
  const previousAct = global.IS_REACT_ACT_ENVIRONMENT;
  global.window = { HTMLIFrameElement: class {} };
  global.IS_REACT_ACT_ENVIRONMENT = true;
  t.after(() => {
    act(() => root.unmount());
    global.window = previous;
    global.IS_REACT_ACT_ENVIRONMENT = previousAct;
  });
  const root = createRoot({
    nodeType: 1, tagName: 'DIV', addEventListener() {},
    ownerDocument: { addEventListener() {} },
  });
  let elements;
  function Capture() {
    elements = [];
    function visit(child) {
      if (!isValidElement(child)) return;
      elements.push(child);
      Children.forEach(child.props.children, visit);
    }
    visit(AutoSafeReadinessCard({
      ...props(),
    }));
    return null;
  }
  return {
    act,
    render: () => act(async () => root.render(createElement(Capture))),
    find: predicate => elements.find(predicate)?.props,
  };
}

test('timezone round trips, beginner consent and concurrent revocation', async t => {
  let latest = { ...policy, evidence_generation: 7, auth_revision: 27, schedule_interval_h: 9 };
  let adminUnlocked = true;
  let policyLoaded = true;
  const saves = [];
  let refreshes = 0;
  // Execute the page's actual PUT handler with a simulated 409 response.
  const page = fs.readFileSync('src/pages/StudioPage.tsx', 'utf8');
  const handler = page.slice(page.indexOf('const handleSaveAutoPolicy ='), page.indexOf('const handleStartRun ='));
  const scope = {
    adminUnlocked, policyLoaded, policy: latest,
    beginPolicyRequest: { current: dataModule.policyRequestSequence() },
    setSavingPolicy() {}, notify() {},
    async apiFetch(path, request) {
      saves.push(JSON.parse(request.body));
      throw Object.assign(new Error('revoked'), { status: 409 });
    },
    async loadAutoSafe() {
      refreshes++;
      latest = { ...latest, auth_revision: 28, evidence_tier_confirmed: false };
      await render();
    },
  };
  const js = require('esbuild').transformSync(handler, { loader: 'ts' }).code;
  const onSave = new Function(...Object.keys(scope), js + 'return handleSaveAutoPolicy;')(...Object.values(scope));
  const { act, render, find } = mountPolicyCard(t, () => ({
    policy: latest, readiness, adminUnlocked, policyLoaded, onSave,
  }));
  const zone = () => find(e => e.props.id === 'autosafe-timezone');
  const custom = () => find(e => e.props['aria-label'] === '自定义 IANA 时区');
  const check = () => find(e => e.props.type === 'checkbox');
  const save = () => find(e => e.props.children === '保存证据等级与调度策略');
  const click = button => act(async () => button.onClick());
  const presets = ['Asia/Shanghai', 'Asia/Hong_Kong', 'Asia/Tokyo', 'Asia/Singapore', 'UTC'];
  for (const timezone of [undefined, '', ...presets, 'Europe/London', ' invalid ']) {
    latest = { ...latest, timezone };
    if (timezone === undefined) delete latest.timezone;
    await render();
    const other = timezone && !presets.includes(timezone);
    assert.equal(zone().value, other ? '__custom__' : timezone || '');
    assert.equal(custom()?.value, other ? timezone : undefined);
  }
  adminUnlocked = false;
  await render();
  assert.equal(save().disabled, true);
  adminUnlocked = true;
  policyLoaded = false;
  await render();
  assert.equal(save().disabled, true);
  policyLoaded = true;
  await render();
  await act(async () => check().onChange({ target: { checked: true } }));
  assert.equal(check().checked, true);
  await click(find(e => e.props.children === '一键填入新手推荐（仅填表，不自动保存）'));
  assert.equal(zone().value, 'Asia/Shanghai');
  assert.equal(check().checked, false);
  assert.equal(save().disabled, true);
  await click(save());
  assert.equal(saves.length, 0);
  await act(async () => check().onChange({ target: { checked: true } }));
  assert.equal(saves.length, 0);
  await click(save());
  assert.equal(refreshes, 1);
  assert.equal(saves.length, 1);
  assert.equal(saves[0].expected_auth_revision, 27);
  assert.equal(saves[0].confirm_builtin_reachability, true);
  assert.equal(saves[0].timezone, 'Asia/Shanghai');
  assert.equal(saves[0].schedule_interval_h, 6);
  assert.equal(check().checked, false);
});
