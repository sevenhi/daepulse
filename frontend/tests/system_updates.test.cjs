const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { buildSync } = require('esbuild');
const { createElement } = require('react');
const { renderToStaticMarkup } = require('react-dom/server');

function loadTsModule(path, ext = '.ts') {
  const { outputFiles } = buildSync({
    entryPoints: ['src/' + path + ext],
    bundle: true,
    platform: 'node',
    packages: 'external',
    jsx: 'automatic',
    write: false,
  });
  const mod = {};
  new Function('module', 'require', outputFiles[0].text)(mod, require);
  return mod.exports;
}

function component(path, name) {
  const exports = loadTsModule(path, '.tsx');
  return (props) => renderToStaticMarkup(createElement(exports[name], props));
}

const updatesCard = component('components/SystemUpdatesCard', 'SystemUpdatesCard');
const layout = component('components/Layout', 'Layout');

function componentData(name, overrides = {}) {
  return {
    name,
    installed_version: name === 'daepulse' ? '0.2.5' : '2026.12.05',
    installed_version_status: 'installed',
    latest_version: '',
    latest_version_status: 'not_checked',
    status: 'not_checked',
    checksum_material_available: false,
    arch: 'arm64',
    os: 'linux',
    binary: { path: `/usr/bin/${name}`, exists: true, size_bytes: 8782008, modified_at: '2026-12-29T12:00:00Z' },
    backup: {
      directory: `/etc/daepulse/backups/${name}`,
      prefix: `${name}-`,
      exists: true,
      count: 2,
      latest_at: '2026-12-29T02:00:00Z',
      items: [
        { size_bytes: 1024, modified_at: '2026-12-29T02:00:00Z' },
        { size_bytes: 1024, modified_at: '2026-12-29T01:00:00Z' },
      ],
    },
    disk_free_bytes: 1024 * 1024 * 512,
    ...overrides,
  };
}

function updatesResponse(daepulseOverrides = {}, daeOverrides = {}) {
  return {
    latest_version: '',
    check_status: 'not_checked',
    checksum_material_available: false,
    rate_limited: false,
    cooldown_remaining_seconds: 0,
    daepulse: componentData('daepulse', daepulseOverrides),
    dae: componentData('dae', daeOverrides),
  };
}

test('system updates card renders two read-only rows and explicit check button', () => {
  const html = updatesCard({ data: updatesResponse(), onCheck: () => {} });
  assert.match(html, /系统与核心版本/);
  assert.match(html, /DaePulse 面板/);
  assert.match(html, /dae 核心引擎/);
  assert.match(html, /检查更新/);
  assert.match(html, /未检查/);
  assert.match(html, /0\.2\.5/);
  assert.match(html, /2026\.12\.05/);
  assert.match(html, /arm64 \/ linux/);
  assert.match(html, /\/usr\/bin\/daepulse/);
  assert.match(html, /512 MB/);
  assert.match(html, /2<\/span> 个 · 最新/);
  assert.match(html, /只读版本诊断/);
  assert.match(html, /后续受保护阶段/);
  assert.equal((html.match(/<button/g) || []).length, 1);
  assert.doesNotMatch(html, /下载安装|立即升级|一键回滚/);
});

test('system updates card renders every status label honestly', () => {
  const statuses = [
    ['up_to_date', '已是最新'],
    ['update_available', '发现新版本'],
    ['check_failed', '检查失败'],
    ['unknown', '未知'],
    ['not_checked', '未检查'],
  ];
  for (const [status, label] of statuses) {
    const html = updatesCard({
      data: updatesResponse(
        { status, latest_version: status === 'update_available' ? '0.2.6' : '', latest_version_status: status === 'not_checked' ? 'not_checked' : 'latest' },
        { status, latest_version: '', latest_version_status: 'not_checked' },
      ),
      onCheck: () => {},
    });
    assert.match(html, new RegExp(`data-testid="updates-daepulse-status">${label}<`));
  }
  const checked = updatesCard({
    data: updatesResponse(
      { status: 'unknown', latest_version: '0.2.6', latest_version_status: 'latest', checksum_material_available: false },
      { status: 'up_to_date', latest_version: '2026.12.05', latest_version_status: 'latest', checksum_material_available: true },
    ),
    onCheck: () => {},
  });
  assert.match(checked, /未知/);
  assert.match(checked, /缺失\/未知/);
  assert.match(checked, /校验材料/);
});

test('system updates card has no auto-fetch hook and check=1 is click-handler only', () => {
  const cardSrc = fs.readFileSync('src/components/SystemUpdatesCard.tsx', 'utf8');
  assert.doesNotMatch(cardSrc, /useEffect/);
  const coreSrc = fs.readFileSync('src/pages/CoreSettings.tsx', 'utf8');
  assert.equal((coreSrc.match(/\?check=1/g) || []).length, 1);
  const fnStart = coreSrc.indexOf('const checkUpdates');
  const checkCall = coreSrc.indexOf('/api/system/updates?check=1');
  assert.ok(fnStart > 0 && checkCall > fnStart, 'check=1 must live inside checkUpdates handler');
  assert.match(coreSrc, /apiFetch<SystemUpdatesResponse>\('\/api\/system\/updates'\)/);
});

test('delayed mount local response cannot overwrite newer manual check response', async () => {
  const { createRequestGate } = loadTsModule('components/updatesRequestGate');
  const gate = createRequestGate();
  let displayed = null;
  let error = '';
  async function runRequest(sequence, response, delayMs) {
    await new Promise((resolve) => setTimeout(resolve, delayMs));
    if (!gate.isCurrent(sequence)) return;
    displayed = response;
    error = '';
  }
  async function failRequest(sequence, message, delayMs) {
    await new Promise((resolve) => setTimeout(resolve, delayMs));
    if (!gate.isCurrent(sequence)) return;
    error = message;
  }
  const mountSequence = gate.next();
  const delayedMount = runRequest(mountSequence, { check_status: 'not_checked' }, 40);
  await new Promise((resolve) => setTimeout(resolve, 5));
  const manualSequence = gate.next();
  const manualCheck = runRequest(manualSequence, { check_status: 'update_available' }, 5);
  await Promise.all([delayedMount, manualCheck]);
  assert.equal(displayed.check_status, 'update_available');
  assert.equal(error, '');

  // A stale mount failure must not overwrite a newer successful manual result.
  const gate2 = createRequestGate();
  displayed = null;
  error = '';
  const staleMount = gate2.next();
  const staleFailure = failRequest(staleMount, 'stale mount error', 35);
  await new Promise((resolve) => setTimeout(resolve, 5));
  const freshManual = gate2.next();
  const freshSuccess = runRequest(freshManual, { check_status: 'up_to_date' }, 5);
  await Promise.all([staleFailure, freshSuccess]);
  assert.equal(displayed.check_status, 'up_to_date');
  assert.equal(error, '');

  const coreSrc = fs.readFileSync('src/pages/CoreSettings.tsx', 'utf8');
  assert.match(coreSrc, /createRequestGate/);
  assert.match(coreSrc, /updatesGate\.current\.next\(\)/);
  assert.ok((coreSrc.match(/updatesGate\.current\.isCurrent\(sequence\)/g) || []).length >= 4);
});

test('sidebar shows dynamic DaePulse version with dae tooltip, not dae as subtitle', () => {
  const base = {
    page: 'overview',
    onNavigate: () => {},
    themeMode: 'system',
    onCycleTheme: () => {},
    connected: true,
    streamState: 'open',
    admin: {
      canRead: true,
      unlocked: true,
      isLanOpen: false,
      passwordConfigured: true,
      tokenConfigured: false,
      login: async () => {},
      loginWithToken: async () => {},
      logout: async () => {},
    },
    children: 'protected-data',
  };
  const html = layout({ ...base, daepulseVersion: '0.2.5', daeVersion: '2026.12.05' });
  assert.match(html, />v0\.2\.5</);
  assert.match(html, /title="DaePulse v0\.2\.5 · dae 2026\.12\.05"/);
  assert.doesNotMatch(html, />dae 2026\.12\.05</);

  const fallback = layout({ ...base });
  assert.match(fallback, />unknown</);
  assert.match(fallback, /title="DaePulse unknown"/);

  // Abnormal/failed health payloads normalize to a clean "unknown" and never "vunknown".
  for (const badVersion of ['unknown', 'UNKNOWN', 'vunknown', '', '   ', undefined]) {
    const abnormal = layout({ ...base, daepulseVersion: badVersion, daeVersion: '2026.12.05' });
    assert.doesNotMatch(abnormal, /vunknown/i);
    assert.match(abnormal, />unknown</);
    assert.match(abnormal, /title="DaePulse unknown · dae 2026\.12\.05"/);
  }

  for (const file of ['src/components/Layout.tsx', 'src/pages/CoreSettings.tsx', 'src/components/SystemUpdatesCard.tsx']) {
    const source = fs.readFileSync(file, 'utf8');
    assert.doesNotMatch(source, /2026\.12\.05/, `${file} must not hardcode old dae date string`);
  }
});
