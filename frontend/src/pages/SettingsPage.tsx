import { useEffect, useState } from 'react';
import { Plus, RefreshCw, Save, Trash2 } from 'lucide-react';
import { apiFetch } from '../api/client';
import type { DetectCandidate } from '../components/SetupWizard';
import { StatusBadge } from '../components/StatusBadge';

interface SettingsData {
  auth_mode: 'password' | 'lan_open';
  password_configured: boolean;
  dae_api_url: string;
  dae_host_header: string;
  device_aliases: Record<string, string>;
  telemetry_enabled: boolean;
  infra_enabled: boolean;
}

export function SettingsPage({
  adminUnlocked,
  onAuthChanged,
}: {
  adminUnlocked: boolean;
  onAuthChanged: () => Promise<unknown>;
}) {
  const [settings, setSettings] = useState<SettingsData | null>(null);
  const [authMode, setAuthMode] = useState<'password' | 'lan_open'>('password');
  const [newPassword, setNewPassword] = useState('');
  const [apiUrl, setApiUrl] = useState('');
  const [hostHeader, setHostHeader] = useState('');
  const [aliasRows, setAliasRows] = useState<{ ip: string; name: string }[]>([]);
  const [candidates, setCandidates] = useState<DetectCandidate[]>([]);
  const [detecting, setDetecting] = useState(false);
  const [saving, setSaving] = useState(false);
  const [msg, setMsg] = useState<{ tone: 'good' | 'bad'; text: string } | null>(null);

  const load = async () => {
    if (!adminUnlocked) return;
    try {
      const s = await apiFetch<SettingsData>('/api/settings');
      setSettings(s);
      setAuthMode(s.auth_mode);
      setApiUrl(s.dae_api_url);
      setHostHeader(s.dae_host_header || '');
      setAliasRows(
        Object.entries(s.device_aliases || {})
          .sort(([a], [b]) => a.localeCompare(b))
          .map(([ip, name]) => ({ ip, name })),
      );
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    load();
  }, [adminUnlocked]);

  const detect = async () => {
    setDetecting(true);
    try {
      const r = await apiFetch<{ candidates: DetectCandidate[] }>('/api/setup/detect');
      setCandidates(r.candidates || []);
    } finally {
      setDetecting(false);
    }
  };

  const save = async () => {
    setSaving(true);
    setMsg(null);
    try {
      const aliases: Record<string, string> = {};
      for (const row of aliasRows) {
        if (row.ip.trim() && row.name.trim()) aliases[row.ip.trim()] = row.name.trim();
      }
      const body: Record<string, unknown> = {
        auth_mode: authMode,
        dae_api_url: apiUrl.trim(),
        dae_host_header: hostHeader.trim(),
        device_aliases: aliases,
      };
      if (newPassword.trim()) body.new_password = newPassword.trim();
      await apiFetch('/api/settings', { method: 'PUT', body: JSON.stringify(body) });
      setNewPassword('');
      setMsg({ tone: 'good', text: '设置已保存并立即生效' });
      await onAuthChanged();
      await load();
    } catch (err) {
      setMsg({ tone: 'bad', text: err instanceof Error ? err.message : '保存失败' });
    } finally {
      setSaving(false);
    }
  };

  if (!adminUnlocked) {
    return (
      <div className="card p-6 text-sm muted-text">
        当前处于只读模式。请先点击侧栏或顶部锁图标登录管理模式后修改设置。
      </div>
    );
  }

  return (
    <div className="space-y-5 max-w-4xl">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight">系统设置</h1>
          <p className="text-xs muted-text mt-0.5">全部保存至本地状态文件并即时生效，无需手动修改 config.yaml</p>
        </div>
        <button
          onClick={save}
          disabled={saving}
          className="inline-flex items-center gap-1.5 rounded-xl bg-teal-700 px-4 py-2 text-xs font-semibold text-white hover:bg-teal-800 disabled:opacity-50 cursor-pointer"
        >
          <Save className="h-3.5 w-3.5" />
          {saving ? '保存中…' : '保存设置'}
        </button>
      </div>

      {msg && (
        <div className={`rounded-xl border px-4 py-2.5 text-xs ${msg.tone === 'good' ? 'border-emerald-500/30 bg-emerald-500/12 text-emerald-700 dark:text-emerald-300' : 'border-rose-500/30 bg-rose-500/12 text-rose-700 dark:text-rose-300'}`}>
          {msg.text}
        </div>
      )}

      {/* Auth Mode */}
      <section className="card p-5 space-y-3">
        <h2 className="font-semibold text-sm">权限与登录方式</h2>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => setAuthMode('password')}
            className={`rounded-xl px-3.5 py-2 text-xs font-medium cursor-pointer ${authMode === 'password' ? 'bg-teal-700 text-white' : 'pill-surface muted-text'}`}
          >
            管理员密码保护（30 天 Cookie）
          </button>
          <button
            type="button"
            onClick={() => setAuthMode('lan_open')}
            className={`rounded-xl px-3.5 py-2 text-xs font-medium cursor-pointer ${authMode === 'lan_open' ? 'bg-teal-700 text-white' : 'pill-surface muted-text'}`}
          >
            局域网免密直用
          </button>
        </div>
        <input
          type="password"
          value={newPassword}
          onChange={(e) => setNewPassword(e.target.value)}
          placeholder={settings?.password_configured ? '留空不修改密码，或输入新密码（≥ 4 位）' : '设置管理员密码（≥ 4 位）'}
          className="w-full max-w-md rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-2 text-xs outline-none focus:border-[var(--accent)]"
        />
      </section>

      {/* DAE Endpoint */}
      <section className="card p-5 space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="font-semibold text-sm">DAE 控制面地址</h2>
          <button onClick={detect} className="inline-flex items-center gap-1 text-xs text-[var(--accent)] cursor-pointer">
            <RefreshCw className={`h-3 w-3 ${detecting ? 'animate-spin' : ''}`} />
            自动探测
          </button>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div>
            <label className="text-[11px] muted-text block mb-1">API URL</label>
            <input
              value={apiUrl}
              onChange={(e) => setApiUrl(e.target.value)}
              className="w-full rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-2 text-xs font-mono outline-none focus:border-[var(--accent)]"
            />
          </div>
          <div>
            <label className="text-[11px] muted-text block mb-1">Host 头覆盖（SSH 隧道常用 127.0.0.1:9527）</label>
            <input
              value={hostHeader}
              onChange={(e) => setHostHeader(e.target.value)}
              placeholder="直连本机可留空"
              className="w-full rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-2 text-xs font-mono outline-none focus:border-[var(--accent)]"
            />
          </div>
        </div>
        {candidates.length > 0 && (
          <div className="flex flex-wrap gap-2 pt-1">
            {candidates.map((c) => (
              <button
                key={`${c.api_url}|${c.host_header || ''}`}
                type="button"
                onClick={() => {
                  setApiUrl(c.api_url);
                  setHostHeader(c.host_header || '');
                }}
                className="inline-flex items-center gap-1.5 rounded-lg pill-surface px-2.5 py-1 text-xs cursor-pointer"
              >
                <span>{c.label}</span>
                <StatusBadge tone={c.reachable ? 'good' : 'neutral'}>{c.reachable ? `dae ${c.version || ''}` : '离线'}</StatusBadge>
              </button>
            ))}
          </div>
        )}
      </section>

      {/* Device Aliases */}
      <section className="card p-5 space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="font-semibold text-sm">家庭设备别名</h2>
          <button
            type="button"
            onClick={() => setAliasRows((rows) => [...rows, { ip: '', name: '' }])}
            className="inline-flex items-center gap-1 rounded-lg px-2.5 py-1 text-xs pill-surface cursor-pointer"
          >
            <Plus className="h-3.5 w-3.5" />
            新增设备
          </button>
        </div>
        <div className="space-y-2">
          {aliasRows.map((row, idx) => (
            <div key={idx} className="flex items-center gap-2">
              <input
                value={row.ip}
                onChange={(e) => setAliasRows((rows) => rows.map((r, i) => (i === idx ? { ...r, ip: e.target.value } : r)))}
                placeholder="设备 IP"
                className="w-40 sm:w-48 rounded-lg border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-1.5 text-xs font-mono outline-none"
              />
              <input
                value={row.name}
                onChange={(e) => setAliasRows((rows) => rows.map((r, i) => (i === idx ? { ...r, name: e.target.value } : r)))}
                placeholder="可读名称（如 客厅电视）"
                className="flex-1 rounded-lg border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-1.5 text-xs outline-none"
              />
              <button
                type="button"
                onClick={() => setAliasRows((rows) => rows.filter((_, i) => i !== idx))}
                className="rounded-lg p-1.5 muted-text hover:text-rose-600 cursor-pointer"
              >
                <Trash2 className="h-4 w-4" />
              </button>
            </div>
          ))}
          {aliasRows.length === 0 && <p className="text-xs muted-text">暂无自定义别名（仍会自动从路由器 DHCP 租约读取主机名）。</p>}
        </div>
      </section>
    </div>
  );
}
