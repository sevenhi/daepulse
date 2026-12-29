import { useCallback, useEffect, useState } from 'react';
import { Plus, RefreshCw, Save, ShieldCheck, Trash2 } from 'lucide-react';
import { apiFetch, formatTime } from '../api/client';
import type { DetectCandidate } from '../components/SetupWizard';
import { StatusBadge } from '../components/StatusBadge';
import type { AuditEntry } from '../types/api';

import {lazy} from 'react'
const CoreSettings=lazy(()=>import('./CoreSettings'))
type SettingsTab = 'general' | 'audit'|'core';

interface SettingsData {
  auth_mode: 'password' | 'lan_open';
  password_configured: boolean;
  dae_api_url: string;
  dae_host_header: string;
  device_aliases: Record<string, string>;
  telemetry_enabled: boolean;
}

export function SettingsPage({
  adminUnlocked,
  onAuthChanged,initialCore,onSubscriptions,
  theme,
  setTheme,
}: {
  adminUnlocked: boolean;
  theme: 'system' | 'light' | 'dark';
  setTheme: (value: 'system' | 'light' | 'dark') => void;
  initialCore?:boolean;onSubscriptions:()=>void;
  onAuthChanged: () => Promise<unknown>;
}) {
  const [tab, setTab] = useState<SettingsTab>(initialCore?'core':'general');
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

  // Audit & capabilities state (readable in both read-only and admin modes)
  const [audit, setAudit] = useState<AuditEntry[]>([]);
  const [caps, setCaps] = useState<Record<string, { available?: boolean }> | null>(null);
  const [auditLoading, setAuditLoading] = useState(false);

  const loadSettings = useCallback(async () => {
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
  }, [adminUnlocked]);

  const loadAudit = useCallback(async () => {
    setAuditLoading(true);
    try {
      const [a, c] = await Promise.all([
        apiFetch<{ entries: AuditEntry[] }>('/api/audit?limit=50'),
        apiFetch<{ capabilities: { resources?: Record<string, { available?: boolean }> } | null }>('/api/capabilities'),
      ]);
      setAudit(a.entries || []);
      setCaps(c.capabilities?.resources || null);
    } catch {
      // ignore transient errors
    } finally {
      setAuditLoading(false);
    }
  }, []);

  useEffect(() => {
    loadSettings();
  }, [loadSettings]);

  useEffect(() => {
    if (tab === 'audit' && adminUnlocked) {
      loadAudit();
    }
  }, [tab, loadAudit, adminUnlocked]);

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
      await loadSettings();
    } catch (err) {
      setMsg({ tone: 'bad', text: err instanceof Error ? err.message : '保存失败' });
    } finally {
      setSaving(false);
    }
  };

  const capList = caps ? Object.entries(caps).sort(([a], [b]) => a.localeCompare(b)) : [];

  return (
    <div className="space-y-5 max-w-4xl">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight">系统设置</h1>
          <p className="text-xs muted-text mt-0.5">
            {!adminUnlocked ? '观察者模式 · 外观偏好仅保存在当前浏览器' : tab==='core'?'评测内核、调度与规则库维护':tab === 'general'
              ? '全部保存至本地状态文件并即时生效，无需手动修改 config.yaml'
              : '管理操作审计记录与当前 DAE 控制面 API 能力矩阵'}
          </p>
        </div>
        {tab === 'general' && adminUnlocked && (
          <button
            type="button"
            onClick={save}
            disabled={saving}
            className="inline-flex items-center gap-1.5 rounded-xl bg-teal-700 px-4 py-2 text-xs font-semibold text-white hover:bg-teal-800 disabled:opacity-50 cursor-pointer"
          >
            <Save className="h-3.5 w-3.5" />
            {saving ? '保存中…' : '保存设置'}
          </button>
        )}
        {tab === 'audit' && (
          <button
            type="button"
            onClick={loadAudit}
            disabled={auditLoading}
            className="inline-flex items-center gap-1.5 rounded-xl px-3.5 py-2 text-xs font-medium pill-surface hover:border-[var(--accent)] disabled:opacity-50 cursor-pointer"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${auditLoading ? 'animate-spin' : ''}`} />
            刷新记录
          </button>
        )}
      </div>

      <section className="card p-5 flex flex-wrap items-center justify-between gap-3">
        <h2>外观</h2>
        <div className="segmented-track" role="group" aria-label="外观">
          {([['system','跟随系统'],['light','浅色'],['dark','深色']] as const).map(([id, label]) => (
            <button key={id} aria-pressed={theme === id} className={`segmented-item cursor-pointer ${theme === id ? 'segmented-item-active' : ''}`} onClick={() => setTheme(id)}>{label}</button>
          ))}
        </div>
      </section>
      {/* Apple-style Segmented Control */}
      {adminUnlocked && <div className="segmented-track" role="tablist" aria-label="设置分类">
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'general'}
          onClick={() => setTab('general')}
          className={`segmented-item cursor-pointer ${tab === 'general' ? 'segmented-item-active' : ''}`}
        >
          常规设置
        </button>
        <button role="tab" aria-selected={tab==='core'} onClick={()=>setTab('core')} className={`segmented-item ${tab==='core'?'segmented-item-active':''}`}>内核与规则库</button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'audit'}
          disabled={!adminUnlocked}
          onClick={() => setTab('audit')}
          className={`segmented-item cursor-pointer ${tab === 'audit' ? 'segmented-item-active' : ''}`}
        >
          审计日志
        </button>
      </div>}

      {tab==='core'&&adminUnlocked?<CoreSettings onSubscriptions={onSubscriptions}/>:tab === 'general' || !adminUnlocked ? (
        !adminUnlocked ? (
          <div className="card p-6 text-sm muted-text">
            观察者可以更改本机外观。请退出并以管理员身份登录后修改网络设置或查看审计日志。
          </div>
        ) : (
          <div className="space-y-4">
            {msg && (
              <div
                className={`rounded-xl border px-4 py-2.5 text-xs ${
                  msg.tone === 'good'
                    ? 'border-emerald-500/30 bg-emerald-500/12 text-emerald-700 dark:text-emerald-300'
                    : 'border-rose-500/30 bg-rose-500/12 text-rose-700 dark:text-rose-300'
                }`}
              >
                {msg.text}
              </div>
            )}

            {/* Auth Mode */}
            <section className="card p-5 space-y-3">
              <h2 className="font-semibold text-sm">权限与登录方式</h2>
              <div className="segmented-track">
                <button
                  type="button"
                  onClick={() => setAuthMode('password')}
                  className={`segmented-item cursor-pointer ${authMode === 'password' ? 'segmented-item-active' : ''}`}
                >
                  管理员密码保护（30 天 Cookie）
                </button>
                <button
                  type="button"
                  onClick={() => setAuthMode('lan_open')}
                  className={`segmented-item cursor-pointer ${authMode === 'lan_open' ? 'segmented-item-active' : ''}`}
                >
                  局域网免密直用
                </button>
              </div>
              <input
                type="password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                placeholder={settings?.password_configured ? '留空不修改密码，或输入新密码（≥ 4 位）' : '设置管理员密码（≥ 4 位）'}
                className="w-full max-w-md rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-2 text-xs"
              />
            </section>

            {/* DAE Endpoint */}
            <section className="card p-5 space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="font-semibold text-sm">DAE 控制面地址</h2>
                <button
                  type="button"
                  onClick={detect}
                  className="inline-flex items-center gap-1 text-xs font-medium text-[var(--accent)] hover:opacity-80 cursor-pointer"
                >
                  <RefreshCw className={`h-3 w-3 ${detecting ? 'animate-spin' : ''}`} />
                  自动探测
                </button>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="text-xs muted-text block mb-1">API URL</label>
                  <input
                    value={apiUrl}
                    onChange={(e) => setApiUrl(e.target.value)}
                    className="w-full rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-2 text-xs font-mono"
                  />
                </div>
                <div>
                  <label className="text-xs muted-text block mb-1">Host 头覆盖（SSH 隧道常用 127.0.0.1:9527）</label>
                  <input
                    value={hostHeader}
                    onChange={(e) => setHostHeader(e.target.value)}
                    placeholder="直连本机可留空"
                    className="w-full rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-2 text-xs font-mono"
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
                      className="inline-flex items-center gap-1.5 rounded-lg pill-surface px-2.5 py-1.5 text-xs cursor-pointer"
                    >
                      <span>{c.label}</span>
                      <StatusBadge tone={c.reachable ? 'good' : 'neutral'}>
                        {c.reachable ? `dae ${c.version || ''}` : '离线'}
                      </StatusBadge>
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
                  className="inline-flex items-center gap-1 rounded-lg px-2.5 py-1.5 text-xs pill-surface cursor-pointer"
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
                      onChange={(e) =>
                        setAliasRows((rows) => rows.map((r, i) => (i === idx ? { ...r, ip: e.target.value } : r)))
                      }
                      placeholder="设备 IP"
                      className="w-40 sm:w-48 rounded-lg border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-1.5 text-xs font-mono"
                    />
                    <input
                      value={row.name}
                      onChange={(e) =>
                        setAliasRows((rows) => rows.map((r, i) => (i === idx ? { ...r, name: e.target.value } : r)))
                      }
                      placeholder="可读名称（如 客厅电视）"
                      className="flex-1 rounded-lg border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-1.5 text-xs"
                    />
                    <button
                      type="button"
                      onClick={() => setAliasRows((rows) => rows.filter((_, i) => i !== idx))}
                      aria-label="删除设备别名"
                      className="rounded-lg p-2 muted-text hover:text-rose-600 hover:bg-rose-500/10 cursor-pointer"
                    >
                      <Trash2 className="h-4 w-4" />
                    </button>
                  </div>
                ))}
                {aliasRows.length === 0 && (
                  <p className="text-xs muted-text">暂无自定义别名（仍会自动从路由器 DHCP 租约读取主机名）。</p>
                )}
              </div>
            </section>
          </div>
        )
      ) : (
        <div className="space-y-4">
          {/* Audit Log */}
          <section className="card p-4 sm:p-5 overflow-x-auto">
            <div className="flex items-center gap-2 font-semibold text-sm mb-3">
              <ShieldCheck className="h-4 w-4 text-[var(--accent)]" />
              <span>操作审计日志</span>
              <span className="text-xs font-normal muted-text">（最近 {audit.length} 条）</span>
            </div>
            {audit.length === 0 ? (
              <p className="text-xs muted-text py-2">暂无管理操作记录</p>
            ) : (
              <table className="w-full text-left text-xs min-w-[600px]">
                <thead>
                  <tr className="border-b border-[var(--border)] muted-text">
                    <th className="py-2 pr-2 font-medium">时间</th>
                    <th className="py-2 px-2 font-medium">动作</th>
                    <th className="py-2 px-2 font-medium">目标</th>
                    <th className="py-2 px-2 font-medium">来源</th>
                    <th className="py-2 pl-2 font-medium text-right">结果</th>
                  </tr>
                </thead>
                <tbody>
                  {audit.map((a) => (
                    <tr key={a.id} className="border-b border-[var(--border)] last:border-0">
                      <td className="py-2.5 pr-2 whitespace-nowrap muted-text">{formatTime(a.at, true)}</td>
                      <td className="py-2.5 px-2 font-mono">{a.action}</td>
                      <td className="py-2.5 px-2 truncate max-w-[260px]">{a.target}</td>
                      <td className="py-2.5 px-2 muted-text">{a.client_ip || '—'}</td>
                      <td className="py-2.5 pl-2 text-right">
                        <StatusBadge tone={a.status === 'ok' ? 'good' : a.status === 'started' ? 'accent' : 'bad'}>
                          {a.status}
                        </StatusBadge>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>

          {/* DAE API Capabilities Matrix */}
          <section className="card p-4 sm:p-5 space-y-3">
            <h2 className="font-semibold text-sm">DAE Native API 能力矩阵</h2>
            {capList.length === 0 ? (
              <p className="text-xs muted-text">暂未获取到能力矩阵（请确认 DAE 控制面在线）。</p>
            ) : (
              <div className="flex flex-wrap gap-2">
                {capList.map(([name, info]) => {
                  const avail = Boolean(info?.available);
                  return (
                    <StatusBadge key={name} tone={avail ? 'good' : 'neutral'}>
                      {name}
                      <span className="opacity-70">· {avail ? '可用' : '不可用'}</span>
                    </StatusBadge>
                  );
                })}
              </div>
            )}
          </section>
        </div>
      )}
    </div>
  );
}
