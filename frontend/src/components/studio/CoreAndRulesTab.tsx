import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Cpu,
  Database,
  Download,
  Gauge,
  HardDrive,
  RefreshCw,
  ShieldCheck,
  SlidersHorizontal,
} from 'lucide-react';
import { apiFetch, formatTime } from '../../api/client';
import { StatusBadge } from '../StatusBadge';
import type { GeoDataStatus, QualityCoreStatus, QualityPolicy, QualityStatus } from '../../types/api';

const WEEKDAYS = [
  { val: 1, label: '一' },
  { val: 2, label: '二' },
  { val: 3, label: '三' },
  { val: 4, label: '四' },
  { val: 5, label: '五' },
  { val: 6, label: '六' },
  { val: 0, label: '日' },
];

export function CoreAndRulesTab({
  adminUnlocked,
  status,
  core,
  policy,
  onReloadAll,
  onReloadPolicy,
  onNotify,
  onNavigateSubscriptions,
}: {
  adminUnlocked: boolean;
  status: QualityStatus | null;
  core: QualityCoreStatus | null;
  policy: QualityPolicy | null;
  onReloadAll: () => Promise<void>;
  onReloadPolicy: () => Promise<void>;
  onNotify: (tone: 'good' | 'bad', text: string) => void;
  onNavigateSubscriptions?: () => void;
}) {
  // Core setup / switch state
  const [selectedCoreType, setSelectedCoreType] = useState<'sing-box' | 'mihomo'>('sing-box');
  const [sourceMode, setSourceMode] = useState<'local' | 'download'>('download');
  const [localPath, setLocalPath] = useState('');
  const [mirror, setMirror] = useState('auto');
  const [customMirror, setCustomMirror] = useState('');
  const [proxyURL, setProxyURL] = useState('');
  const [subStoreURL, setSubStoreURL] = useState('');
  const [coreBusy, setCoreBusy] = useState(false);

  // Schedule & rules form state
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [saving, setSaving] = useState(false);
  const [editSubURL, setEditSubURL] = useState('');
  const [editMode, setEditMode] = useState<'weekly' | 'interval' | 'manual'>('weekly');
  const [editDays, setEditDays] = useState<number[]>([6]);
  const [editTime, setEditTime] = useState('03:00');
  const [editIntervalH, setEditIntervalH] = useState(168);
  const [editDSCP, setEditDSCP] = useState(4);
  const [editBatch, setEditBatch] = useState(20);
  const [editDelta, setEditDelta] = useState(15);
  const [editBlackout, setEditBlackout] = useState('19:30-23:30');
  const [editPinnedAI, setEditPinnedAI] = useState('');

  // GeoData state
  const [geoStatus, setGeoStatus] = useState<GeoDataStatus | null>(null);
  const [geoAuto, setGeoAuto] = useState(false);
  const [geoInterval, setGeoInterval] = useState(7);
  const [geoMirror, setGeoMirror] = useState('auto');
  const [geoUpdating, setGeoUpdating] = useState(false);
  const [geoSaving, setGeoSaving] = useState(false);

  const loadGeo = async () => {
    try {
      const g = await apiFetch<GeoDataStatus>('/api/studio/geodata');
      setGeoStatus(g);
      setGeoAuto(Boolean(g.config?.auto_update));
      setGeoInterval(g.config?.interval_days || 7);
      setGeoMirror(g.config?.mirror || 'auto');
    } catch {
      // ignore transient
    }
  };

  useEffect(() => {
    loadGeo();
  }, []);

  const handleGeoUpdate = async () => {
    if (!adminUnlocked) {
      onNotify('bad', '请先解锁管理模式');
      return;
    }
    setGeoUpdating(true);
    try {
      const st = await apiFetch<GeoDataStatus>('/api/studio/geodata/update', { method: 'POST' });
      setGeoStatus(st);
      onNotify('good', 'geoip.dat 与 geosite.dat 已通过 SHA-256 校验、验证并热重载');
    } catch (err) {
      onNotify('bad', err instanceof Error ? err.message : '规则库更新失败');
      await loadGeo();
    } finally {
      setGeoUpdating(false);
    }
  };

  const handleGeoSaveConfig = async () => {
    if (!adminUnlocked) {
      onNotify('bad', '请先解锁管理模式');
      return;
    }
    setGeoSaving(true);
    try {
      await apiFetch('/api/studio/geodata/config', {
        method: 'PUT',
        body: JSON.stringify({
          auto_update: geoAuto,
          interval_days: geoInterval,
          mirror: geoMirror,
          source: geoStatus?.config?.source || 'Loyalsoldier/v2ray-rules-dat',
        }),
      });
      onNotify('good', 'GeoData 自动更新设置已保存');
      await loadGeo();
    } catch (err) {
      onNotify('bad', err instanceof Error ? err.message : '保存失败');
    } finally {
      setGeoSaving(false);
    }
  };

  useEffect(() => {
    if (core?.detected_local?.length && !localPath) {
      const preferred = core.detected_local.find((d) => d.type === 'sing-box') || core.detected_local[0];
      setLocalPath(preferred.path);
      setSelectedCoreType(preferred.type === 'sing-box' ? 'sing-box' : 'mihomo');
      setSourceMode('local');
    }
  }, [core, localPath]);

  useEffect(() => {
    if (!policy) return;
    setEditMode(policy.schedule_mode);
    setEditDays(policy.schedule_weekdays?.length ? policy.schedule_weekdays : [6]);
    setEditTime(policy.schedule_time_hhmm || '03:00');
    setEditIntervalH(policy.schedule_interval_h || 168);
    setEditDSCP(policy.bypass_dscp);
    setEditBatch(policy.batch_size);
    setEditDelta(policy.min_score_delta);
    setEditBlackout((policy.blackout_windows || []).join(','));
    setEditPinnedAI((policy.pinned_ai_nodes || []).join(', '));
  }, [policy]);

  const toggleDay = (d: number) => {
    setEditDays((prev) => (prev.includes(d) ? (prev.length > 1 ? prev.filter((x) => x !== d) : prev) : [...prev, d]));
  };

  const handleEnable = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!adminUnlocked) {
      onNotify('bad', '请先解锁管理模式');
      return;
    }
    if (!subStoreURL.trim() && !status?.substore_configured && (status?.subscription_count ?? 0) === 0) {
      onNotify('bad', '请先在「订阅管理」添加订阅源，或在下方填写 Sub-Store 链接');
      return;
    }
    setCoreBusy(true);
    try {
      const chosenMirror = mirror === 'custom' ? customMirror.trim() : mirror;
      if (sourceMode === 'local') {
        await apiFetch('/api/quality/core/install', {
          method: 'POST',
          body: JSON.stringify({
            mode: 'local',
            core_type: selectedCoreType,
            local_path: localPath.trim(),
            substore_url: subStoreURL.trim(),
            enable_quality: true,
          }),
        });
        onNotify('good', `已验证并启用本机 ${selectedCoreType} 内核`);
      } else {
        await apiFetch('/api/quality/core/install', {
          method: 'POST',
          body: JSON.stringify({
            mode: 'download',
            core_type: selectedCoreType,
            mirror: chosenMirror,
            proxy_url: proxyURL.trim(),
            substore_url: subStoreURL.trim(),
            enable_quality: true,
          }),
        });
        onNotify('good', `已开始下载并校验官方 ${selectedCoreType} 内核，请稍候...`);
      }
      await onReloadAll();
      await onReloadPolicy();
    } catch (err) {
      onNotify('bad', err instanceof Error ? err.message : '启用失败');
    } finally {
      setCoreBusy(false);
    }
  };

  const handleSwitchCore = async (coreType: 'sing-box' | 'mihomo', path?: string) => {
    if (!adminUnlocked) {
      onNotify('bad', '请先解锁管理模式');
      return;
    }
    setCoreBusy(true);
    try {
      await apiFetch('/api/quality/core/switch', {
        method: 'POST',
        body: JSON.stringify({ core_type: coreType, path: path || '' }),
      });
      onNotify('good', `已切换评测内核为 ${coreType}`);
      await onReloadAll();
    } catch (err) {
      onNotify('bad', err instanceof Error ? err.message : '切换失败');
    } finally {
      setCoreBusy(false);
    }
  };

  const handleDownloadCore = async (coreType: 'sing-box' | 'mihomo') => {
    if (!adminUnlocked) {
      onNotify('bad', '请先解锁管理模式');
      return;
    }
    setCoreBusy(true);
    try {
      await apiFetch('/api/quality/core/install', {
        method: 'POST',
        body: JSON.stringify({
          mode: 'download',
          core_type: coreType,
          mirror: mirror === 'custom' ? customMirror.trim() : mirror,
          proxy_url: proxyURL.trim(),
          enable_quality: true,
        }),
      });
      onNotify('good', `已开始下载并校验 ${coreType} 内核，请稍候...`);
      await onReloadAll();
    } catch (err) {
      onNotify('bad', err instanceof Error ? err.message : '下载失败');
    } finally {
      setCoreBusy(false);
    }
  };

  const handleDisableQuality = async () => {
    if (!adminUnlocked) {
      onNotify('bad', '请先解锁管理模式');
      return;
    }
    if (!window.confirm('确定停用深度评测吗？将停止定时任务（历史评分与订阅库会保留）。')) return;
    try {
      await apiFetch('/api/quality/disable', { method: 'POST' });
      onNotify('good', '已停用深度评测，随时可重新启用');
      await onReloadAll();
    } catch (err) {
      onNotify('bad', err instanceof Error ? err.message : '停用失败');
    }
  };

  const handleSaveRules = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!adminUnlocked) {
      onNotify('bad', '请先解锁管理模式');
      return;
    }
    setSaving(true);
    try {
      const body: Record<string, unknown> = {
        schedule_mode: editMode,
        schedule_weekdays: editDays,
        schedule_time_hhmm: editTime,
        schedule_interval_h: editIntervalH,
        bypass_dscp: editDSCP,
        batch_size: editBatch,
        min_score_delta: editDelta,
        blackout_windows: editBlackout.split(',').map((s) => s.trim()).filter(Boolean),
        pinned_ai_nodes: editPinnedAI.split(',').map((s) => s.trim()).filter(Boolean),
      };
      if (editSubURL.trim()) body.substore_url = editSubURL.trim();
      await apiFetch('/api/quality/policy', {
        method: 'PUT',
        body: JSON.stringify(body),
      });
      setEditSubURL('');
      onNotify('good', '定时评测与决策规则已保存');
      await onReloadAll();
      await onReloadPolicy();
    } catch (err) {
      onNotify('bad', err instanceof Error ? err.message : '保存失败');
    } finally {
      setSaving(false);
    }
  };

  const res = core?.resources;
  const hasLocal = (core?.detected_local?.length || 0) > 0;
  const coreEnabled = Boolean(status?.enabled && status?.core_ready);

  return (
    <div className="space-y-5">
      {/* Card 1: Core Management / First-time Setup */}
      <div className="card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold flex items-center gap-2">
              <Cpu className="h-4 w-4 text-[var(--accent)]" />
              <span>评测内核管理与一键切换</span>
            </h2>
            <p className="text-xs muted-text mt-0.5">
              历史评分、规则与订阅库与内核解耦，切换 sing-box / mihomo 无损保留。
            </p>
          </div>
          {coreEnabled && (
            <button
              type="button"
              onClick={handleDisableQuality}
              disabled={!adminUnlocked || status?.running}
              className="rounded-xl border border-rose-500/40 bg-rose-500/10 hover:bg-rose-500/20 disabled:opacity-45 text-rose-600 dark:text-rose-300 px-3 py-1.5 text-xs font-medium cursor-pointer"
            >
              停用评测内核
            </button>
          )}
        </div>

        {/* Host resource summary */}
        {res && (
          <div className="grid sm:grid-cols-2 gap-3">
            <div className="rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] px-3.5 py-2.5 flex items-center gap-3">
              <HardDrive className={`h-4 w-4 ${res.disk_ok ? 'text-emerald-500' : 'text-amber-500'}`} />
              <div className="text-xs">
                <div className="font-semibold">可用磁盘：{res.free_disk_mb >= 0 ? `${res.free_disk_mb} MB` : '未知'}</div>
                <div className="muted-text">{res.disk_ok ? '满足要求（≥ 150 MB）' : '空间偏紧，不建议本机安装'}</div>
              </div>
            </div>
            <div className="rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] px-3.5 py-2.5 flex items-center gap-3">
              <Gauge className={`h-4 w-4 ${res.mem_ok ? 'text-emerald-500' : 'text-amber-500'}`} />
              <div className="text-xs">
                <div className="font-semibold">可用内存：{res.avail_mem_mb >= 0 ? `${res.avail_mem_mb} MB` : '未知'}</div>
                <div className="muted-text">{res.mem_ok ? `架构 ${res.os}/${res.arch}，可流畅运行` : '内存偏紧，建议在旁路主机运行'}</div>
              </div>
            </div>
          </div>
        )}

        {/* Active install progress / error */}
        {core?.installing && (
          <div className="rounded-xl border border-teal-500/40 bg-teal-500/10 p-3.5 space-y-1.5">
            <div className="flex items-center justify-between text-xs font-medium text-teal-700 dark:text-teal-200">
              <span>{core.install_stage || '正在下载并校验内核...'}</span>
              <span>{core.install_percent}%</span>
            </div>
            <div className="h-1.5 w-full rounded-full bg-teal-900/20 overflow-hidden">
              <div className="h-full bg-teal-500 transition-all" style={{ width: `${core.install_percent}%` }} />
            </div>
          </div>
        )}

        {core?.install_error && !core.installing && (
          <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-600 dark:text-rose-300 flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            <span>上次安装未完成：{core.install_error}</span>
          </div>
        )}

        {coreEnabled ? (
          <div className="space-y-3">
            <div className="grid sm:grid-cols-2 gap-3 text-xs">
              {(['sing-box', 'mihomo'] as const).map((ct) => {
                const isActive = core?.core_type === ct && core?.installed;
                const detected = core?.detected_local?.find((d) => d.type === ct);
                return (
                  <div
                    key={ct}
                    className={`rounded-xl p-3.5 space-y-1.5 ${
                      isActive
                        ? 'border-2 border-teal-500/70 bg-teal-500/5'
                        : 'border border-[var(--border)] bg-[var(--surface-muted)]'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-sm">{ct}</span>
                      {isActive ? (
                        <StatusBadge tone="good">当前使用</StatusBadge>
                      ) : detected ? (
                        <StatusBadge tone="accent">已检测到本地</StatusBadge>
                      ) : (
                        <StatusBadge tone="neutral">未安装</StatusBadge>
                      )}
                    </div>
                    <div className="muted-text truncate">
                      {isActive
                        ? core?.core_version || ct
                        : detected
                        ? detected.version
                        : ct === 'sing-box'
                        ? '推荐：兼容 Xray v26 REALITY 与 AnyTLS (v1.14.11)'
                        : 'ClashMeta 原生兼容 (v1.19.36)'}
                    </div>
                    {(isActive || detected) && (
                      <div className="font-mono text-[11px] muted-text truncate">
                        路径：{isActive ? core?.core_path : detected?.path}
                      </div>
                    )}
                    {!isActive && adminUnlocked && (
                      <div className="pt-1 flex gap-2">
                        {detected ? (
                          <button
                            type="button"
                            disabled={coreBusy || status?.running || core?.installing}
                            onClick={() => handleSwitchCore(ct, detected.path)}
                            className="rounded-lg bg-teal-700 hover:bg-teal-800 disabled:opacity-50 text-white px-3 py-1 font-medium cursor-pointer"
                          >
                            一键切换至 {ct}
                          </button>
                        ) : (
                          <button
                            type="button"
                            disabled={coreBusy || status?.running || core?.installing}
                            onClick={() => handleDownloadCore(ct)}
                            className="rounded-lg bg-teal-700 hover:bg-teal-800 disabled:opacity-50 text-white px-3 py-1 font-medium cursor-pointer"
                          >
                            下载并启用 {ct}
                          </button>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
            <div className="grid sm:grid-cols-2 gap-2.5 text-xs">
              <select
                className="rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-2"
                value={mirror}
                onChange={(e) => setMirror(e.target.value)}
              >
                {(core?.mirrors || []).map((m) => (
                  <option key={m.id} value={m.prefix}>
                    下载源：{m.label}
                  </option>
                ))}
                <option value="custom">自定义 GitHub 加速前缀...</option>
              </select>
              {mirror === 'custom' ? (
                <input
                  className="rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-2"
                  placeholder="https://your-mirror.example.com/"
                  value={customMirror}
                  onChange={(e) => setCustomMirror(e.target.value)}
                />
              ) : (
                <input
                  className="rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-2"
                  placeholder="可选：下载代理（如 http://127.0.0.1:7890）"
                  value={proxyURL}
                  onChange={(e) => setProxyURL(e.target.value)}
                />
              )}
            </div>
          </div>
        ) : (
          <form onSubmit={handleEnable} className="space-y-4">
            <div>
              <label className="text-xs font-semibold muted-text">1. 选择评测内核</label>
              <div className="grid sm:grid-cols-2 gap-3 mt-2">
                <button
                  type="button"
                  onClick={() => setSelectedCoreType('sing-box')}
                  className={`text-left rounded-xl px-4 py-3 transition cursor-pointer ${
                    selectedCoreType === 'sing-box'
                      ? 'border-2 border-teal-500/80 bg-teal-500/8'
                      : 'border border-[var(--border)] hover:bg-[var(--surface-muted)]'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-sm">sing-box v1.14.11</span>
                    <StatusBadge tone="good">推荐</StatusBadge>
                  </div>
                  <div className="text-xs muted-text mt-1">原生兼容 Xray v26 REALITY、AnyTLS、SS/VLESS/Trojan/HY2/TUIC。</div>
                </button>
                <button
                  type="button"
                  onClick={() => setSelectedCoreType('mihomo')}
                  className={`text-left rounded-xl px-4 py-3 transition cursor-pointer ${
                    selectedCoreType === 'mihomo'
                      ? 'border-2 border-teal-500/80 bg-teal-500/8'
                      : 'border border-[var(--border)] hover:bg-[var(--surface-muted)]'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-sm">mihomo v1.19.36</span>
                    <StatusBadge tone="neutral">兼容</StatusBadge>
                  </div>
                  <div className="text-xs muted-text mt-1">兼容 ClashMeta；注意对 Xray v26+ REALITY 可能不兼容。</div>
                </button>
              </div>
            </div>

            <div>
              <label className="text-xs font-semibold muted-text">2. 内核获取方式</label>
              <div className="grid sm:grid-cols-2 gap-2.5 mt-2">
                <button
                  type="button"
                  onClick={() => setSourceMode('local')}
                  className={`text-left rounded-xl border px-3.5 py-2.5 text-xs transition cursor-pointer ${
                    sourceMode === 'local' ? 'border-teal-500 bg-teal-500/10 font-medium' : 'border-[var(--border)]'
                  }`}
                >
                  <div className="flex items-center gap-1.5">
                    <CheckCircle2 className="h-3.5 w-3.5 text-teal-500" />
                    <span>复用本机已有内核</span>
                  </div>
                  <div className="muted-text mt-0.5">{hasLocal ? '已检测到本地可用文件，免下载' : '手动填写本地二进制路径'}</div>
                </button>
                <button
                  type="button"
                  onClick={() => setSourceMode('download')}
                  className={`text-left rounded-xl border px-3.5 py-2.5 text-xs transition cursor-pointer ${
                    sourceMode === 'download' ? 'border-teal-500 bg-teal-500/10 font-medium' : 'border-[var(--border)]'
                  }`}
                >
                  <div className="flex items-center gap-1.5">
                    <Download className="h-3.5 w-3.5 text-teal-500" />
                    <span>自动加速下载</span>
                  </div>
                  <div className="muted-text mt-0.5">支持 GitHub 加速与官方 SHA-256 校验</div>
                </button>
              </div>

              {sourceMode === 'local' ? (
                <div className="mt-2.5 space-y-2">
                  {core?.detected_local?.map((dc) => (
                    <button
                      key={dc.path}
                      type="button"
                      onClick={() => {
                        setLocalPath(dc.path);
                        setSelectedCoreType(dc.type === 'sing-box' ? 'sing-box' : 'mihomo');
                      }}
                      className={`w-full text-left rounded-lg border px-3 py-2 text-xs flex items-center justify-between cursor-pointer ${
                        localPath === dc.path ? 'border-teal-500 bg-teal-500/5' : 'border-[var(--border)]'
                      }`}
                    >
                      <span className="font-mono truncate">
                        [{dc.type}] {dc.path}
                      </span>
                      <StatusBadge tone={dc.matches_catalog ? 'good' : 'warn'}>
                        {dc.matches_catalog ? '官方指纹匹配' : '可执行'}
                      </StatusBadge>
                    </button>
                  ))}
                  <input
                    className="w-full rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-2 text-xs font-mono"
                    placeholder={`/path/to/${selectedCoreType}`}
                    value={localPath}
                    onChange={(e) => setLocalPath(e.target.value)}
                  />
                </div>
              ) : (
                <div className="mt-2.5 grid sm:grid-cols-2 gap-2.5 text-xs">
                  <select
                    className="rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-2"
                    value={mirror}
                    onChange={(e) => setMirror(e.target.value)}
                  >
                    {(core?.mirrors || []).map((m) => (
                      <option key={m.id} value={m.prefix}>
                        {m.label}
                      </option>
                    ))}
                    <option value="custom">自定义 GitHub 加速前缀...</option>
                  </select>
                  {mirror === 'custom' ? (
                    <input
                      className="rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-2"
                      placeholder="https://your-mirror.example.com/"
                      value={customMirror}
                      onChange={(e) => setCustomMirror(e.target.value)}
                    />
                  ) : (
                    <input
                      className="rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-2"
                      placeholder="可选：下载代理（留空直连/加速）"
                      value={proxyURL}
                      onChange={(e) => setProxyURL(e.target.value)}
                    />
                  )}
                </div>
              )}
            </div>

            {(status?.subscription_count ?? 0) === 0 && (
              <div>
                <label className="text-xs font-semibold muted-text">3. 节点订阅源</label>
                <div className="mt-1.5 space-y-2">
                  {onNavigateSubscriptions && (
                    <div className="rounded-xl border border-teal-500/35 bg-teal-500/8 px-3.5 py-2 flex flex-wrap items-center justify-between gap-2 text-xs">
                      <span>推荐先在「订阅管理」统一添加机场/自建节点，全站共享。</span>
                      <button
                        type="button"
                        onClick={onNavigateSubscriptions}
                        className="rounded-lg bg-teal-700 hover:bg-teal-800 text-white px-2.5 py-1 font-medium cursor-pointer"
                      >
                        前往订阅管理
                      </button>
                    </div>
                  )}
                  <input
                    className="w-full rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-2 text-xs"
                    placeholder="或临时填写 Sub-Store 链接（可选）"
                    value={subStoreURL}
                    onChange={(e) => setSubStoreURL(e.target.value)}
                  />
                </div>
              </div>
            )}

            <button
              type="submit"
              disabled={coreBusy || core?.installing || !adminUnlocked}
              className="w-full rounded-xl bg-teal-700 hover:bg-teal-800 disabled:opacity-50 text-white font-semibold py-2.5 text-xs transition flex items-center justify-center gap-2 cursor-pointer"
            >
              <ShieldCheck className="h-4 w-4" />
              {core?.installing ? '正在安装并校验内核...' : coreBusy ? '正在启用...' : '一键启用评测内核'}
            </button>
          </form>
        )}
      </div>

      {/* Card 2: Schedule & Decision Rules */}
      <form onSubmit={handleSaveRules} className="card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold flex items-center gap-2">
              <SlidersHorizontal className="h-4 w-4 text-[var(--accent)]" />
              <span>定时评测与决策规则</span>
            </h2>
            <p className="text-xs muted-text mt-0.5">
              控制何时执行节点评测以及自动托管模式下的评分防抖与保护边界（手动/自动切换位于页面顶部）。
            </p>
          </div>
          {!adminUnlocked && <StatusBadge tone="warn">需解锁管理模式</StatusBadge>}
        </div>

        {/* Subscription source status */}
        {(status?.subscription_count ?? 0) > 0 && (
          <div className="rounded-xl border border-emerald-500/35 bg-emerald-500/8 px-3.5 py-2.5 text-xs text-emerald-700 dark:text-emerald-300 flex flex-wrap items-center justify-between gap-2">
            <span>
              已自动关联「订阅管理」中的 <strong>{status?.subscription_count}</strong> 个启用订阅源
            </span>
            {onNavigateSubscriptions && (
              <button
                type="button"
                onClick={onNavigateSubscriptions}
                className="underline font-medium cursor-pointer"
              >
                管理订阅
              </button>
            )}
          </div>
        )}

        <div className="grid sm:grid-cols-2 gap-4 text-xs">
          <div>
            <label className="muted-text">定时执行方式</label>
            <select
              className="mt-1 w-full rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-2 text-xs"
              value={editMode}
              onChange={(e) => setEditMode(e.target.value as 'weekly' | 'interval' | 'manual')}
            >
              <option value="weekly">按星期定时（推荐）</option>
              <option value="interval">按间隔小时</option>
              <option value="manual">仅手动触发</option>
            </select>
          </div>
          <div>
            <label className="muted-text">Sub-Store 备用链接（留空不变）</label>
            <input
              className="mt-1 w-full rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-2 text-xs"
              placeholder={
                policy?.substore_configured
                  ? '已配置（如需更换请输入新链接）'
                  : 'http://192.0.2.20:3001/download/collection/proxy?target=ClashMeta'
              }
              value={editSubURL}
              onChange={(e) => setEditSubURL(e.target.value)}
            />
          </div>
        </div>

        {editMode === 'weekly' && (
          <div className="flex flex-wrap items-center gap-3">
            <div className="flex items-center gap-1.5">
              {WEEKDAYS.map((w) => (
                <button
                  key={w.val}
                  type="button"
                  onClick={() => toggleDay(w.val)}
                  className={`h-8 w-8 rounded-lg text-xs font-semibold border transition cursor-pointer ${
                    editDays.includes(w.val)
                      ? 'bg-teal-700 text-white border-teal-700'
                      : 'border-[var(--border)] hover:bg-[var(--surface-muted)]'
                  }`}
                >
                  {w.label}
                </button>
              ))}
            </div>
            <input
              type="time"
              value={editTime}
              onChange={(e) => setEditTime(e.target.value)}
              className="rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-1.5 text-xs"
            />
          </div>
        )}

        {editMode === 'interval' && (
          <div className="flex items-center gap-2 text-xs">
            <span>每隔</span>
            <input
              type="number"
              min={1}
              max={720}
              value={editIntervalH}
              onChange={(e) => setEditIntervalH(Number(e.target.value) || 168)}
              className="w-24 rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-1.5 text-xs"
            />
            <span>小时自动执行一次评测</span>
          </div>
        )}

        <button
          type="button"
          onClick={() => setShowAdvanced((v) => !v)}
          className="text-xs muted-text hover:text-[var(--text)] flex items-center gap-1 cursor-pointer"
        >
          {showAdvanced ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
          高级决策规则（滞回阈值 / 避让窗口 / 置顶节点 / DSCP / 并发）
        </button>

        {showAdvanced && (
          <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-3 pt-1 text-xs">
            <div>
              <label className="muted-text">直连 DSCP</label>
              <input
                type="number"
                min={0}
                max={63}
                value={editDSCP}
                onChange={(e) => setEditDSCP(Number(e.target.value))}
                className="mt-1 w-full rounded-lg border border-[var(--border)] bg-[var(--surface-muted)] px-2.5 py-1.5"
              />
            </div>
            <div>
              <label className="muted-text">每批并发节点数</label>
              <input
                type="number"
                min={1}
                max={100}
                value={editBatch}
                onChange={(e) => setEditBatch(Number(e.target.value))}
                className="mt-1 w-full rounded-lg border border-[var(--border)] bg-[var(--surface-muted)] px-2.5 py-1.5"
              />
            </div>
            <div>
              <label className="muted-text">滞回分差阈值</label>
              <input
                type="number"
                min={1}
                max={50}
                value={editDelta}
                onChange={(e) => setEditDelta(Number(e.target.value))}
                className="mt-1 w-full rounded-lg border border-[var(--border)] bg-[var(--surface-muted)] px-2.5 py-1.5"
              />
            </div>
            <div>
              <label className="muted-text">晚高峰避让窗口</label>
              <input
                value={editBlackout}
                onChange={(e) => setEditBlackout(e.target.value)}
                className="mt-1 w-full rounded-lg border border-[var(--border)] bg-[var(--surface-muted)] px-2.5 py-1.5"
              />
            </div>
            <div className="sm:col-span-2 lg:col-span-4">
              <label className="muted-text">固定置顶 AI 节点（英文逗号分隔，自动更新时始终保留）</label>
              <input
                value={editPinnedAI}
                onChange={(e) => setEditPinnedAI(e.target.value)}
                placeholder="例如：My_SelfHost_01"
                className="mt-1 w-full rounded-lg border border-[var(--border)] bg-[var(--surface-muted)] px-2.5 py-1.5 font-mono"
              />
            </div>
          </div>
        )}

        <div className="flex justify-end">
          <button
            type="submit"
            disabled={saving || !adminUnlocked}
            className="rounded-xl bg-teal-700 hover:bg-teal-800 disabled:opacity-50 text-white px-4 py-2 text-xs font-semibold cursor-pointer"
          >
            {saving ? '保存中...' : '保存规则'}
          </button>
        </div>
      </form>

      {/* Card 3: GeoData (geoip.dat / geosite.dat) */}
      <div className="card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold flex items-center gap-2">
              <Database className="h-4 w-4 text-[var(--accent)]" />
              <span>GeoData 规则库（geoip.dat / geosite.dat）</span>
            </h2>
            <p className="text-xs muted-text mt-0.5">
              同步社区规则库（Loyalsoldier/v2ray-rules-dat），强制 SHA-256 校验、备份与 dae validate 验证，失败自动回滚。
            </p>
          </div>
          <button
            type="button"
            disabled={!adminUnlocked || geoUpdating || !geoStatus?.can_update}
            onClick={handleGeoUpdate}
            className="inline-flex items-center gap-1.5 rounded-xl bg-teal-700 hover:bg-teal-800 disabled:opacity-45 text-white px-3.5 py-2 text-xs font-semibold cursor-pointer"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${geoUpdating ? 'animate-spin' : ''}`} />
            {geoUpdating ? '下载校验并热重载中…' : '立即更新规则库'}
          </button>
        </div>

        {geoStatus?.detail && (
          <div className="rounded-xl border border-amber-500/35 bg-amber-500/8 px-3.5 py-2 text-xs text-amber-800 dark:text-amber-200">
            {geoStatus.detail}
          </div>
        )}

        <div className="grid sm:grid-cols-2 gap-3 text-xs">
          {(geoStatus?.files || []).map((f) => (
            <div key={f.name} className="rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] p-3.5 space-y-1">
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold font-mono text-sm">{f.name}</span>
                <StatusBadge tone={f.exists ? 'good' : 'warn'}>
                  {f.exists ? `${(f.size_bytes / (1024 * 1024)).toFixed(2)} MB` : '未找到'}
                </StatusBadge>
              </div>
              <div className="font-mono text-[11px] muted-text truncate">
                目标路径：{f.real_path || f.path}
              </div>
              {f.exists && (
                <div className="muted-text text-[11px]">
                  更新时间：{f.mod_time ? formatTime(f.mod_time, true) : '—'}
                  {f.sha12 ? ` · SHA ${f.sha12}` : ''}
                </div>
              )}
            </div>
          ))}
        </div>

        <div className="grid sm:grid-cols-3 gap-3 text-xs pt-2 border-t border-[var(--border)]">
          <label className="flex items-center gap-2 cursor-pointer">
            <input type="checkbox" checked={geoAuto} onChange={(e) => setGeoAuto(e.target.checked)} />
            <span>开启定期自动更新</span>
          </label>
          <div className="flex items-center gap-2">
            <span className="muted-text shrink-0">间隔（天）</span>
            <input
              type="number"
              min={1}
              max={90}
              value={geoInterval}
              onChange={(e) => setGeoInterval(Number(e.target.value) || 7)}
              className="w-20 rounded-lg border border-[var(--border)] bg-[var(--surface-muted)] px-2.5 py-1.5"
            />
          </div>
          <div className="flex items-center gap-2">
            <select
              value={geoMirror}
              onChange={(e) => setGeoMirror(e.target.value)}
              className="flex-1 rounded-lg border border-[var(--border)] bg-[var(--surface-muted)] px-2.5 py-1.5"
            >
              <option value="auto">自动优选加速源</option>
              <option value="gh-proxy">gh-proxy.com</option>
              <option value="ghfast">ghfast.top</option>
              <option value="direct">GitHub 官方直连</option>
            </select>
            <button
              type="button"
              disabled={!adminUnlocked || geoSaving}
              onClick={handleGeoSaveConfig}
              className="rounded-lg pill-surface hover:border-[var(--accent)] disabled:opacity-45 px-3 py-1.5 font-medium cursor-pointer shrink-0"
            >
              {geoSaving ? '保存中' : '保存'}
            </button>
          </div>
        </div>

        {(geoStatus?.config?.last_updated || geoStatus?.config?.last_error) && (
          <div className="text-[11px] muted-text flex flex-wrap gap-3">
            {geoStatus.config.last_updated && <span>上次由 DaePulse 更新：{formatTime(geoStatus.config.last_updated, true)}</span>}
            {geoStatus.config.last_error && <span className="text-rose-600 dark:text-rose-400">上次失败：{geoStatus.config.last_error}</span>}
          </div>
        )}
      </div>
    </div>
  );
}
