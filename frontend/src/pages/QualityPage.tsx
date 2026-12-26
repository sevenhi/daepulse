import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  Download,
  Gauge,
  HardDrive,
  Play,
  RefreshCw,
  Search,
  ShieldCheck,
  Sparkles,
  Square,
} from 'lucide-react';
import { apiFetch, formatTime, latencyTone } from '../api/client';
import { StatusBadge } from '../components/StatusBadge';
import type {
  NodeScore,
  QualityCoreStatus,
  QualityPolicy,
  QualityStatus,
} from '../types/api';

const WEEKDAYS = [
  { val: 1, label: '一' },
  { val: 2, label: '二' },
  { val: 3, label: '三' },
  { val: 4, label: '四' },
  { val: 5, label: '五' },
  { val: 6, label: '六' },
  { val: 0, label: '日' },
];

const GROUP_TABS = [
  { id: '', label: '全部节点' },
  { id: 'ai_service', label: 'AI 优选' },
  { id: 'proxy', label: '日常代理' },
  { id: 'streaming', label: '流媒体' },
  { id: 'download', label: '下载带宽' },
];

export function QualityPage({
  adminUnlocked,
  onNavigateSubscriptions,
  onNavigateStudio,
}: {
  adminUnlocked: boolean;
  onNavigateSubscriptions?: () => void;
  onNavigateStudio?: () => void;
}) {
  const [status, setStatus] = useState<QualityStatus | null>(null);
  const [core, setCore] = useState<QualityCoreStatus | null>(null);
  const [scores, setScores] = useState<NodeScore[]>([]);
  const [policy, setPolicy] = useState<QualityPolicy | null>(null);
  const [toast, setToast] = useState<{ tone: 'good' | 'bad'; text: string } | null>(null);

  // Setup wizard form
  const [selectedCoreType, setSelectedCoreType] = useState<'sing-box' | 'mihomo'>('sing-box');
  const [sourceMode, setSourceMode] = useState<'local' | 'download'>('download');
  const [localPath, setLocalPath] = useState('');
  const [mirror, setMirror] = useState('auto');
  const [customMirror, setCustomMirror] = useState('');
  const [proxyURL, setProxyURL] = useState('');
  const [subStoreURL, setSubStoreURL] = useState('');
  const [enabling, setEnabling] = useState(false);

  // Schedule & settings form
  const [showSettings, setShowSettings] = useState(false);
  const [showCorePanel, setShowCorePanel] = useState(false);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [saving, setSaving] = useState(false);
  const [editSubURL, setEditSubURL] = useState('');
  const [editMode, setEditMode] = useState<'weekly' | 'interval' | 'manual'>('weekly');
  const [editDays, setEditDays] = useState<number[]>([6]);
  const [editTime, setEditTime] = useState('03:00');
  const [editIntervalH, setEditIntervalH] = useState(168);
  const [editPublish, setEditPublish] = useState<'auto_safe' | 'assisted' | 'manual'>('assisted');
  const [editDSCP, setEditDSCP] = useState(4);
  const [editBatch, setEditBatch] = useState(20);
  const [editDelta, setEditDelta] = useState(15);
  const [editBlackout, setEditBlackout] = useState('19:30-23:30');

  // Table filter
  const [groupTab, setGroupTab] = useState('');
  const [query, setQuery] = useState('');
  const [aliveOnly, setAliveOnly] = useState(false);
  const [liveOnly, setLiveOnly] = useState(false);

  const notify = (tone: 'good' | 'bad', text: string) => {
    setToast({ tone, text });
    window.setTimeout(() => setToast(null), 4500);
  };

  const loadAll = useCallback(async () => {
    try {
      const [st, cs] = await Promise.all([
        apiFetch<QualityStatus>('/api/quality/status'),
        apiFetch<QualityCoreStatus>('/api/quality/core/status'),
      ]);
      setStatus(st);
      setCore(cs);
      if (cs.detected_local?.length && !localPath) {
        const preferred = cs.detected_local.find((d) => d.type === 'sing-box') || cs.detected_local[0];
        setLocalPath(preferred.path);
        setSelectedCoreType((preferred.type === 'sing-box' ? 'sing-box' : 'mihomo'));
        setSourceMode('local');
      }
      if (st.enabled) {
        const sc = await apiFetch<{ total: number; nodes: NodeScore[] }>(
          `/api/quality/scores?group=${encodeURIComponent(groupTab)}&q=${encodeURIComponent(query)}&alive_only=${aliveOnly ? '1' : '0'}&live_only=${liveOnly ? '1' : '0'}`,
        );
        setScores(sc.nodes || []);
      }
    } catch {
      // ignore transient poll errors
    }
  }, [groupTab, query, aliveOnly, liveOnly, localPath]);

  const loadPolicy = useCallback(async () => {
    if (!adminUnlocked) return;
    try {
      const p = await apiFetch<QualityPolicy>('/api/quality/policy');
      setPolicy(p);
      setEditMode(p.schedule_mode);
      setEditDays(p.schedule_weekdays?.length ? p.schedule_weekdays : [6]);
      setEditTime(p.schedule_time_hhmm || '03:00');
      setEditIntervalH(p.schedule_interval_h || 168);
      setEditPublish(p.publish_mode || 'assisted');
      setEditDSCP(p.bypass_dscp);
      setEditBatch(p.batch_size);
      setEditDelta(p.min_score_delta);
      setEditBlackout((p.blackout_windows || []).join(','));
    } catch {
      // ignore if locked
    }
  }, [adminUnlocked]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  useEffect(() => {
    if (showSettings && adminUnlocked) {
      loadPolicy();
    }
  }, [showSettings, adminUnlocked, loadPolicy]);

  // Poll rapidly while installing core or running quality evaluation
  useEffect(() => {
    if (!status?.running && !core?.installing) return;
    const t = window.setInterval(loadAll, 2000);
    return () => window.clearInterval(t);
  }, [status?.running, core?.installing, loadAll]);

  const handleEnable = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!adminUnlocked) {
      notify('bad', '请先在左下角解锁管理模式');
      return;
    }
    if (!subStoreURL.trim() && !status?.substore_configured && (status?.subscription_count ?? 0) === 0) {
      notify('bad', '请先在「订阅管理」中添加订阅源，或在下方填写 Sub-Store 链接');
      return;
    }
    setEnabling(true);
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
        notify('good', `已验证并启用本机 ${selectedCoreType} 评测内核！`);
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
        notify('good', `已开始下载并校验官方 ${selectedCoreType} 评测内核，请稍候...`);
      }
      await loadAll();
    } catch (err) {
      notify('bad', err instanceof Error ? err.message : '启用失败');
    } finally {
      setEnabling(false);
    }
  };

  const handleStartRun = async () => {
    if (!adminUnlocked) {
      notify('bad', '请先解锁管理模式');
      return;
    }
    if (status?.in_blackout_now && !window.confirm('当前处于晚高峰避让窗口，立即评测可能占用带宽，是否继续？')) {
      return;
    }
    try {
      await apiFetch('/api/quality/runs', { method: 'POST' });
      notify('good', '已启动全量节点评测');
      await loadAll();
    } catch (err) {
      notify('bad', err instanceof Error ? err.message : '启动失败');
    }
  };

  const handleSwitchCore = async (coreType: 'sing-box' | 'mihomo', path?: string) => {
    if (!adminUnlocked) {
      notify('bad', '请先解锁管理模式');
      return;
    }
    setEnabling(true);
    try {
      await apiFetch('/api/quality/core/switch', {
        method: 'POST',
        body: JSON.stringify({ core_type: coreType, path: path || '' }),
      });
      notify('good', `已切换评测内核为 ${coreType}`);
      await loadAll();
    } catch (err) {
      notify('bad', err instanceof Error ? err.message : '切换失败');
    } finally {
      setEnabling(false);
    }
  };

  const handleDownloadCore = async (coreType: 'sing-box' | 'mihomo') => {
    if (!adminUnlocked) {
      notify('bad', '请先解锁管理模式');
      return;
    }
    setEnabling(true);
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
      notify('good', `已开始下载并校验 ${coreType} 内核，请稍候...`);
      await loadAll();
    } catch (err) {
      notify('bad', err instanceof Error ? err.message : '下载失败');
    } finally {
      setEnabling(false);
    }
  };

  const handleDisableQuality = async () => {
    if (!adminUnlocked) {
      notify('bad', '请先解锁管理模式');
      return;
    }
    if (!window.confirm('确定停用深度评测吗？将停止定时任务并回到轻量模式（历史评分与订阅库会保留）。')) return;
    try {
      await apiFetch('/api/quality/disable', { method: 'POST' });
      setShowCorePanel(false);
      notify('good', '已停用深度评测，随时可重新启用');
      await loadAll();
    } catch (err) {
      notify('bad', err instanceof Error ? err.message : '停用失败');
    }
  };

  const handleCancelRun = async () => {
    if (!status?.current_run) return;
    try {
      await apiFetch(`/api/quality/runs/${status.current_run.id}/cancel`, { method: 'POST' });
      notify('good', '已发送停止指令');
      await loadAll();
    } catch (err) {
      notify('bad', err instanceof Error ? err.message : '停止失败');
    }
  };

  const handleSavePolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!adminUnlocked) {
      notify('bad', '请先解锁管理模式');
      return;
    }
    setSaving(true);
    try {
      const body: Record<string, unknown> = {
        schedule_mode: editMode,
        schedule_weekdays: editDays,
        schedule_time_hhmm: editTime,
        schedule_interval_h: editIntervalH,
        publish_mode: editPublish,
        bypass_dscp: editDSCP,
        batch_size: editBatch,
        min_score_delta: editDelta,
        blackout_windows: editBlackout.split(',').map((s) => s.trim()).filter(Boolean),
      };
      if (editSubURL.trim()) body.substore_url = editSubURL.trim();
      await apiFetch('/api/quality/policy', {
        method: 'PUT',
        body: JSON.stringify(body),
      });
      setEditSubURL('');
      notify('good', '定时与评测策略已保存');
      await loadAll();
      await loadPolicy();
    } catch (err) {
      notify('bad', err instanceof Error ? err.message : '保存失败');
    } finally {
      setSaving(false);
    }
  };

  const scheduleSummary = useMemo(() => {
    if (!status) return '—';
    if (status.schedule_mode === 'manual') return '仅手动触发';
    if (status.schedule_mode === 'interval') return `每 ${status.schedule_interval_h} 小时一次`;
    const names = (status.schedule_weekdays || []).map((d) => '周' + (WEEKDAYS.find((w) => w.val === d)?.label || d)).join('、');
    return `每${names || '周六'} ${status.schedule_time_hhmm}`;
  }, [status]);

  const toggleDay = (d: number) => {
    setEditDays((prev) => (prev.includes(d) ? (prev.length > 1 ? prev.filter((x) => x !== d) : prev) : [...prev, d]));
  };

  // --- Beginner 1-click setup wizard when not enabled or core not ready ---
  if (status && (!status.enabled || !status.core_ready)) {
    const res = core?.resources;
    const hasLocal = (core?.detected_local?.length || 0) > 0;
    return (
      <div className="max-w-3xl mx-auto space-y-5">
        {toast && (
          <div className={`rounded-xl px-4 py-3 text-sm border ${toast.tone === 'good' ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-600 dark:text-emerald-300' : 'border-rose-500/40 bg-rose-500/10 text-rose-600 dark:text-rose-300'}`}>
            {toast.text}
          </div>
        )}

        <div className="card p-6 space-y-5">
          <div className="flex items-start gap-4">
            <div className="h-12 w-12 shrink-0 rounded-2xl bg-gradient-to-br from-teal-500 to-teal-800 flex items-center justify-center text-white shadow-sm">
              <Sparkles className="h-6 w-6" />
            </div>
            <div>
              <h1 className="text-xl font-bold tracking-tight">智能节点评测（按需启用）</h1>
              <p className="text-sm muted-text mt-1">
                默认不占用系统空间和流量。启用后将自动筛选低延迟、不封地区的优质节点，每周六凌晨 3:00 定时运行，无需手动维护。
              </p>
            </div>
          </div>

          {/* Environment health badges */}
          {res && (
            <div className="grid sm:grid-cols-2 gap-3">
              <div className="rounded-xl border border-[var(--border)] bg-[var(--surface-2)] px-4 py-3 flex items-center gap-3">
                <HardDrive className={`h-5 w-5 ${res.disk_ok ? 'text-emerald-500' : 'text-amber-500'}`} />
                <div className="text-xs">
                  <div className="font-semibold">可用磁盘：{res.free_disk_mb >= 0 ? `${res.free_disk_mb} MB` : '未知'}</div>
                  <div className="muted-text">{res.disk_ok ? '满足安装要求（≥ 150 MB）' : '空间偏紧，不建议本机安装'}</div>
                </div>
              </div>
              <div className="rounded-xl border border-[var(--border)] bg-[var(--surface-2)] px-4 py-3 flex items-center gap-3">
                <Gauge className={`h-5 w-5 ${res.mem_ok ? 'text-emerald-500' : 'text-amber-500'}`} />
                <div className="text-xs">
                  <div className="font-semibold">可用内存：{res.avail_mem_mb >= 0 ? `${res.avail_mem_mb} MB` : '未知'}</div>
                  <div className="muted-text">{res.mem_ok ? `架构 ${res.os}/${res.arch}，可流畅运行` : '内存偏紧，建议在旁路主机运行'}</div>
                </div>
              </div>
            </div>
          )}

          {core?.installing && (
            <div className="rounded-xl border border-teal-500/40 bg-teal-500/10 p-4 space-y-2">
              <div className="flex items-center justify-between text-sm font-medium text-teal-700 dark:text-teal-200">
                <span>{core.install_stage || '正在准备内核...'}</span>
                <span>{core.install_percent}%</span>
              </div>
              <div className="h-2 w-full rounded-full bg-teal-900/20 overflow-hidden">
                <div className="h-full bg-teal-500 transition-all" style={{ width: `${core.install_percent}%` }} />
              </div>
            </div>
          )}

          {core?.install_error && !core.installing && (
            <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-sm text-rose-600 dark:text-rose-300 flex items-center gap-2">
              <AlertTriangle className="h-4 w-4 shrink-0" />
              <span>上次安装未完成：{core.install_error}</span>
            </div>
          )}

          <form onSubmit={handleEnable} className="space-y-4">
            {/* Core selection */}
            <div>
              <label className="text-xs font-semibold uppercase tracking-wider muted-text">1. 选择评测内核</label>
              <div className="grid sm:grid-cols-2 gap-3 mt-2">
                <button
                  type="button"
                  onClick={() => setSelectedCoreType('sing-box')}
                  className={`text-left rounded-xl px-4 py-3 transition cursor-pointer ${
                    selectedCoreType === 'sing-box'
                      ? 'border-2 border-teal-500/80 bg-teal-500/8'
                      : 'border border-[var(--border)] hover:bg-[var(--surface-2)]'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-sm">sing-box v1.14.11</span>
                    <StatusBadge tone="good">推荐</StatusBadge>
                  </div>
                  <div className="text-xs muted-text mt-1">原生兼容 Xray v26 REALITY、AnyTLS、SS/VLESS/Trojan/HY2/TUIC，强制 SHA-256 校验。</div>
                </button>
                <button
                  type="button"
                  onClick={() => setSelectedCoreType('mihomo')}
                  className={`text-left rounded-xl px-4 py-3 transition cursor-pointer ${
                    selectedCoreType === 'mihomo'
                      ? 'border-2 border-teal-500/80 bg-teal-500/8'
                      : 'border border-[var(--border)] hover:bg-[var(--surface-2)]'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-sm">mihomo v1.19.36</span>
                    <StatusBadge tone="neutral">兼容</StatusBadge>
                  </div>
                  <div className="text-xs muted-text mt-1">兼容 Sub-Store ClashMeta；注意对 Xray v26+ REALITY 节点可能不兼容。</div>
                </button>
              </div>
            </div>

            {/* Acquisition mode */}
            <div>
              <label className="text-xs font-semibold uppercase tracking-wider muted-text">2. 内核获取方式</label>
              <div className="grid sm:grid-cols-2 gap-2.5 mt-2">
                <button
                  type="button"
                  onClick={() => setSourceMode('local')}
                  className={`text-left rounded-xl border px-3.5 py-2.5 text-sm transition ${sourceMode === 'local' ? 'border-teal-500 bg-teal-500/10 font-medium' : 'border-[var(--border)] hover:bg-[var(--surface-2)]'}`}
                >
                  <div className="flex items-center gap-2">
                    <CheckCircle2 className="h-4 w-4 text-teal-500" />
                    <span>复用本机已有内核</span>
                  </div>
                  <div className="text-xs muted-text mt-0.5">{hasLocal ? '已检测到本地可用文件，免下载' : '手动填写本地二进制路径'}</div>
                </button>
                <button
                  type="button"
                  onClick={() => setSourceMode('download')}
                  className={`text-left rounded-xl border px-3.5 py-2.5 text-sm transition ${sourceMode === 'download' ? 'border-teal-500 bg-teal-500/10 font-medium' : 'border-[var(--border)] hover:bg-[var(--surface-2)]'}`}
                >
                  <div className="flex items-center gap-2">
                    <Download className="h-4 w-4 text-teal-500" />
                    <span>自动加速下载</span>
                  </div>
                  <div className="text-xs muted-text mt-0.5">支持 GitHub 加速与官方 SHA-256 校验</div>
                </button>
              </div>

              {sourceMode === 'local' ? (
                <div className="mt-3 space-y-2">
                  {core?.detected_local?.map((dc) => (
                    <button
                      key={dc.path}
                      type="button"
                      onClick={() => {
                        setLocalPath(dc.path);
                        setSelectedCoreType(dc.type === 'sing-box' ? 'sing-box' : 'mihomo');
                      }}
                      className={`w-full text-left rounded-lg border px-3 py-2 text-xs flex items-center justify-between ${localPath === dc.path ? 'border-teal-500 bg-teal-500/5' : 'border-[var(--border)]'}`}
                    >
                      <span className="font-mono truncate">[{dc.type}] {dc.path}</span>
                      <StatusBadge tone={dc.matches_catalog ? 'good' : 'warn'}>
                        {dc.matches_catalog ? '官方指纹匹配' : '可执行'}
                      </StatusBadge>
                    </button>
                  ))}
                  <input
                    className="w-full rounded-xl border border-[var(--border)] bg-[var(--surface-2)] px-3.5 py-2 text-sm font-mono"
                    placeholder={`/path/to/${selectedCoreType}`}
                    value={localPath}
                    onChange={(e) => setLocalPath(e.target.value)}
                  />
                </div>
              ) : (
                <div className="mt-3 space-y-2.5">
                  <select
                    className="w-full rounded-xl border border-[var(--border)] bg-[var(--surface-2)] px-3.5 py-2 text-sm"
                    value={mirror}
                    onChange={(e) => setMirror(e.target.value)}
                  >
                    {(core?.mirrors || []).map((m) => (
                      <option key={m.id} value={m.prefix}>{m.label}</option>
                    ))}
                    <option value="custom">自定义 GitHub 加速前缀...</option>
                  </select>
                  {mirror === 'custom' && (
                    <input
                      className="w-full rounded-xl border border-[var(--border)] bg-[var(--surface-2)] px-3.5 py-2 text-sm"
                      placeholder="https://your-mirror.example.com/"
                      value={customMirror}
                      onChange={(e) => setCustomMirror(e.target.value)}
                    />
                  )}
                  <input
                    className="w-full rounded-xl border border-[var(--border)] bg-[var(--surface-2)] px-3.5 py-2 text-sm"
                    placeholder="可选：下载代理（如 http://127.0.0.1:7890，留空直连/走加速）"
                    value={proxyURL}
                    onChange={(e) => setProxyURL(e.target.value)}
                  />
                </div>
              )}
            </div>

            {/* Unified Subscription Source */}
            <div>
              <label className="text-xs font-semibold uppercase tracking-wider muted-text">3. 节点订阅源（自动复用「订阅管理」）</label>
              {(status?.subscription_count ?? 0) > 0 ? (
                <div className="mt-2 rounded-xl border border-emerald-500/35 bg-emerald-500/10 px-3.5 py-2.5 text-xs text-emerald-700 dark:text-emerald-300 flex flex-wrap items-center justify-between gap-2">
                  <span>
                    已自动复用「订阅管理」中的 <strong>{status?.subscription_count}</strong> 个已启用订阅源，无需重复填写。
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
              ) : (
                <div className="mt-2 space-y-2">
                  {onNavigateSubscriptions && (
                    <div className="rounded-xl border border-teal-500/35 bg-teal-500/8 px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs">
                      <span>推荐先在「订阅管理」统一添加机场/Sub-Store/自建节点，全站自动共享。</span>
                      <button
                        type="button"
                        onClick={onNavigateSubscriptions}
                        className="rounded-lg bg-teal-700 hover:bg-teal-800 text-white px-3 py-1 font-medium cursor-pointer"
                      >
                        前往「订阅管理」添加
                      </button>
                    </div>
                  )}
                  <input
                    className="w-full rounded-xl border border-[var(--border)] bg-[var(--surface-2)] px-3.5 py-2 text-sm"
                    placeholder="或临时填写 Sub-Store 链接（可选，兼容旧版 ClashMeta 格式）"
                    value={subStoreURL}
                    onChange={(e) => setSubStoreURL(e.target.value)}
                  />
                </div>
              )}
              <div className="text-xs muted-text mt-1">
                默认计划：<strong>每周六 03:00</strong> 自动评测并避开 19:30–23:30 晚高峰。启用后可在界面随时修改时间或立即运行。
              </div>
            </div>

            <button
              type="submit"
              disabled={enabling || core?.installing}
              className="w-full rounded-xl bg-teal-600 hover:bg-teal-700 disabled:opacity-50 text-white font-semibold py-2.5 text-sm transition flex items-center justify-center gap-2"
            >
              <ShieldCheck className="h-4 w-4" />
              {core?.installing ? '正在安装并校验内核...' : enabling ? '正在启用...' : '一键启用智能节点评测'}
            </button>
          </form>
        </div>
      </div>
    );
  }

  // --- Enabled Dashboard ---
  return (
    <div className="space-y-5">
      {toast && (
        <div className={`rounded-xl px-4 py-3 text-sm border ${toast.tone === 'good' ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-600 dark:text-emerald-300' : 'border-rose-500/40 bg-rose-500/10 text-rose-600 dark:text-rose-300'}`}>
          {toast.text}
        </div>
      )}

      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight flex items-center gap-2">
            <span>智能节点评测</span>
            <button
              type="button"
              onClick={() => setShowCorePanel((v) => !v)}
              title="点击管理、切换或停用评测内核"
              className="cursor-pointer hover:opacity-85 transition"
            >
              <StatusBadge tone="good">{status?.core_type || 'mihomo'} ▾</StatusBadge>
            </button>
          </h1>
          <p className="text-xs muted-text mt-1 flex items-center gap-1.5">
            <Clock className="h-3.5 w-3.5" />
            <span>计划：{scheduleSummary}</span>
            {status?.next_run_at && <span>· 下次：{formatTime(status.next_run_at, true)}</span>}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => setShowSettings((v) => !v)}
            className="rounded-xl border border-[var(--border)] bg-[var(--surface)] px-3 py-2 text-xs font-medium hover:bg-[var(--surface-2)] flex items-center gap-1.5"
          >
            {showSettings ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
            定时与设置
          </button>
          {status?.running ? (
            <button
              onClick={handleCancelRun}
              className="rounded-xl bg-rose-600 hover:bg-rose-700 text-white px-3.5 py-2 text-xs font-semibold flex items-center gap-1.5"
            >
              <Square className="h-3.5 w-3.5" />
              停止评测
            </button>
          ) : (
            <button
              onClick={handleStartRun}
              className="rounded-xl bg-teal-600 hover:bg-teal-700 text-white px-3.5 py-2 text-xs font-semibold flex items-center gap-1.5"
            >
              <Play className="h-3.5 w-3.5" />
              立即评测
            </button>
          )}
          <button
            onClick={loadAll}
            className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-2 hover:bg-[var(--surface-2)]"
            title="刷新"
          >
            <RefreshCw className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>

      {/* KPI Row */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="card p-4">
          <div className="text-xs muted-text">已评节点</div>
          <div className="text-2xl font-bold mt-1">{status?.total_scored ?? 0}</div>
        </div>
        <div className="card p-4">
          <div className="text-xs muted-text">当前存活</div>
          <div className="text-2xl font-bold mt-1 text-emerald-600 dark:text-emerald-400">{status?.alive_count ?? 0}</div>
        </div>
        <div className="card p-4">
          <div className="text-xs muted-text">AI 可用（非受限地区）</div>
          <div className="text-2xl font-bold mt-1 text-teal-600 dark:text-teal-400">{status?.ai_ready_count ?? 0}</div>
        </div>
        <div className="card p-4">
          <div className="text-xs muted-text">优化建议</div>
          <div className="text-2xl font-bold mt-1">{status?.recommendations?.length ?? 0} 组</div>
        </div>
      </div>

      {/* Active run progress bar */}
      {status?.running && status.current_run && (
        <div className="card p-4 border-teal-500/40 bg-teal-500/5 space-y-2">
          <div className="flex items-center justify-between text-sm font-medium">
            <span>{status.current_run.phase}</span>
            <span>{status.current_run.progress_pct}%</span>
          </div>
          <div className="h-2 rounded-full bg-teal-900/15 overflow-hidden">
            <div className="h-full bg-teal-500 transition-all" style={{ width: `${status.current_run.progress_pct}%` }} />
          </div>
          <div className="text-xs muted-text">
            已检测 {status.current_run.stage2_done} / {status.current_run.total_nodes} 个节点，存活 {status.current_run.stage1_alive}
          </div>
        </div>
      )}

      {/* Collapsible Core Management / Switch Panel */}
      {showCorePanel && (
        <div className="card p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="font-semibold text-sm">评测内核管理与一键切换</h2>
              <p className="text-xs muted-text mt-0.5">
                历史评分、策略与订阅库与内核解耦，切换 sing-box / mihomo 无损保留。
              </p>
            </div>
            <button
              type="button"
              onClick={handleDisableQuality}
              disabled={!adminUnlocked || status?.running}
              className="rounded-xl border border-rose-500/40 bg-rose-500/10 hover:bg-rose-500/20 disabled:opacity-45 text-rose-600 dark:text-rose-300 px-3 py-1.5 text-xs font-medium cursor-pointer"
            >
              停用深度评测
            </button>
          </div>
          {core?.installing && (
            <div className="rounded-xl border border-teal-500/40 bg-teal-500/10 p-3 space-y-1.5">
              <div className="flex justify-between text-xs font-medium text-teal-700 dark:text-teal-200">
                <span>{core.install_stage || '正在下载内核...'}</span>
                <span>{core.install_percent}%</span>
              </div>
              <div className="h-1.5 w-full rounded-full bg-teal-900/20 overflow-hidden">
                <div className="h-full bg-teal-500 transition-all" style={{ width: `${core.install_percent}%` }} />
              </div>
            </div>
          )}
          <div className="grid sm:grid-cols-2 gap-3 text-xs">
            {(['sing-box', 'mihomo'] as const).map((ct) => {
              const isActive = core?.core_type === ct && core?.installed;
              const detected = core?.detected_local?.find((d) => d.type === ct);
              return (
                <div
                  key={ct}
                  className={`rounded-xl p-3 space-y-1.5 ${
                    isActive
                      ? 'border-2 border-teal-500/70 bg-teal-500/5'
                      : 'border border-[var(--border)] bg-[var(--surface-muted)]'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold">{ct}</span>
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
                    <div className="font-mono text-[10px] muted-text truncate">
                      路径：{isActive ? core?.core_path : detected?.path}
                    </div>
                  )}
                  {!isActive && adminUnlocked && (
                    <div className="pt-1 flex gap-2">
                      {detected ? (
                        <button
                          type="button"
                          disabled={enabling || status?.running || core?.installing}
                          onClick={() => handleSwitchCore(ct, detected.path)}
                          className="rounded-lg bg-teal-700 hover:bg-teal-800 disabled:opacity-50 text-white px-3 py-1 font-medium cursor-pointer"
                        >
                          一键切换至 {ct}
                        </button>
                      ) : (
                        <button
                          type="button"
                          disabled={enabling || status?.running || core?.installing}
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
        </div>
      )}

      {/* Collapsible Schedule & Mode Settings */}
      {showSettings && (
        <form onSubmit={handleSavePolicy} className="card p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="font-semibold text-sm">定时计划与运行模式</h2>
            {!adminUnlocked && <StatusBadge tone="warn">需解锁管理模式</StatusBadge>}
          </div>

          <div className="grid sm:grid-cols-2 gap-4">
            <div>
              <label className="text-xs muted-text">执行方式</label>
              <select
                className="mt-1 w-full rounded-xl border border-[var(--border)] bg-[var(--surface-2)] px-3 py-2 text-sm"
                value={editMode}
                onChange={(e) => setEditMode(e.target.value as 'weekly' | 'interval' | 'manual')}
              >
                <option value="weekly">按星期定时（推荐）</option>
                <option value="interval">按间隔小时</option>
                <option value="manual">仅手动评测</option>
              </select>
            </div>
            <div>
              <label className="text-xs muted-text">自动优化模式</label>
              <select
                className="mt-1 w-full rounded-xl border border-[var(--border)] bg-[var(--surface-2)] px-3 py-2 text-sm"
                value={editPublish}
                onChange={(e) => setEditPublish(e.target.value as 'auto_safe' | 'assisted' | 'manual')}
              >
                <option value="manual">仅评测预览（不改动路由器配置）</option>
                <option value="assisted">评测后手动确认更新（推荐）</option>
                <option value="auto_safe">评测通过后自动更新（含自动备份与失败回滚）</option>
              </select>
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
                    className={`h-8 w-8 rounded-lg text-xs font-semibold border transition ${editDays.includes(w.val) ? 'bg-teal-600 text-white border-teal-600' : 'border-[var(--border)] hover:bg-[var(--surface-2)]'}`}
                  >
                    {w.label}
                  </button>
                ))}
              </div>
              <input
                type="time"
                value={editTime}
                onChange={(e) => setEditTime(e.target.value)}
                className="rounded-xl border border-[var(--border)] bg-[var(--surface-2)] px-3 py-1.5 text-sm"
              />
            </div>
          )}

          {editMode === 'interval' && (
            <div className="flex items-center gap-2 text-sm">
              <span>每隔</span>
              <input
                type="number"
                min={1}
                max={720}
                value={editIntervalH}
                onChange={(e) => setEditIntervalH(Number(e.target.value) || 168)}
                className="w-24 rounded-xl border border-[var(--border)] bg-[var(--surface-2)] px-3 py-1.5 text-sm"
              />
              <span>小时自动执行一次</span>
            </div>
          )}

          <div>
            <label className="text-xs muted-text">Sub-Store 订阅地址（留空保持不变）</label>
            <input
              className="mt-1 w-full rounded-xl border border-[var(--border)] bg-[var(--surface-2)] px-3 py-2 text-sm"
              placeholder={policy?.substore_configured ? '已配置（如需更换请输入新链接）' : 'http://192.0.2.20:3001/download/collection/proxy-v2?target=ClashMeta'}
              value={editSubURL}
              onChange={(e) => setEditSubURL(e.target.value)}
            />
          </div>

          <button
            type="button"
            onClick={() => setShowAdvanced((v) => !v)}
            className="text-xs muted-text hover:text-[var(--text)] flex items-center gap-1"
          >
            {showAdvanced ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
            高级设置（DSCP / 并发批次 / 黑窗 / 滞回阈值）
          </button>

          {showAdvanced && (
            <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-3 pt-1">
              <div>
                <label className="text-xs muted-text">直连 DSCP</label>
                <input type="number" min={0} max={63} value={editDSCP} onChange={(e) => setEditDSCP(Number(e.target.value))} className="mt-1 w-full rounded-lg border border-[var(--border)] bg-[var(--surface-2)] px-2.5 py-1.5 text-sm" />
              </div>
              <div>
                <label className="text-xs muted-text">每批并发节点数</label>
                <input type="number" min={1} max={100} value={editBatch} onChange={(e) => setEditBatch(Number(e.target.value))} className="mt-1 w-full rounded-lg border border-[var(--border)] bg-[var(--surface-2)] px-2.5 py-1.5 text-sm" />
              </div>
              <div>
                <label className="text-xs muted-text">滞回分差阈值</label>
                <input type="number" min={1} max={50} value={editDelta} onChange={(e) => setEditDelta(Number(e.target.value))} className="mt-1 w-full rounded-lg border border-[var(--border)] bg-[var(--surface-2)] px-2.5 py-1.5 text-sm" />
              </div>
              <div>
                <label className="text-xs muted-text">晚高峰避让窗口</label>
                <input value={editBlackout} onChange={(e) => setEditBlackout(e.target.value)} className="mt-1 w-full rounded-lg border border-[var(--border)] bg-[var(--surface-2)] px-2.5 py-1.5 text-sm" />
              </div>
            </div>
          )}

          <div className="flex justify-end">
            <button
              type="submit"
              disabled={saving || !adminUnlocked}
              className="rounded-xl bg-teal-600 hover:bg-teal-700 disabled:opacity-50 text-white px-4 py-2 text-xs font-semibold"
            >
              {saving ? '保存中...' : '保存设置'}
            </button>
          </div>
        </form>
      )}

      {/* Recommendations banner */}
      {status?.recommendations && status.recommendations.length > 0 && (
        <div className="card p-4 border-amber-500/40 bg-amber-500/5 space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="text-sm font-semibold flex items-center gap-2">
              <Sparkles className="h-4 w-4 text-amber-500" />
              <span>发现 {status.recommendations.length} 个分组可优化</span>
            </div>
            {onNavigateStudio && (
              <button
                type="button"
                onClick={onNavigateStudio}
                className="rounded-xl bg-teal-700 hover:bg-teal-800 text-white px-3.5 py-1.5 text-xs font-semibold cursor-pointer"
              >
                查看差异并更新配置 →
              </button>
            )}
          </div>
          <div className="grid sm:grid-cols-2 gap-2 text-xs">
            {status.recommendations.map((rec) => (
              <div key={rec.group} className="rounded-lg border border-[var(--border)] bg-[var(--surface)] px-3 py-2">
                <div className="font-semibold">{rec.group} · {rec.reason}</div>
                {rec.added?.length > 0 && <div className="text-emerald-600 dark:text-emerald-400 mt-0.5">+ 推荐加入：{rec.added.join(', ')}</div>}
                {rec.removed?.length > 0 && <div className="text-rose-600 dark:text-rose-400">+ 建议移出：{rec.removed.join(', ')}</div>}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Leaderboard */}
      <div className="card overflow-hidden">
        <div className="p-4 border-b border-[var(--border)] flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap gap-1.5">
            {GROUP_TABS.map((t) => (
              <button
                key={t.id}
                onClick={() => setGroupTab(t.id)}
                className={`px-3 py-1.5 rounded-lg text-xs font-medium transition ${groupTab === t.id ? 'bg-teal-600 text-white' : 'bg-[var(--surface-2)] hover:opacity-80'}`}
              >
                {t.label}
              </button>
            ))}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <label className="text-xs flex items-center gap-1 muted-text cursor-pointer">
              <input type="checkbox" checked={aliveOnly} onChange={(e) => setAliveOnly(e.target.checked)} />
              仅看可用
            </label>
            <label className="text-xs flex items-center gap-1 muted-text cursor-pointer">
              <input type="checkbox" checked={liveOnly} onChange={(e) => setLiveOnly(e.target.checked)} />
              仅看在线
            </label>
            <div className="relative">
              <Search className="h-3.5 w-3.5 absolute left-2.5 top-2 muted-text" />
              <input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="搜索节点 / ASN"
                className="pl-8 pr-3 py-1.5 rounded-lg border border-[var(--border)] bg-[var(--surface-2)] text-xs"
              />
            </div>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead className="bg-[var(--surface-2)] muted-text text-left">
              <tr>
                <th className="px-4 py-2.5 font-medium">节点</th>
                <th className="px-3 py-2.5 font-medium">出口 / ASN</th>
                <th className="px-3 py-2.5 font-medium">延迟 (P50/P95)</th>
                <th className="px-3 py-2.5 font-medium">可用率</th>
                <th className="px-3 py-2.5 font-medium">评分</th>
                <th className="px-4 py-2.5 font-medium">状态标签</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border)]">
              {scores.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-10 text-center muted-text">
                    暂无评测数据，点击右上角「立即评测」运行首次扫描。
                  </td>
                </tr>
              ) : (
                scores.slice(0, 200).map((n) => {
                  const sKey = groupTab || 'proxy';
                  const score = n.group_scores?.[sKey] ?? 0;
                  return (
                    <tr key={n.name} className="hover:bg-[var(--surface-2)]/60">
                      <td className="px-4 py-2.5">
                        <div className="font-medium font-mono">{n.name}</div>
                        <div className="muted-text text-[11px]">{n.proto.toUpperCase()}{n.provider ? ` · ${n.provider}` : ''}</div>
                      </td>
                      <td className="px-3 py-2.5">
                        <div>{n.country_cf || '—'}{n.country_ipinfo && n.country_ipinfo !== n.country_cf ? ` / ${n.country_ipinfo}` : ''}</div>
                        <div className="muted-text text-[11px]">{n.asn || '—'}</div>
                      </td>
                      <td className="px-3 py-2.5">
                        {n.alive ? (
                          <StatusBadge tone={latencyTone(n.p50_ms)}>
                            {n.p50_ms}ms / {n.p95_ms}ms
                          </StatusBadge>
                        ) : (
                          <StatusBadge tone="bad">{n.error_kind || '不可达'}</StatusBadge>
                        )}
                      </td>
                      <td className="px-3 py-2.5">{n.uptime_ewma.toFixed(0)}%</td>
                      <td className="px-3 py-2.5 font-semibold">{score.toFixed(1)}</td>
                      <td className="px-4 py-2.5">
                        <div className="flex flex-wrap gap-1">
                          {(n.tags || []).map((tag) => (
                            <StatusBadge
                              key={tag}
                              tone={
                                tag.startsWith('AI') || tag === '低延迟'
                                  ? 'good'
                                  : tag.startsWith('地区受限') || tag === '不可达'
                                  ? 'bad'
                                  : 'neutral'
                              }
                            >
                              {tag}
                            </StatusBadge>
                          ))}
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
        <div className="px-4 py-2.5 border-t border-[var(--border)] text-[11px] muted-text">
          说明：匿名探针仅验证连通性与非地区拒绝（401/403/404 属正常接口响应），不等同于登录态对话成功率。出口 IP 经 HMAC-SHA256 脱敏存储。
        </div>
      </div>
    </div>
  );
}
