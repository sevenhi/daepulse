import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  ChevronDown,
  ChevronUp,
  Globe,
  Link2,
  Pin,
  PinOff,
  Plus,
  RefreshCw,
  Rss,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { apiFetch, formatBytes, formatTime } from '../api/client';
import { StatusBadge } from '../components/StatusBadge';
import type {
  ConnectivityResult,
  SubscriptionPreview,
  SubscriptionSource,
  SubscriptionSummary,
} from '../types/api';

const FORMAT_LABELS: Record<string, string> = {
  clash_yaml: 'Clash YAML',
  base64_uri: 'Base64 订阅',
  plain_uri: '明文 URI',
};

const MODE_LABELS: Record<string, { label: string; tone: 'good' | 'info' | 'neutral'; desc: string }> = {
  existing_layered: {
    label: '保护现有配置',
    tone: 'good',
    desc: '严格锁定现有 global / dns / routing 规则，不覆盖人工精调配置',
  },
  fresh_managed: {
    label: '新设备托管模式',
    tone: 'info',
    desc: '面向全新设备，后续可在 Step 2 一键生成安全基线 config.dae 并自检启动',
  },
  auto: {
    label: '自动识别',
    tone: 'neutral',
    desc: '根据目标设备是否已有活跃分组自动切换保护或托管模式',
  },
};

export function SubscriptionsPage({ adminUnlocked }: { adminUnlocked: boolean }) {
  const [summary, setSummary] = useState<SubscriptionSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [toast, setToast] = useState<{ tone: 'good' | 'bad'; text: string } | null>(null);

  // Add form state
  const [srcType, setSrcType] = useState<'subscription_url' | 'manual_nodes'>('subscription_url');
  const [name, setName] = useState('');
  const [url, setUrl] = useState('');
  const [rawURIs, setRawURIs] = useState('');
  const [autoUpdateHours, setAutoUpdateHours] = useState(168);
  const [pinned, setPinned] = useState(false);
  const [preview, setPreview] = useState<SubscriptionPreview | null>(null);
  const [previewing, setPreviewing] = useState(false);
  const [saving, setSaving] = useState(false);

  // Connectivity check state
  const [checkingConn, setCheckingConn] = useState(false);
  const [conn, setConn] = useState<ConnectivityResult | null>(null);

  // Per-source UI state
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [busyID, setBusyID] = useState<string | null>(null);

  const notify = (tone: 'good' | 'bad', text: string) => {
    setToast({ tone, text });
    window.setTimeout(() => setToast(null), 4500);
  };

  const loadSummary = useCallback(async () => {
    try {
      const data = await apiFetch<SubscriptionSummary>('/api/subscriptions');
      setSummary(data);
    } catch {
      // ignore transient error
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadSummary();
  }, [loadSummary]);

  const handlePreview = async () => {
    if (!adminUnlocked) {
      notify('bad', '请先解锁管理模式');
      return;
    }
    const payload =
      srcType === 'subscription_url'
        ? { type: srcType, url: url.trim() }
        : { type: srcType, raw_uris: rawURIs.trim() };
    if (srcType === 'subscription_url' && !url.trim()) {
      notify('bad', '请先粘贴订阅链接');
      return;
    }
    if (srcType === 'manual_nodes' && !rawURIs.trim()) {
      notify('bad', '请先粘贴至少一条节点 URI');
      return;
    }
    setPreviewing(true);
    setPreview(null);
    try {
      const res = await apiFetch<SubscriptionPreview>('/api/subscriptions/preview', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      setPreview(res);
      notify('good', `解析成功：${FORMAT_LABELS[res.format_detected] || res.format_detected} · ${res.node_count} 个节点`);
    } catch (err) {
      notify('bad', err instanceof Error ? err.message : '解析失败');
    } finally {
      setPreviewing(false);
    }
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!adminUnlocked) {
      notify('bad', '请先解锁管理模式');
      return;
    }
    if (srcType === 'subscription_url' && !url.trim()) {
      notify('bad', '请填写订阅链接');
      return;
    }
    if (srcType === 'manual_nodes' && !rawURIs.trim()) {
      notify('bad', '请填写至少一条节点 URI');
      return;
    }
    setSaving(true);
    try {
      const created = await apiFetch<SubscriptionSource>('/api/subscriptions', {
        method: 'POST',
        body: JSON.stringify({
          name: name.trim() || (srcType === 'subscription_url' ? '我的订阅' : '手动节点'),
          type: srcType,
          url: srcType === 'subscription_url' ? url.trim() : '',
          raw_uris: srcType === 'manual_nodes' ? rawURIs.trim() : '',
          auto_update_hours: srcType === 'subscription_url' ? autoUpdateHours : 0,
          pinned,
        }),
      });
      setName('');
      setUrl('');
      setRawURIs('');
      setPinned(false);
      setPreview(null);
      notify('good', `已保存「${created.name}」（${created.node_count} 个节点），原始凭据仅本地 0600 加密权限存储`);
      await loadSummary();
    } catch (err) {
      notify('bad', err instanceof Error ? err.message : '保存失败');
    } finally {
      setSaving(false);
    }
  };

  const handleConnectivity = async () => {
    if (!adminUnlocked) {
      notify('bad', '请先解锁管理模式');
      return;
    }
    setCheckingConn(true);
    try {
      const res = await apiFetch<ConnectivityResult>('/api/subscriptions/connectivity', { method: 'POST' });
      setConn(res);
    } catch (err) {
      notify('bad', err instanceof Error ? err.message : '连通性自检失败');
    } finally {
      setCheckingConn(false);
    }
  };

  const handleRefresh = async (id: string) => {
    if (!adminUnlocked) return;
    setBusyID(id);
    try {
      const res = await apiFetch<SubscriptionSource>(`/api/subscriptions/${id}/refresh`, { method: 'POST' });
      notify('good', `已刷新「${res.name}」（${res.node_count} 个节点）`);
      await loadSummary();
    } catch (err) {
      notify('bad', err instanceof Error ? err.message : '刷新失败');
      await loadSummary();
    } finally {
      setBusyID(null);
    }
  };

  const handleToggleEnabled = async (src: SubscriptionSource) => {
    if (!adminUnlocked) return;
    setBusyID(src.id);
    try {
      await apiFetch(`/api/subscriptions/${src.id}`, {
        method: 'PUT',
        body: JSON.stringify({ enabled: !src.enabled }),
      });
      await loadSummary();
    } catch (err) {
      notify('bad', err instanceof Error ? err.message : '更新失败');
    } finally {
      setBusyID(null);
    }
  };

  const handleTogglePinned = async (src: SubscriptionSource) => {
    if (!adminUnlocked) return;
    setBusyID(src.id);
    try {
      await apiFetch(`/api/subscriptions/${src.id}`, {
        method: 'PUT',
        body: JSON.stringify({ pinned: !src.pinned }),
      });
      notify('good', !src.pinned ? `已将「${src.name}」设为置顶` : `已取消「${src.name}」置顶`);
      await loadSummary();
    } catch (err) {
      notify('bad', err instanceof Error ? err.message : '更新置顶状态失败');
    } finally {
      setBusyID(null);
    }
  };

  const handleDelete = async (src: SubscriptionSource) => {
    if (!adminUnlocked) return;
    if (!window.confirm(`确定删除订阅源「${src.name}」吗？`)) return;
    setBusyID(src.id);
    try {
      await apiFetch(`/api/subscriptions/${src.id}`, { method: 'DELETE' });
      notify('good', `已删除「${src.name}」`);
      await loadSummary();
    } catch (err) {
      notify('bad', err instanceof Error ? err.message : '删除失败');
    } finally {
      setBusyID(null);
    }
  };

  const handleSwitchMode = async (next: 'fresh_managed' | 'existing_layered') => {
    if (!adminUnlocked) {
      notify('bad', '请先解锁管理模式');
      return;
    }
    try {
      await apiFetch('/api/subscriptions/mode', {
        method: 'PUT',
        body: JSON.stringify({ config_mode: next }),
      });
      notify('good', `已切换为「${MODE_LABELS[next].label}」`);
      await loadSummary();
    } catch (err) {
      notify('bad', err instanceof Error ? err.message : '切换失败');
    }
  };

  const modeMeta = MODE_LABELS[summary?.config_mode || 'auto'] || MODE_LABELS.auto;

  return (
    <div className="space-y-5">
      {toast && (
        <div
          className={`rounded-xl px-4 py-3 text-sm border ${
            toast.tone === 'good'
              ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
              : 'border-rose-500/40 bg-rose-500/10 text-rose-700 dark:text-rose-300'
          }`}
        >
          {toast.text}
        </div>
      )}

      {/* Header */}
      <div className={`flex flex-wrap items-start justify-between gap-3 ${adminUnlocked ? '' : 'compact-heading'}`}>
        <div>
          <div className="flex items-center gap-2.5">
            <h1 className="text-xl font-bold tracking-tight flex items-center gap-2">
              <Rss className="h-5 w-5 text-[var(--accent)]" />
              <span>订阅管理</span>
            </h1>
            <StatusBadge tone={modeMeta.tone}>{modeMeta.label}</StatusBadge>
          </div>
          <p className="text-xs muted-text mt-1">{modeMeta.desc}</p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            hidden={!adminUnlocked}
            onClick={handleConnectivity}
            disabled={checkingConn || !adminUnlocked}
            className="inline-flex items-center gap-1.5 rounded-xl px-3.5 py-2 text-xs font-medium pill-surface hover:border-[var(--accent)] cursor-pointer disabled:opacity-50"
          >
            <Activity className={`h-3.5 w-3.5 ${checkingConn ? 'animate-spin' : ''}`} />
            {checkingConn ? '自检中…' : '网络连通性自检'}
          </button>
          <button
            type="button"
            onClick={loadSummary}
            className="inline-flex items-center gap-1.5 rounded-xl px-3 py-2 text-xs font-medium pill-surface hover:border-[var(--accent)] cursor-pointer"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            刷新
          </button>
        </div>
      </div>

      {/* Connectivity pills */}
      {conn && (
        <div className="card p-4 flex flex-wrap items-center justify-between gap-3">
          <div className="text-xs font-medium">{conn.summary}</div>
          <div className="flex flex-wrap items-center gap-2">
            <StatusBadge tone={conn.direct_ok ? 'good' : 'bad'}>
              国内直连 {conn.direct_ok ? `${conn.direct_ms}ms` : '异常'}
            </StatusBadge>
            <StatusBadge tone={conn.proxy_ok ? 'good' : 'bad'}>
              国际代理 {conn.proxy_ok ? `${conn.proxy_ms}ms` : '异常'}
            </StatusBadge>
            <StatusBadge tone={conn.ai_ok ? 'good' : 'warn'}>
              AI 可达 {conn.ai_ok ? `${conn.ai_ms}ms` : '受限'}
            </StatusBadge>
          </div>
        </div>
      )}

      {/* Metrics */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="card p-4">
          <div className="text-xs muted-text">已启用订阅源</div>
          <div className="text-2xl font-bold mt-1">
            {summary?.enabled_sources ?? 0}
            <span className="text-xs font-normal muted-text ml-1">/ {summary?.total_sources ?? 0}</span>
          </div>
        </div>
        <div className="card p-4">
          <div className="text-xs muted-text">合并去重节点数</div>
          <div className="text-2xl font-bold mt-1">{summary?.total_nodes ?? 0}</div>
        </div>
        <div className="card p-4">
          <div className="text-xs muted-text">置顶首选节点</div>
          <div className="text-2xl font-bold mt-1">{summary?.pinned_nodes ?? 0}</div>
        </div>
        <div className="card p-4">
          <div className="text-xs muted-text">配置保护模式</div>
          {!adminUnlocked ? <p className="text-sm font-semibold mt-2">{modeMeta.label}</p> : <div className="flex flex-wrap items-center gap-1.5 mt-2">
            <button
              type="button"
              onClick={() => handleSwitchMode('existing_layered')}
              className={`rounded-lg px-2 py-1 text-[11px] font-medium border cursor-pointer ${
                summary?.config_mode === 'existing_layered'
                  ? 'border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--accent)]'
                  : 'border-[var(--border)] muted-text'
              }`}
            >
              保护现有
            </button>
            <button
              type="button"
              onClick={() => handleSwitchMode('fresh_managed')}
              className={`rounded-lg px-2 py-1 text-[11px] font-medium border cursor-pointer ${
                summary?.config_mode === 'fresh_managed'
                  ? 'border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--accent)]'
                  : 'border-[var(--border)] muted-text'
              }`}
            >
              新机托管
            </button>
          </div>}
        </div>
      </div>

      {adminUnlocked && (
      <div className="card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="text-sm font-semibold flex items-center gap-2">
            <Plus className="h-4 w-4 text-[var(--accent)]" />
            添加订阅源或手动节点
          </div>
          <div className="text-[11px] muted-text flex items-center gap-1">
            <ShieldCheck className="h-3.5 w-3.5 text-emerald-500" />
            凭据仅落盘本地 0600，绝不回显至界面或日志
          </div>
        </div>

        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => {
              setSrcType('subscription_url');
              setPreview(null);
            }}
            className={`inline-flex items-center gap-1.5 rounded-xl px-3.5 py-2 text-xs font-medium border cursor-pointer ${
              srcType === 'subscription_url'
                ? 'border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--accent)]'
                : 'border-[var(--border)] muted-text'
            }`}
          >
            <Link2 className="h-3.5 w-3.5" />
            订阅链接（机场 / Sub-Store）
          </button>
          <button
            type="button"
            onClick={() => {
              setSrcType('manual_nodes');
              setPreview(null);
            }}
            className={`inline-flex items-center gap-1.5 rounded-xl px-3.5 py-2 text-xs font-medium border cursor-pointer ${
              srcType === 'manual_nodes'
                ? 'border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--accent)]'
                : 'border-[var(--border)] muted-text'
            }`}
          >
            <Globe className="h-3.5 w-3.5" />
            手动添加节点 URI（如自建节点）
          </button>
        </div>

        <form onSubmit={handleCreate} className="space-y-3">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <input
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder={srcType === 'subscription_url' ? '备注名称（如：主力机场）' : '备注名称（如：自建新加坡节点）'}
              className="sm:col-span-2 rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] px-3.5 py-2 text-sm outline-none focus:border-[var(--accent)]"
            />
            {srcType === 'subscription_url' ? (
              <select
                value={autoUpdateHours}
                onChange={(e) => setAutoUpdateHours(Number(e.target.value))}
                className="rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-2 text-sm outline-none focus:border-[var(--accent)]"
              >
                <option value={24}>每天自动更新</option>
                <option value={168}>每周自动更新</option>
                <option value={0}>仅手动更新</option>
              </select>
            ) : (
              <label className="flex items-center gap-2 rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] px-3.5 py-2 text-xs cursor-pointer">
                <input type="checkbox" checked={pinned} onChange={(e) => setPinned(e.target.checked)} />
                <Pin className="h-3.5 w-3.5 text-[var(--accent)]" />
                <span>置顶首选（防自动覆盖）</span>
              </label>
            )}
          </div>

          {srcType === 'subscription_url' ? (
            <div className="space-y-2">
              <input
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://... 或 Sub-Store 链接（自动识别 Clash YAML / Base64 / 明文 URI）"
                className="w-full rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] px-3.5 py-2.5 text-sm outline-none focus:border-[var(--accent)]"
              />
              <label className="inline-flex items-center gap-2 text-xs muted-text cursor-pointer">
                <input type="checkbox" checked={pinned} onChange={(e) => setPinned(e.target.checked)} />
                <span>置顶优先（仅建议对单个自建节点勾选置顶；300+ 整包机场订阅无需勾选）</span>
              </label>
            </div>
          ) : (
            <textarea
              rows={3}
              value={rawURIs}
              onChange={(e) => setRawURIs(e.target.value)}
              placeholder="每行一条节点 URI，支持 ss:// / vless:// / trojan:// / vmess:// / hysteria2:// / anytls:// / tuic://"
              className="w-full rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] px-3.5 py-2.5 text-xs font-mono outline-none focus:border-[var(--accent)]"
            />
          )}

          {preview && (
            <div className="rounded-xl border border-teal-500/35 bg-teal-500/8 p-3.5 space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <span className="font-semibold text-teal-700 dark:text-teal-300">
                  解析预览：{FORMAT_LABELS[preview.format_detected] || preview.format_detected} · 共 {preview.node_count} 个节点
                </span>
                <div className="flex flex-wrap gap-1.5">
                  {Object.entries(preview.region_counts || {}).map(([r, c]) => (
                    <StatusBadge key={r} tone="info">
                      {r} {c}
                    </StatusBadge>
                  ))}
                </div>
              </div>
              <div className="flex flex-wrap gap-1.5 max-h-24 overflow-y-auto">
                {(preview.nodes_preview || []).slice(0, 20).map((n) => (
                  <span key={n.name} className="rounded-lg bg-[var(--surface)] border border-[var(--border)] px-2 py-0.5 text-[11px]">
                    {n.name} · {n.proto}
                  </span>
                ))}
                {preview.node_count > 20 && <span className="text-[11px] muted-text self-center">…等 {preview.node_count} 个</span>}
              </div>
            </div>
          )}

          <div className="flex flex-wrap items-center gap-2.5">
            <button
              type="button"
              onClick={handlePreview}
              disabled={previewing || !adminUnlocked}
              className="rounded-xl px-4 py-2 text-xs font-medium pill-surface hover:border-[var(--accent)] disabled:opacity-50 cursor-pointer"
            >
              {previewing ? '解析中…' : '测试解析'}
            </button>
            <button
              type="submit"
              disabled={saving || !adminUnlocked}
              className="rounded-xl bg-teal-700 hover:bg-teal-800 disabled:opacity-50 text-white px-5 py-2 text-xs font-semibold cursor-pointer"
            >
              {saving ? '保存中…' : '保存订阅'}
            </button>
          </div>
        </form>
      </div>)}

      {/* Existing Subscriptions */}
      <div className="space-y-3">
        <div className="text-sm font-semibold">已添加订阅源</div>
        {loading ? (
          <div className="card p-6 text-center text-sm muted-text">正在加载订阅库…</div>
        ) : !summary?.sources?.length ? (
          <div className="card p-8 text-center space-y-2">
            <Rss className="h-8 w-8 mx-auto muted-text opacity-50" />
            <div className="text-sm font-medium">尚未添加任何订阅源</div>
            <p className="text-xs muted-text max-w-md mx-auto">
              {adminUnlocked ? '添加订阅后，节点评测会自动使用这里的节点。' : '管理员添加订阅后，可在这里查看节点和剩余流量。'}
            </p>
          </div>
        ) : (
          summary.sources.map((src) => {
            const isOpen = !!expanded[src.id];
            const busy = busyID === src.id;
            return (
              <div key={src.id} className="card p-4 space-y-3">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0 space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold text-sm">{src.name}</span>
                      <StatusBadge tone={src.enabled ? 'good' : 'neutral'}>{src.enabled ? '已启用' : '已停用'}</StatusBadge>
                      {src.pinned && (
                        <StatusBadge tone="warn">
                          <Pin className="h-3 w-3 mr-0.5 inline" />
                          置顶
                        </StatusBadge>
                      )}
                      <StatusBadge tone="info">{FORMAT_LABELS[src.format_detected || ''] || src.type}</StatusBadge>
                      <StatusBadge tone="neutral">{src.node_count} 节点</StatusBadge>
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5 text-[11px] muted-text">
                      {src.usage?.remaining_bytes != null && <StatusBadge tone={src.usage.remaining_bytes ? 'accent' : 'warn'}>剩余 {formatBytes(src.usage.remaining_bytes)}</StatusBadge>}
                      {src.usage?.expires_at && (
                        <StatusBadge tone={src.usage.expires_at * 1000 <= Date.now() ? 'bad' : 'neutral'}>
                          {src.usage.expires_at * 1000 <= Date.now() ? '已过期' : '到期日'} {new Date(src.usage.expires_at * 1000).toLocaleDateString()}
                        </StatusBadge>
                      )}
                      <span>上次更新：{src.last_fetched_at ? formatTime(src.last_fetched_at) : '—'}</span>
                      <span>·</span>
                      <span>
                        {src.type === 'subscription_url'
                          ? src.auto_update_hours > 0
                            ? `每 ${src.auto_update_hours}h 自动更新`
                            : '仅手动更新'
                          : '手动节点列表'}
                      </span>
                      {Object.entries(src.region_counts || {}).map(([r, c]) => (
                        <span key={r} className="rounded bg-[var(--surface-muted)] px-1.5 py-0.5 text-[11px]">
                          {r}:{c}
                        </span>
                      ))}
                    </div>
                    {src.last_error && <div className="text-xs text-rose-600 dark:text-rose-400">最近错误：{src.last_error}</div>}
                  </div>
                  <div className="flex items-center gap-1.5">
                    <button
                      type="button"
                      disabled={busy || !adminUnlocked}
                      onClick={() => handleRefresh(src.id)}
                      title="立即刷新"
                      className="rounded-lg p-2 pill-surface hover:border-[var(--accent)] disabled:opacity-40 cursor-pointer"
                    >
                      <RefreshCw className={`h-3.5 w-3.5 ${busy ? 'animate-spin' : ''}`} />
                    </button>
                    <button
                      type="button"
                      disabled={busy || !adminUnlocked}
                      onClick={() => handleTogglePinned(src)}
                      title={src.pinned ? '取消置顶' : '设为置顶'}
                      className="rounded-lg px-2.5 py-1.5 text-xs pill-surface hover:border-[var(--accent)] disabled:opacity-40 cursor-pointer inline-flex items-center gap-1"
                    >
                      {src.pinned ? <PinOff className="h-3.5 w-3.5" /> : <Pin className="h-3.5 w-3.5" />}
                      {src.pinned ? '取消置顶' : '置顶'}
                    </button>
                    <button
                      type="button"
                      disabled={busy || !adminUnlocked}
                      onClick={() => handleToggleEnabled(src)}
                      className="rounded-lg px-2.5 py-1.5 text-xs pill-surface hover:border-[var(--accent)] disabled:opacity-40 cursor-pointer"
                    >
                      {src.enabled ? '停用' : '启用'}
                    </button>
                    <button
                      type="button"
                      onClick={() => setExpanded((p) => ({ ...p, [src.id]: !p[src.id] }))}
                      className="rounded-lg px-2.5 py-1.5 text-xs pill-surface hover:border-[var(--accent)] inline-flex items-center gap-1 cursor-pointer"
                    >
                      预览
                      {isOpen ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
                    </button>
                    <button
                      type="button"
                      disabled={busy || !adminUnlocked}
                      onClick={() => handleDelete(src)}
                      title="删除"
                      className="rounded-lg p-2 pill-surface text-rose-600 dark:text-rose-400 hover:border-rose-500 disabled:opacity-40 cursor-pointer"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>

                {isOpen && (
                  <div className="pt-2 border-t border-[var(--border)] flex flex-wrap gap-1.5">
                    {(src.nodes_preview || []).map((n) => (
                      <span
                        key={n.name}
                        className="rounded-lg bg-[var(--surface-muted)] border border-[var(--border)] px-2 py-1 text-[11px]"
                      >
                        {n.name} <span className="muted-text">({n.proto} · {n.region})</span>
                      </span>
                    ))}
                    {src.node_count > (src.nodes_preview?.length || 0) && (
                      <span className="text-[11px] muted-text self-center">
                        仅脱敏预览前 {src.nodes_preview?.length} 个节点（不含地址与凭据）
                      </span>
                    )}
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
