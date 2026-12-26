import { useEffect, useMemo, useRef, useState } from 'react';
import { Activity, ChevronDown, ChevronUp, RefreshCw, Search, Zap } from 'lucide-react';
import { apiFetch, latencyTone } from '../api/client';
import { StatusBadge } from '../components/StatusBadge';
import type { GroupDetail, GroupSummary, TelemetrySummary } from '../types/api';

export function GroupsPage({
  adminUnlocked,
  telemetry,
}: {
  adminUnlocked: boolean;
  telemetry: TelemetrySummary | null;
}) {
  const [groups, setGroups] = useState<GroupSummary[]>([]);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<GroupDetail | null>(null);
  const [loading, setLoading] = useState(false);
  const [hideUnavailable, setHideUnavailable] = useState(false);
  const [sortBy, setSortBy] = useState<'latency' | 'name'>('latency');
  const [query, setQuery] = useState('');
  const [toast, setToast] = useState<{ tone: 'good' | 'bad'; text: string } | null>(null);
  const [switching, setSwitching] = useState<string | null>(null);
  const initializedRef = useRef(false);

  const loadGroups = async () => {
    setLoading(true);
    try {
      const res = await apiFetch<{ connected: boolean; groups: GroupSummary[] }>('/api/groups');
      setGroups(res.groups || []);
      if (!initializedRef.current && res.groups?.length) {
        initializedRef.current = true;
        setExpandedId(res.groups[0].id);
      }
    } finally {
      setLoading(false);
    }
  };

  const loadDetail = async (id: string) => {
    try {
      const d = await apiFetch<GroupDetail>(`/api/groups/${id}`);
      setDetail(d);
    } catch {
      setDetail(null);
    }
  };

  useEffect(() => {
    loadGroups();
  }, []);

  useEffect(() => {
    if (!expandedId) {
      setDetail(null);
      return;
    }
    loadDetail(expandedId);
  }, [expandedId]);

  const showToast = (tone: 'good' | 'bad', text: string) => {
    setToast({ tone, text });
    window.setTimeout(() => setToast(null), 3500);
  };

  const switchNode = async (groupId: string, memberId: string, network: 'tcp' | 'udp' | 'both') => {
    setSwitching(`${memberId}-${network}`);
    try {
      const res = await apiFetch<{ member_name: string }>(`/api/groups/${groupId}/selection`, {
        method: 'PUT',
        body: JSON.stringify({ member_id: memberId, network }),
      });
      showToast('good', `已将 ${network.toUpperCase()} 临时切换至 ${res.member_name}（内存态，不写配置文件）`);
      await Promise.all([loadGroups(), loadDetail(groupId)]);
    } catch (err) {
      showToast('bad', err instanceof Error ? err.message : '切换失败');
    } finally {
      setSwitching(null);
    }
  };

  const runProbe = async (targetType: 'group' | 'node', targetId: string, label: string) => {
    try {
      await apiFetch(`/api/probes`, {
        method: 'POST',
        body: JSON.stringify({
          target_type: targetType,
          target_id: targetId,
          kind: 'tcp_connect',
          transport: ['tcp'],
          ip_version: 'ipv4',
          warmth: 'cold',
        }),
      });
      showToast('good', `已发起主动探活：${label}`);
    } catch (err) {
      showToast('bad', err instanceof Error ? err.message : '探活发起失败');
    }
  };

  const filteredMembers = useMemo(() => {
    if (!detail) return [];
    const q = query.trim().toLowerCase();
    const list = detail.members.filter((m) => {
      if (q && !m.name.toLowerCase().includes(q) && !(m.protocol || '').toLowerCase().includes(q)) return false;
      if (hideUnavailable) {
        const tcpOk = m.health.tcp4?.state === 'healthy';
        const udpOk = m.health.udp4?.state === 'healthy';
        if (!tcpOk && !udpOk) return false;
      }
      return true;
    });
    return [...list].sort((a, b) => {
      if (sortBy === 'name') return a.name.localeCompare(b.name);
      const la = a.health.tcp4?.moving_avg_ms ?? a.health.tcp4?.latency_ms ?? 999999;
      const lb = b.health.tcp4?.moving_avg_ms ?? b.health.tcp4?.latency_ms ?? 999999;
      return la - lb;
    });
  }, [detail, query, hideUnavailable, sortBy]);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight">分组与节点</h1>
          <p className="text-xs muted-text mt-0.5">
            {adminUnlocked
              ? '管理模式已解锁：支持一键热切 TCP/UDP 出口（仅内存态，不改动 config.dae）及主动探活。'
              : '只读模式：右上角或侧栏解锁后可进行节点临时热切与主动探活。'}
          </p>
        </div>
        <button onClick={() => { loadGroups(); if (expandedId) loadDetail(expandedId); }} className="inline-flex items-center gap-1.5 rounded-xl px-3 py-1.5 text-xs font-medium pill-surface cursor-pointer">
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          刷新
        </button>
      </div>

      {toast && (
        <div className={`rounded-xl border px-4 py-2.5 text-xs font-medium ${toast.tone === 'good' ? 'border-emerald-500/30 bg-emerald-500/12 text-emerald-700 dark:text-emerald-300' : 'border-rose-500/30 bg-rose-500/12 text-rose-700 dark:text-rose-300'}`}>
          {toast.text}
        </div>
      )}

      {/* Group Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3 sm:gap-4">
        {groups.map((g) => {
          const active = expandedId === g.id;
          const tcpMs = g.selection.tcp_health?.moving_avg_ms ?? g.selection.tcp_health?.latency_ms;
          return (
            <div
              key={g.id}
              role="button"
              tabIndex={0}
              aria-expanded={active}
              onClick={() => setExpandedId(active ? null : g.id)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault();
                  setExpandedId(active ? null : g.id);
                }
              }}
              className={`card p-4 text-left transition cursor-pointer ${active ? 'ring-2 ring-[var(--accent)]/60' : 'hover:border-[var(--accent)]/50'}`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-bold text-sm">{g.name}</span>
                <span className="inline-flex items-center gap-1 text-[11px] muted-text">
                  {g.member_count} 节点
                  {active ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
                </span>
              </div>
              <div className="mt-1 text-[11px] muted-text">{g.policy || 'auto'}</div>
              <div className="mt-3 space-y-1.5 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="muted-text">TCP</span>
                  <span className="font-semibold truncate">{g.selection.tcp_member_name}</span>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="muted-text">UDP</span>
                  <span className="font-medium truncate">{g.selection.udp_member_name}</span>
                </div>
              </div>
              <div className="mt-3 flex items-center justify-between">
                <StatusBadge tone={latencyTone(tcpMs)}>{tcpMs != null ? `${tcpMs} ms` : '未测'}</StatusBadge>
                {adminUnlocked && (
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      runProbe('group', g.id, g.name);
                    }}
                    className="inline-flex items-center gap-1 rounded-lg px-2 py-0.5 text-[11px] pill-surface hover:border-[var(--accent)] cursor-pointer"
                  >
                    <Zap className="h-3 w-3" />
                    探活
                  </button>
                )}
              </div>
            </div>
          );
        })}
      </div>

      {/* Expanded Group Member List */}
      {expandedId && detail && detail.id === expandedId && (
        <section className="card p-4 sm:p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="font-semibold text-sm">{detail.name} 成员节点 ({filteredMembers.length}/{detail.members.length})</h2>
              <p className="text-xs muted-text">策略：{detail.policy || '—'} · 可按健康状态筛选去噪</p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative">
                <Search className="h-3.5 w-3.5 muted-text absolute left-2.5 top-2" />
                <input
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="搜索节点或协议…"
                  className="rounded-lg border border-[var(--border)] bg-[var(--surface-muted)] pl-8 pr-3 py-1.5 text-xs outline-none focus:border-[var(--accent)]"
                />
              </div>
              <button
                onClick={() => setHideUnavailable((v) => !v)}
                className={`rounded-lg px-2.5 py-1.5 text-xs font-medium cursor-pointer ${hideUnavailable ? 'bg-teal-700 text-white' : 'pill-surface muted-text'}`}
              >
                隐藏不可用
              </button>
              <button
                onClick={() => setSortBy((s) => (s === 'latency' ? 'name' : 'latency'))}
                className="rounded-lg px-2.5 py-1.5 text-xs font-medium pill-surface muted-text cursor-pointer"
              >
                排序：{sortBy === 'latency' ? '延迟' : '名称'}
              </button>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs min-w-[680px]">
              <thead>
                <tr className="border-b border-[var(--border)] muted-text">
                  <th className="py-2 pr-3 font-medium">节点</th>
                  <th className="py-2 px-2 font-medium">协议</th>
                  <th className="py-2 px-2 font-medium">TCP4 延迟 / 均值</th>
                  <th className="py-2 px-2 font-medium">UDP4 延迟</th>
                  <th className="py-2 px-2 font-medium">当前选中</th>
                  {adminUnlocked && <th className="py-2 pl-2 font-medium text-right">临时热切</th>}
                </tr>
              </thead>
              <tbody>
                {filteredMembers.map((m) => {
                  const tcpSel = detail.selection.tcp?.member_id === m.id;
                  const udpSel = detail.selection.udp?.member_id === m.id;
                  const t4 = m.health.tcp4;
                  const u4 = m.health.udp4;
                  return (
                    <tr key={m.id} className="border-b border-[var(--border)]/60 last:border-0 hover:bg-[var(--surface-muted)]/60">
                      <td className="py-2.5 pr-3 font-medium">{m.name}</td>
                      <td className="py-2.5 px-2 muted-text">{m.protocol || '—'}</td>
                      <td className="py-2.5 px-2">
                        {t4?.state === 'healthy' ? (
                          <StatusBadge tone={latencyTone(t4.moving_avg_ms ?? t4.latency_ms)}>
                            {t4.latency_ms ?? '—'} / {t4.moving_avg_ms ?? '—'} ms
                          </StatusBadge>
                        ) : (
                          <StatusBadge tone="bad">{t4?.state || '未知'}</StatusBadge>
                        )}
                      </td>
                      <td className="py-2.5 px-2">
                        {u4?.state === 'healthy' ? (
                          <StatusBadge tone={latencyTone(u4.moving_avg_ms ?? u4.latency_ms)}>
                            {u4.latency_ms ?? '—'} ms
                          </StatusBadge>
                        ) : (
                          <StatusBadge tone="neutral">{u4?.state || '未知'}</StatusBadge>
                        )}
                      </td>
                      <td className="py-2.5 px-2">
                        <div className="flex gap-1">
                          {tcpSel && <StatusBadge tone="accent">TCP</StatusBadge>}
                          {udpSel && <StatusBadge tone="good">UDP</StatusBadge>}
                        </div>
                      </td>
                      {adminUnlocked && (
                        <td className="py-2.5 pl-2 text-right">
                          <div className="inline-flex items-center gap-1">
                            {(['tcp', 'udp', 'both'] as const).map((net) => (
                              <button
                                key={net}
                                disabled={switching === `${m.id}-${net}`}
                                onClick={() => switchNode(detail.id, m.id, net)}
                                className="rounded-md px-2 py-1 text-[11px] font-medium pill-surface hover:border-[var(--accent)] hover:text-[var(--accent)] cursor-pointer disabled:opacity-50"
                              >
                                {net === 'both' ? '双切' : net.toUpperCase()}
                              </button>
                            ))}
                            <button
                              onClick={() => runProbe('node', m.id, m.name)}
                              className="rounded-md p-1 pill-surface hover:border-[var(--accent)] cursor-pointer"
                              title="主动探活"
                            >
                              <Activity className="h-3.5 w-3.5" />
                            </button>
                          </div>
                        </td>
                      )}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* Optional Edge & GCP Experiment Cards */}
      {telemetry?.enabled && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <section className="card p-4 sm:p-5 overflow-x-auto">
            <h3 className="font-semibold text-sm mb-3">Edge 独立体检</h3>
            {telemetry.edge_nodes?.length ? (
              <table className="w-full text-left text-xs min-w-[440px]">
                <thead>
                  <tr className="border-b border-[var(--border)] muted-text">
                    <th className="py-2 pr-2 font-medium">节点</th>
                    <th className="py-2 px-2 font-medium">运营商</th>
                    <th className="py-2 px-2 font-medium">出口</th>
                    <th className="py-2 px-2 font-medium">Gemini</th>
                    <th className="py-2 pl-2 font-medium text-right">API</th>
                  </tr>
                </thead>
                <tbody>
                  {telemetry.edge_nodes.map((n) => (
                    <tr key={n.name} className="border-b border-[var(--border)]/60 last:border-0">
                      <td className="py-2 pr-2 font-semibold">{n.name}</td>
                      <td className="py-2 px-2 muted-text">{n.operator}</td>
                      <td className="py-2 px-2">{n.exit}</td>
                      <td className="py-2 px-2">{n.gemini ?? '—'} ms</td>
                      <td className="py-2 pl-2 text-right">{n.api ?? '—'} ms</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <p className="text-xs muted-text">暂无体检数据</p>
            )}
          </section>

          <section className="card p-4 sm:p-5 space-y-2.5">
            <h3 className="font-semibold text-sm">GCP 备用线路 · 隔离实验</h3>
            <p className="text-xs muted-text">{telemetry.gcp_summary || '暂无实验摘要'}</p>
            <div className="space-y-2">
              {(telemetry.gcp_experiments || []).map((e) => (
                <div key={e.name} className="rounded-xl pill-surface px-3 py-2 flex items-start justify-between gap-2 text-xs">
                  <div>
                    <div className="font-medium">{e.name}</div>
                    <div className="muted-text mt-0.5">{e.detail}</div>
                  </div>
                  <StatusBadge tone={e.status === 'pass' || e.status === 'ok' ? 'good' : 'warn'}>
                    {e.status === 'pass' || e.status === 'ok' ? '通过' : '复核'}
                  </StatusBadge>
                </div>
              ))}
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
