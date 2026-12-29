import { useEffect, useMemo, useRef, useState } from 'react';
import { Activity, ChevronDown, ChevronUp, RefreshCw, Search, Zap } from 'lucide-react';
import { apiFetch, latencyTone } from '../api/client';
import { StatusBadge } from '../components/StatusBadge';
import { inspect, type Snapshot } from './routing';
import type { GroupDetail, GroupSummary } from '../types/api';

export function GroupsPage({
  adminUnlocked,
  initialGroup,
  onCreate,
}: {
  adminUnlocked: boolean;
  initialGroup?: string;
  onCreate: (name?: string) => void;
}) {
  const [rules, setRules] = useState<ReturnType<typeof inspect>>();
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
        setExpandedId(res.groups.find((g) => g.name === initialGroup)?.id ?? res.groups[0].id);
      }
    } finally {
      setLoading(false);
    }
  };

  const requestId = useRef(0);
  const loadDetail = async (id: string) => {
    const request = ++requestId.current;
    setRules(undefined);
    Promise.all([apiFetch<Snapshot>('/api/rules'), apiFetch<Snapshot>('/api/dns/rules')])
      .then(([t, d]) => {
        if (request === requestId.current) setRules(inspect(t, d));
      })
      .catch(() => {
        if (request === requestId.current) setRules(null);
      });
    try {
      const d = await apiFetch<GroupDetail>(`/api/groups/${id}`);
      if (request === requestId.current) setDetail(d);
    } catch {
      if (request === requestId.current) setDetail(null);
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
      showToast(
        'good',
        `已将 ${network.toUpperCase()} 临时切换至 ${res.member_name}（内存态，不写配置文件）`,
      );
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
      if (q && !m.name.toLowerCase().includes(q) && !(m.protocol || '').toLowerCase().includes(q))
        return false;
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

  const linked =
    rules?.traffic.filter(
      (r) => r.kind !== 'fallback' && (r.outbound || r.expression.split('->')[1]?.trim()) === detail?.name,
    ) ?? [];
  const fallback = !!detail && rules?.fallback === detail.name;
  const distribution = [0, 0, 0, 0];
  for (const member of filteredMembers) {
    const health = member.health.tcp4;
    const ms = health?.moving_avg_ms ?? health?.latency_ms;
    distribution[ms == null || health?.state !== 'healthy' ? 3 : ms < 100 ? 0 : ms < 250 ? 1 : 2]++;
  }

  return (
    <div className="space-y-5">
      <div className="compact-heading flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight">分组与节点</h1>
          <p className="text-xs muted-text mt-0.5">
            {adminUnlocked
              ? '切换出口仅在内存生效。新增规则需审查后发布。'
              : '选择策略组查看成员与延迟。切换和探活需管理员权限。'}
          </p>
        </div>
        {adminUnlocked && (
          <button className="rc-btn rc-save sm:ml-auto min-h-11" onClick={() => onCreate()}>
            新建分组
          </button>
        )}
        <button
          onClick={() => {
            loadGroups();
            if (expandedId) loadDetail(expandedId);
          }}
          className="inline-flex items-center gap-1.5 rounded-xl px-3 py-1.5 text-xs font-medium pill-surface cursor-pointer"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          刷新
        </button>
      </div>

      {toast && (
        <div
          className={`rounded-xl border px-4 py-2.5 text-xs font-medium ${toast.tone === 'good' ? 'border-emerald-500/30 bg-emerald-500/12 text-emerald-700 dark:text-emerald-300' : 'border-rose-500/30 bg-rose-500/12 text-rose-700 dark:text-rose-300'}`}
        >
          {toast.text}
        </div>
      )}

      {/* Group Cards */}
      <div className="grid grid-cols-2 xl:grid-cols-4 gap-3 sm:gap-4">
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
              className={`card min-w-0 p-3 sm:p-4 text-left transition cursor-pointer ${active ? 'ring-2 ring-[var(--accent)]/60' : 'hover:border-[var(--accent)]/50'}`}
            >
              <div className="flex flex-wrap items-center justify-between gap-1 max-[380px]:flex-col max-[380px]:items-start">
                <span className="font-bold text-sm truncate max-w-full">{g.name}</span>
                <span className="inline-flex items-center gap-1 text-[11px] muted-text">
                  {g.member_count} 节点
                  {active ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
                </span>
              </div>
              <div className="mt-1 text-[11px] truncate muted-text">{g.policy || 'auto'}</div>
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
              <div className="mt-3 flex flex-wrap gap-1 items-center justify-between">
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
          <section key={detail.id} className="space-y-2 border-b border-[var(--border)] pb-4 text-sm">
            <div className="flex gap-2 items-center flex-wrap justify-between">
              <h2 className="font-semibold">
                {detail.name} · 关联规则 {rules && linked.length}
              </h2>
              <button className="rc-btn pill-surface min-h-11" onClick={() => onCreate(detail.name)}>
                {adminUnlocked ? '添加规则' : '查看规则中心'}
              </button>
            </div>
            {!rules ? (
              <p className="muted-text">{rules === undefined ? '读取中…' : '未取得一致的规则版本，请刷新'}</p>
            ) : (
              <>
                <p className="muted-text text-xs">
                  运行版本 {rules.generation} · 按原顺序显示，前置条件可能优先匹配
                  {fallback ? ' · 兜底出口' : ''}
                </p>
                {!linked.length && <p>{fallback ? '仅作为兜底使用' : '没有显式指向该分组的流量规则'}</p>}
                {linked.slice(0, 3).map((r) => (
                  <code className="block text-xs break-all" key={r.index}>
                    #{r.index} {r.expression}
                  </code>
                ))}
                {linked.length > 3 && (
                  <details>
                    <summary className="cursor-pointer text-[var(--accent)] py-2">
                      其余 {linked.length - 3} 条
                    </summary>
                    {linked.slice(3).map((r) => (
                      <code className="block text-xs py-1 break-all" key={r.index}>
                        #{r.index} {r.expression}
                      </code>
                    ))}
                  </details>
                )}
              </>
            )}
          </section>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="font-semibold text-sm">
                {detail.name} 成员节点 ({filteredMembers.length}/{detail.members.length})
              </h2>
              <p className="text-xs muted-text">{detail.policy || '—'} · TCP IPv4 延迟</p>
              <p className="flex flex-wrap gap-2 mt-2 text-xs muted-text">
                {['低于 100 ms', '100–249 ms', '250 ms 及以上', '无有效样本'].map((label, i) => (
                  <span key={label}>
                    {label} <b className="text-[var(--text)]">{distribution[i]}</b>
                  </span>
                ))}
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative min-w-0 max-sm:w-full">
                <Search className="h-3.5 w-3.5 muted-text absolute left-2.5 top-1/2 -translate-y-1/2" />
                <input
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="搜索节点或协议…"
                  className="w-full rounded-lg border border-[var(--border)] bg-[var(--surface-muted)] pl-8 pr-3 py-1.5 text-xs outline-none focus:border-[var(--accent)]"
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
                    <tr
                      key={m.id}
                      className="border-b border-[var(--border)]/60 last:border-0 hover:bg-[var(--surface-muted)]/60"
                    >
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
    </div>
  );
}
