import { Play, Search, Settings2 } from 'lucide-react';
import { latencyTone } from '../../api/client';
import { StatusBadge } from '../StatusBadge';
import type { NodeScore } from '../../types/api';

const GROUP_TABS = [
  { id: '', label: '全部节点' },
  { id: 'ai_service', label: 'AI 优选' },
  { id: 'proxy', label: '日常代理' },
  { id: 'streaming', label: '流媒体' },
  { id: 'download', label: '下载带宽' },
];

export function NodeScoresTab({
  scores,
  groupTab,
  onGroupTabChange,
  query,
  onQueryChange,
  aliveOnly,
  onAliveOnlyChange,
  liveOnly,
  onLiveOnlyChange,
  coreReady,
  onGoToRules,
  onStartRun,
  running,
  adminUnlocked,
}: {
  scores: NodeScore[];
  groupTab: string;
  onGroupTabChange: (g: string) => void;
  query: string;
  onQueryChange: (q: string) => void;
  aliveOnly: boolean;
  onAliveOnlyChange: (v: boolean) => void;
  liveOnly: boolean;
  onLiveOnlyChange: (v: boolean) => void;
  coreReady: boolean;
  onGoToRules: () => void;
  onStartRun: () => void;
  running: boolean;
  adminUnlocked: boolean;
}) {
  return (
    <div className="card overflow-hidden">
      <div className="p-4 border-b border-[var(--border)] flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap gap-1.5">
          {GROUP_TABS.map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => onGroupTabChange(t.id)}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium transition cursor-pointer ${
                groupTab === t.id ? 'bg-teal-700 text-white' : 'bg-[var(--surface-muted)] hover:opacity-80'
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <label className="text-xs flex items-center gap-1 muted-text cursor-pointer">
            <input type="checkbox" checked={aliveOnly} onChange={(e) => onAliveOnlyChange(e.target.checked)} />
            仅看可用
          </label>
          <label className="text-xs flex items-center gap-1 muted-text cursor-pointer">
            <input type="checkbox" checked={liveOnly} onChange={(e) => onLiveOnlyChange(e.target.checked)} />
            仅看在线
          </label>
          <div className="relative">
            <Search className="h-3.5 w-3.5 absolute left-2.5 top-2 muted-text" />
            <input
              value={query}
              onChange={(e) => onQueryChange(e.target.value)}
              placeholder="搜索节点 / ASN"
              className="pl-8 pr-3 py-1.5 rounded-lg border border-[var(--border)] bg-[var(--surface-muted)] text-xs"
            />
          </div>
        </div>
      </div>

      {!coreReady ? (
        <div className="px-6 py-12 text-center space-y-3">
          <div className="text-sm font-medium">尚未启用评测内核</div>
          <div className="text-xs muted-text">请先在「内核与规则」中启用 sing-box 或 mihomo 内核后再执行节点评测。</div>
          <button
            type="button"
            onClick={onGoToRules}
            className="inline-flex items-center gap-1.5 rounded-xl bg-teal-700 hover:bg-teal-800 text-white px-4 py-2 text-xs font-semibold cursor-pointer"
          >
            <Settings2 className="h-3.5 w-3.5" />
            前往启用评测内核
          </button>
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead className="bg-[var(--surface-muted)] muted-text text-left">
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
                  <td colSpan={6} className="px-4 py-10 text-center space-y-3">
                    <div className="muted-text">暂无评测数据，可点击「立即评测」运行首次扫描。</div>
                    {!running && (
                      <button
                        type="button"
                        disabled={!adminUnlocked}
                        onClick={onStartRun}
                        className="inline-flex items-center gap-1.5 rounded-xl bg-teal-700 hover:bg-teal-800 disabled:opacity-45 text-white px-3.5 py-1.5 text-xs font-semibold cursor-pointer"
                      >
                        <Play className="h-3.5 w-3.5" />
                        立即评测
                      </button>
                    )}
                  </td>
                </tr>
              ) : (
                scores.slice(0, 200).map((n) => {
                  const sKey = groupTab || 'proxy';
                  const score = n.group_scores?.[sKey] ?? 0;
                  return (
                    <tr key={n.name} className="hover:bg-[var(--surface-muted)]/60">
                      <td className="px-4 py-2.5">
                        <div className="font-medium font-mono">{n.name}</div>
                        <div className="muted-text text-[11px]">
                          {n.proto.toUpperCase()}
                          {n.provider ? ` · ${n.provider}` : ''}
                        </div>
                      </td>
                      <td className="px-3 py-2.5">
                        <div>
                          {n.country_cf || '—'}
                          {n.country_ipinfo && n.country_ipinfo !== n.country_cf ? ` / ${n.country_ipinfo}` : ''}
                        </div>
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
      )}
      <div className="px-4 py-2.5 border-t border-[var(--border)] text-[11px] muted-text">
        说明：匿名探针仅验证连通性与非地区拒绝（401/403/404 属正常接口响应），不等同于登录态对话成功率。出口 IP 经 HMAC-SHA256 脱敏存储。
      </div>
    </div>
  );
}
