import { useEffect, useState } from 'react';
import { ArrowDown, ArrowUp, Cpu, Network, RefreshCw } from 'lucide-react';
import { apiFetch, formatBytes, formatRate, formatUptime, latencyTone } from '../api/client';
import { DualAreaChart } from '../components/SparkChart';
import { StatusBadge } from '../components/StatusBadge';
import { TopologyMap } from '../components/TopologyMap';
import type { LiveTick } from '../hooks/useSSE';
import type { MemorySample, OverviewResponse, TrafficSample } from '../types/api';

function Metric({ value }: { value: number | string }) {
  const [amount, unit] = String(value).split(' ');
  return <div className="metric">{amount} {unit && <span>{unit}</span>}</div>;
}

export function OverviewPage({
  overview,
  tick,
  onReload,
  visible,
  onGroups,
}: {
  overview: OverviewResponse | null;
  tick: LiveTick | null;
  onReload: () => void;
  onGroups: () => void;
  visible: boolean;
}) {
  const [windowSec, setWindowSec] = useState(1800);
  const [chartTab, setChartTab] = useState<'traffic' | 'memory'>('traffic');
  const [traffic, setTraffic] = useState<TrafficSample[]>([]);
  const [memory, setMemory] = useState<MemorySample[]>([]);

  const [historyError, setHistoryError] = useState(false);

  useEffect(() => {
    if (!visible) return;
    const controller = new AbortController();
    const { signal } = controller;
    let timer: number;
    setTraffic([]);
    setMemory([]);
    setHistoryError(false);
    async function refresh() {
      try {
        const result = await apiFetch<{ connected: boolean; samples: (TrafficSample | MemorySample)[] }>(
          `/api/${chartTab}/history?window_seconds=${windowSec}&max_points=120`, { signal },
        );
        if (signal.aborted) return;
        if (!result.connected) throw new Error();
        if (chartTab === 'traffic') setTraffic(result.samples as TrafficSample[]);
        else setMemory(result.samples as MemorySample[]);
        setHistoryError(false);
      } catch {
        if (!signal.aborted) setHistoryError(true);
      } finally {
        if (!signal.aborted) timer = window.setTimeout(refresh, 15000);
      }
    }
    void refresh();
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [windowSec, chartTab, visible]);

  const pending = !tick && !overview;
  const connected = tick ? tick.connected : overview?.connected ?? false;
  const runtime = connected ? tick?.runtime ?? overview?.runtime : undefined;
  const groups = (tick?.groups ?? overview?.groups ?? []).map(group => {
    const { tcp_member_id: id, tcp_member_name: name } = group.selection;
    if (!id || name !== id) return group;
    const resolved = overview?.groups?.find(g => g.id === group.id && g.selection.tcp_member_id === id);
    return resolved ?? { ...group, selection: { ...group.selection, tcp_member_name: '等待节点信息' } };
  });
  const outbounds = connected ? tick?.outbounds ?? overview?.outbounds ?? [] : [];
  const mem = connected ? tick?.memory ?? overview?.memory : undefined;
  const rankings = (connected && overview?.rankings) || { top_exits: [], top_domains: [], top_devices: [] };

  const health = groups.map(group => {
    const slot = group.selection.tcp_health;
    const latency = slot?.moving_avg_ms ?? slot?.latency_ms;
    const state = slot?.state;
    const priority = !state || state === 'unknown' ? 1 : state === 'healthy' ? 2 : 0;
    return { group, priority, latency };
  }).sort((a, b) => a.priority - b.priority || (b.latency ?? 0) - (a.latency ?? 0));

  const trafficPoints = traffic.map((s) => ({ at: s.at, a: s.download_bps, b: s.upload_bps }));
  const memoryPoints = memory.map((s) => ({ at: s.at, a: s.rss_bytes, b: s.kernel_ebpf_bytes }));

  return (
    <div className="space-y-4 sm:space-y-5">
      <div className="relative flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight">家庭网络总览</h1>
          <p className="text-xs muted-text mt-3 sm:mt-0.5">
            {connected
              ? `DAE 运行 ${formatUptime(runtime?.uptime_seconds)} · eBPF ${runtime?.datapath_health === 'healthy' ? '正常' : runtime?.datapath_health || '未知'} · 版本 ${overview?.dae_version || '—'}`
              : pending ? '正在连接 DAE…' : '实时数据不可用'}
          </p>
        </div>
        <button aria-label="刷新排名" onClick={onReload} className="max-sm:absolute max-sm:top-[-6px] max-sm:right-0 max-sm:min-h-11 max-sm:min-w-11 justify-center inline-flex items-center gap-1.5 rounded-xl px-3 py-1.5 text-xs font-medium pill-surface hover:border-[var(--accent)] cursor-pointer">
          <RefreshCw className="h-4 w-4" />
          <span className="hidden sm:inline">刷新排名</span>
        </button>
      </div>

      {!pending && !connected && (
        <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-sm text-amber-800 dark:text-amber-200">
          {tick?.error === 'stream'
            ? '实时通道已中断，正在尝试重新连接。'
            : '无法连接 DAE，请检查服务状态和设置中的 API 地址。如使用 SSH 隧道，请确认隧道已连接。'}
        </div>
      )}

      {/* 4 KPI Tiles */}
      <div className="metrics grid grid-cols-2 lg:grid-cols-4 gap-3 sm:gap-4">
        <div className="card p-4 sm:p-5">
          <div className="flex items-center justify-between text-xs muted-text">
            <span>实时下行</span>
            <ArrowDown className="h-4 w-4" />
          </div>
          <Metric value={runtime ? formatRate(runtime?.rates.download_bps) : '—'} />
          <div className="mt-1 text-xs muted-text">累计 {runtime ? formatBytes(runtime?.bytes.download) : '—'}</div>
        </div>

        <div className="card p-4 sm:p-5">
          <div className="flex items-center justify-between text-xs muted-text">
            <span>实时上行</span>
            <ArrowUp className="h-4 w-4 text-blue-500" />
          </div>
          <Metric value={runtime ? formatRate(runtime?.rates.upload_bps) : '—'} />
          <div className="mt-1 text-xs muted-text">累计 {runtime ? formatBytes(runtime?.bytes.upload) : '—'}</div>
        </div>

        <div className="card p-4 sm:p-5">
          <div className="flex items-center justify-between text-xs muted-text">
            <span>活跃连接</span>
            <Network className="h-4 w-4 text-[var(--accent)]" />
          </div>
          <Metric value={runtime?.connections.total ?? '—'} />
          <div className="mt-1 text-xs muted-text">TCP {runtime?.connections.tcp ?? '—'} · UDP {runtime?.connections.udp ?? '—'}</div>
        </div>

        <div className="card p-4 sm:p-5">
          <div className="flex items-center justify-between text-xs muted-text">
            <span>DAE 内存</span>
            <Cpu className="h-4 w-4 text-emerald-600" />
          </div>
          <Metric value={mem ? formatBytes(mem.rss_bytes) : '—'} />
          <div className="mt-1 text-xs muted-text">eBPF {mem ? formatBytes(mem.kernel_ebpf_bytes) : '—'}</div>
        </div>
      </div>

      <div className="grid gap-4 xl:grid-cols-[minmax(0,2fr)_minmax(18rem,1fr)]">
        {/* Dual-line Throughput / Memory Chart */}
        <section className="card min-w-0 p-4 sm:p-5">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
            <div className="segmented-track max-sm:w-full max-sm:[&>button]:flex-1 max-sm:[&>button]:justify-center" role="group" aria-label="图表指标">
              <button
                type="button"
                aria-pressed={chartTab === 'traffic'}
                onClick={() => setChartTab('traffic')}
                className={`segmented-item cursor-pointer ${chartTab === 'traffic' ? 'segmented-item-active' : ''}`}
              >
                速率走势
              </button>
              <button
                type="button"
                aria-pressed={chartTab === 'memory'}
                onClick={() => setChartTab('memory')}
                className={`segmented-item cursor-pointer ${chartTab === 'memory' ? 'segmented-item-active' : ''}`}
              >
                内存占用
              </button>
            </div>
            <div className="flex items-center gap-1.5 max-sm:w-full max-sm:[&>button]:flex-1">
              {[
                [300, '5 分钟'],
                [1800, '30 分钟'],
                [3600, '1 小时'],
              ].map(([sec, label]) => (
                <button
                  key={sec}
                  aria-pressed={windowSec === Number(sec)}
                  onClick={() => setWindowSec(Number(sec))}
                  className={`rounded-lg px-2.5 py-1 text-xs font-medium cursor-pointer ${
                    windowSec === Number(sec) ? 'bg-teal-700 text-white' : 'pill-surface muted-text hover:text-[var(--text)]'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>
          {historyError && <p role="status" className="text-xs muted-text mb-2">趋势更新失败，15 秒后自动重试。已有曲线为上次采样。</p>}
          {chartTab === 'traffic' ? (
            <DualAreaChart points={trafficPoints} labelA="下行" labelB="上行" unit="rate" />
          ) : (
            <DualAreaChart points={memoryPoints} labelA="RSS 进程" labelB="eBPF 内核" colorA="var(--accent)" colorB="var(--upload)" unit="bytes" />
          )}
        </section>

        <section className="card p-4 sm:p-5 min-w-0">
          <div className="flex items-center justify-between gap-2 flex-wrap">
            <h2 className="font-semibold">策略组健康</h2>
            <button className="text-sm font-medium text-[var(--accent)] cursor-pointer" onClick={onGroups}>全部节点 →</button>
          </div>
          <p className="mt-1 mb-3 text-xs muted-text">当前 TCP IPv4 节点 · 异常优先</p>
          {connected && health.length ? (
            <ul className="divide-y divide-[var(--border)]">
              {health.slice(0, 4).map(({ group, priority, latency }) => (
                <li key={group.id} className="flex items-center gap-2 justify-between py-2.5">
                  <div className="min-w-0">
                    <p className="text-sm font-semibold truncate">{group.name}</p>
                    <p className="text-xs muted-text truncate">{group.selection.tcp_member_name || '未选择'}</p>
                  </div>
                  <StatusBadge tone={priority === 0 ? 'bad' : priority === 1 ? 'neutral' : latency == null ? 'good' : latencyTone(latency)}>
                    {priority === 0 ? '异常' : priority === 1 ? '暂无样本' : latency == null ? '正常' : (latency >= 700 ? '高延迟' : latency >= 250 ? '偏慢' : '正常') + ' · ' + latency + ' ms'}
                  </StatusBadge>
                </li>
              ))}
            </ul>
          ) : <p className="text-sm muted-text">{connected ? '暂无策略组' : '等待连接'}</p>}
        </section>
      </div>

      {/* Topology Card */}
      {connected && (
        <section className="card p-4 sm:p-5">
          <div className="flex items-center flex-wrap gap-2 justify-between mb-3">
            <h2 className="font-semibold text-sm">实时流量拓扑{groups.length > 4 && <small className="muted-text"> · 前 4 组</small>}</h2>
            <StatusBadge tone="good">
              内核直通 {overview?.direct_stats ? formatBytes(overview.direct_stats.down_bytes) : '—'}
            </StatusBadge>
          </div>
          <TopologyMap connected={connected} runtime={runtime} groups={groups} outbounds={outbounds} topDevices={rankings.top_devices} />
        </section>
      )}

      {/* Outbounds & Rankings */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {[
          { title: '热门出口', items: rankings.top_exits },
          { title: '活跃域名', items: rankings.top_domains },
          { title: '活跃设备', items: rankings.top_devices },
        ].map((box) => {
          const max = Math.max(1, ...box.items.map((x) => x.count));
          return (
            <section key={box.title} className="card p-4 sm:p-5">
              <h3 className="font-semibold text-sm mb-3">{box.title}</h3>
              {box.items.length === 0 ? (
                <p className="text-xs muted-text">暂无活跃样本</p>
              ) : (
                <div className="space-y-2.5">
                  {box.items.map((item) => (
                    <div key={item.name} className="space-y-1">
                      <div className="flex items-center justify-between text-xs gap-2">
                        <span className="truncate font-medium">{item.name}</span>
                        <span className="muted-text shrink-0">{item.count}</span>
                      </div>
                      <div className="h-1.5 w-full rounded-full bg-[var(--surface-muted)] overflow-hidden">
                        <div className="h-full rounded-full bg-teal-600/80" style={{ width: `${(item.count / max) * 100}%` }} />
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </section>
          );
        })}
      </div>

      {/* Outbound Counters */}
      {outbounds.length > 0 && (
        <section className="card p-4 sm:p-5 overflow-x-auto">
          <h3 className="font-semibold text-sm mb-3">出站策略累计统计</h3>
          <table className="w-full text-left text-xs min-w-[560px]">
            <thead>
              <tr className="border-b border-[var(--border)] muted-text">
                <th className="py-2 pr-3 font-medium">策略组</th>
                <th className="py-2 px-3 font-medium">活跃</th>
                <th className="py-2 px-3 font-medium">下行流量</th>
                <th className="py-2 px-3 font-medium">上行流量</th>
                <th className="py-2 pl-3 font-medium text-right">错误数</th>
              </tr>
            </thead>
            <tbody>
              {outbounds.map((o) => (
                <tr key={o.name} className="border-b border-[var(--border)]/60 last:border-0">
                  <td className="py-2.5 pr-3 font-semibold">{o.name}</td>
                  <td className="py-2.5 px-3">{o.active_connections}</td>
                  <td className="py-2.5 px-3">{formatBytes(o.download_bytes)}</td>
                  <td className="py-2.5 px-3">{formatBytes(o.upload_bytes)}</td>
                  <td className="py-2.5 pl-3 text-right">
                    <StatusBadge tone={o.errors > 0 ? 'warn' : 'good'}>{o.errors}</StatusBadge>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}
    </div>
  );
}
