import { useEffect, useState } from 'react';
import { ArrowDown, ArrowUp, Cpu, Network, RefreshCw } from 'lucide-react';
import { apiFetch, formatBytes, formatRate, formatUptime } from '../api/client';
import { DualAreaChart } from '../components/SparkChart';
import { StatusBadge } from '../components/StatusBadge';
import { TopologyMap } from '../components/TopologyMap';
import type { LiveTick } from '../hooks/useSSE';
import type { MemorySample, OverviewResponse, TrafficSample } from '../types/api';

export function OverviewPage({
  overview,
  tick,
  onReload,
}: {
  overview: OverviewResponse | null;
  tick: LiveTick | null;
  onReload: () => void;
}) {
  const [windowSec, setWindowSec] = useState(1800);
  const [chartTab, setChartTab] = useState<'traffic' | 'memory'>('traffic');
  const [traffic, setTraffic] = useState<TrafficSample[]>([]);
  const [memory, setMemory] = useState<MemorySample[]>([]);

  useEffect(() => {
    apiFetch<{ samples: TrafficSample[] }>(`/api/traffic/history?window_seconds=${windowSec}&max_points=120`)
      .then((r) => setTraffic(r.samples || []))
      .catch(() => {});
    apiFetch<{ samples: MemorySample[] }>(`/api/memory/history?window_seconds=${windowSec}&max_points=120`)
      .then((r) => setMemory(r.samples || []))
      .catch(() => {});
  }, [windowSec]);

  const connected = tick ? tick.connected : overview?.connected ?? false;
  const runtime = tick?.runtime ?? overview?.runtime;
  const groups = tick?.groups ?? overview?.groups ?? [];
  const outbounds = tick?.outbounds ?? overview?.outbounds ?? [];
  const mem = tick?.memory ?? overview?.memory;
  const rankings = overview?.rankings ?? { top_exits: [], top_domains: [], top_devices: [] };

  const trafficPoints = traffic.map((s) => ({ at: s.at, a: s.download_bps, b: s.upload_bps }));
  const memoryPoints = memory.map((s) => ({ at: s.at, a: s.rss_bytes, b: s.kernel_ebpf_bytes }));

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight">家庭网络总览</h1>
          <p className="text-xs muted-text mt-0.5">
            {connected
              ? `DAE 运行 ${formatUptime(runtime?.uptime_seconds)} · eBPF ${runtime?.datapath_health || 'active'} · 版本 ${overview?.dae_version || '—'}`
              : overview?.error || '正在连接路由器 DAE 控制面…'}
          </p>
        </div>
        <button onClick={onReload} className="inline-flex items-center gap-1.5 rounded-xl px-3 py-1.5 text-xs font-medium pill-surface hover:border-[var(--accent)] cursor-pointer">
          <RefreshCw className="h-3.5 w-3.5" />
          刷新排名
        </button>
      </div>

      {!connected && (
        <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-sm text-amber-800 dark:text-amber-200">
          路由器 DAE 实时通道当前离线，请检查 Mint SSH 隧道（<code className="font-mono">daepulse-tunnel.service</code>）。历史趋势巡检与审计日志仍可正常查看。
        </div>
      )}

      {/* 4 KPI Tiles */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 sm:gap-4">
        <div className="rounded-2xl bg-gradient-to-br from-teal-900 to-teal-700 p-4 sm:p-5 text-white shadow-sm">
          <div className="flex items-center justify-between text-xs text-teal-100/85">
            <span>实时下行</span>
            <ArrowDown className="h-4 w-4" />
          </div>
          <div className="mt-2 text-2xl sm:text-3xl font-bold tracking-tight">{formatRate(runtime?.rates.download_bps)}</div>
          <div className="mt-1 text-xs text-teal-100/80">累计 {formatBytes(runtime?.bytes.download)}</div>
        </div>

        <div className="card p-4 sm:p-5">
          <div className="flex items-center justify-between text-xs muted-text">
            <span>实时上行</span>
            <ArrowUp className="h-4 w-4 text-blue-500" />
          </div>
          <div className="mt-2 text-2xl sm:text-3xl font-bold tracking-tight">{formatRate(runtime?.rates.upload_bps)}</div>
          <div className="mt-1 text-xs muted-text">累计 {formatBytes(runtime?.bytes.upload)}</div>
        </div>

        <div className="card p-4 sm:p-5">
          <div className="flex items-center justify-between text-xs muted-text">
            <span>活跃连接</span>
            <Network className="h-4 w-4 text-[var(--accent)]" />
          </div>
          <div className="mt-2 text-2xl sm:text-3xl font-bold tracking-tight">{runtime?.connections.total ?? '—'}</div>
          <div className="mt-1 text-xs muted-text">TCP {runtime?.connections.tcp ?? 0} · UDP {runtime?.connections.udp ?? 0}</div>
        </div>

        <div className="card p-4 sm:p-5">
          <div className="flex items-center justify-between text-xs muted-text">
            <span>DAE 内存</span>
            <Cpu className="h-4 w-4 text-emerald-600" />
          </div>
          <div className="mt-2 text-2xl sm:text-3xl font-bold tracking-tight">{mem ? formatBytes(mem.rss_bytes) : '—'}</div>
          <div className="mt-1 text-xs muted-text">eBPF {mem ? formatBytes(mem.kernel_ebpf_bytes) : '—'}</div>
        </div>
      </div>

      {/* Topology Card */}
      <section className="card p-4 sm:p-5">
        <div className="flex items-center justify-between mb-3">
          <h2 className="font-semibold text-sm">实时流量拓扑</h2>
          <StatusBadge tone={connected ? 'good' : 'neutral'}>
            内核直通 {overview?.direct_stats ? formatBytes(overview.direct_stats.down_bytes) : '—'}
          </StatusBadge>
        </div>
        <TopologyMap connected={connected} runtime={runtime} groups={groups} outbounds={outbounds} topDevices={rankings.top_devices} />
      </section>

      {/* Dual-line Throughput / Memory Chart */}
      <section className="card p-4 sm:p-5">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
          <div className="segmented-track" role="tablist" aria-label="图表指标">
            <button
              type="button"
              role="tab"
              aria-selected={chartTab === 'traffic'}
              onClick={() => setChartTab('traffic')}
              className={`segmented-item cursor-pointer ${chartTab === 'traffic' ? 'segmented-item-active' : ''}`}
            >
              速率走势
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={chartTab === 'memory'}
              onClick={() => setChartTab('memory')}
              className={`segmented-item cursor-pointer ${chartTab === 'memory' ? 'segmented-item-active' : ''}`}
            >
              内存占用
            </button>
          </div>
          <div className="flex items-center gap-1.5">
            {[
              [300, '5 分钟'],
              [1800, '30 分钟'],
              [3600, '1 小时'],
            ].map(([sec, label]) => (
              <button
                key={sec}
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
        {chartTab === 'traffic' ? (
          <DualAreaChart points={trafficPoints} labelA="下行" labelB="上行" unit="rate" />
        ) : (
          <DualAreaChart points={memoryPoints} labelA="RSS 进程" labelB="eBPF 内核" colorA="#0d9488" colorB="#d97706" unit="bytes" />
        )}
      </section>

      {/* Outbounds & Rankings */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {[
          { title: 'Top 出口节点', items: rankings.top_exits },
          { title: 'Top 活跃域名', items: rankings.top_domains },
          { title: 'Top 家庭设备', items: rankings.top_devices },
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
