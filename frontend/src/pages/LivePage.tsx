import { useEffect, useMemo, useRef, useState } from 'react';
import { Pause, Play, RefreshCw, Search, Trash2, Zap } from 'lucide-react';
import { apiFetch, formatBytes, formatTime } from '../api/client';
import { StatusBadge } from '../components/StatusBadge';
import type { ConnectionItem, DnsCacheEntry, DnsLogRecord, FlowItem } from '../types/api';

type TabId = 'connections' | 'flows' | 'dns' | 'trace';

export function LivePage({ adminUnlocked }: { adminUnlocked: boolean }) {
  const [tab, setTab] = useState<TabId>('connections');
  const [paused, setPaused] = useState(false);
  const [search, setSearch] = useState('');
  const [network, setNetwork] = useState('all');
  const [groupFilter, setGroupFilter] = useState('all');
  const [deviceFilter, setDeviceFilter] = useState('all');
  const [conns, setConns] = useState<ConnectionItem[]>([]);
  const [flows, setFlows] = useState<FlowItem[]>([]);
  const [dnsLogs, setDnsLogs] = useState<DnsLogRecord[]>([]);
  const [dnsCache, setDnsCache] = useState<DnsCacheEntry[]>([]);
  const [dnsFilter, setDnsFilter] = useState<'all' | 'error' | 'uncached' | 'ptr'>('all');
  const [dnsQueryDomain, setDnsQueryDomain] = useState('www.baidu.com');
  const [dnsCacheMode, setDnsCacheMode] = useState<'normal' | 'bypass'>('normal');
  const [dnsQueryResult, setDnsQueryResult] = useState<Record<string, unknown> | null>(null);
  const [msg, setMsg] = useState<string>('');

  // Routing trace state
  const [traceNet, setTraceNet] = useState<'tcp' | 'udp'>('tcp');
  const [traceDomain, setTraceDomain] = useState('www.google.com');
  const [tracePort, setTracePort] = useState('443');
  const [traceSrc, setTraceSrc] = useState('');
  const [traceRes, setTraceRes] = useState<Record<string, unknown> | null>(null);

  // Live SSE logs
  const [logs, setLogs] = useState<{ ts: string; level: string; message: string; fields?: Record<string, unknown> }[]>([]);
  const [logLevel, setLogLevel] = useState<'all' | 'warn' | 'error'>('all');
  const [logPaused, setLogPaused] = useState(false);
  const logPausedRef = useRef(false);
  logPausedRef.current = logPaused;

  const flash = (s: string) => {
    setMsg(s);
    window.setTimeout(() => setMsg(''), 3000);
  };

  useEffect(() => {
    const fetchActive = () => {
      if (paused) return;
      if (tab === 'connections') {
        apiFetch<{ connections: ConnectionItem[] }>('/api/connections?limit=500')
          .then((r) => setConns(r.connections || []))
          .catch(() => {});
      } else if (tab === 'flows') {
        apiFetch<{ flows: FlowItem[] }>('/api/flows?limit=200')
          .then((r) => setFlows(r.flows || []))
          .catch(() => {});
      } else if (tab === 'dns') {
        apiFetch<{ records: DnsLogRecord[] }>('/api/dns/log?limit=200')
          .then((r) => setDnsLogs(r.records || []))
          .catch(() => {});
        apiFetch<{ entries: DnsCacheEntry[] }>('/api/dns/cache?limit=100')
          .then((r) => setDnsCache(r.entries || []))
          .catch(() => {});
      }
    };
    fetchActive();
    const timer = window.setInterval(fetchActive, 2500);
    return () => window.clearInterval(timer);
  }, [tab, paused]);

  useEffect(() => {
    if (tab !== 'trace') return;
    const es = new EventSource('/api/logs/stream');
    es.addEventListener('log', (ev) => {
      if (logPausedRef.current) return;
      try {
        const entry = JSON.parse((ev as MessageEvent).data);
        setLogs((prev) => [entry, ...prev].slice(0, 150));
      } catch {
        // ignore
      }
    });
    return () => es.close();
  }, [tab]);

  const groupChoices = useMemo(() => {
    const set = new Set<string>();
    conns.forEach((c) => {
      if (c.outbound) set.add(c.outbound);
    });
    return Array.from(set).sort();
  }, [conns]);

  const deviceChoices = useMemo(() => {
    const set = new Set<string>();
    conns.forEach((c) => set.add(c.device_name));
    return Array.from(set).sort();
  }, [conns]);

  const visibleConns = useMemo(() => {
    const q = search.trim().toLowerCase();
    return conns.filter((c) => {
      if (network !== 'all' && c.network !== network) return false;
      if (groupFilter !== 'all' && c.outbound !== groupFilter) return false;
      if (deviceFilter !== 'all' && c.device_name !== deviceFilter) return false;
      if (q) {
        const hay = `${c.domain || ''} ${c.dst} ${c.device_name} ${c.outbound || ''} ${c.chain.map((x) => x.name).join(' ')}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [conns, search, groupFilter, deviceFilter, network]);

  const visibleDns = useMemo(() => {
    const q = search.trim().toLowerCase();
    return dnsLogs.filter((r) => {
      if (dnsFilter === 'error' && r.status === 'NOERROR') return false;
      if (dnsFilter === 'uncached' && r.cached) return false;
      if (dnsFilter === 'ptr' && r.type !== 'PTR') return false;
      if (q && !`${r.domain} ${r.device_name} ${r.upstream || ''}`.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [dnsLogs, dnsFilter, search]);

  const visibleLogs = useMemo(() => {
    return logs.filter((l) => {
      if (logLevel === 'warn') return l.level === 'warn' || l.level === 'error';
      if (logLevel === 'error') return l.level === 'error';
      return true;
    });
  }, [logs, logLevel]);

  const closeConn = async (id: string) => {
    try {
      await apiFetch(`/api/connections/${id}`, { method: 'DELETE' });
      setConns((prev) => prev.filter((c) => c.id !== id));
      flash('已断开连接');
    } catch (err) {
      flash(err instanceof Error ? err.message : '断开失败');
    }
  };

  const flushCache = async () => {
    try {
      const r = await apiFetch<{ result?: { deleted?: number } }>('/api/dns/cache/flush', { method: 'POST' });
      flash(`DNS 缓存已清理（删除 ${r.result?.deleted ?? 0} 条）`);
      setDnsCache([]);
    } catch (err) {
      flash(err instanceof Error ? err.message : '清理失败');
    }
  };

  const runDnsQuery = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const res = await apiFetch<Record<string, unknown>>('/api/dns/query', {
        method: 'POST',
        body: JSON.stringify({ domain: dnsQueryDomain.trim(), cache_mode: dnsCacheMode }),
      });
      setDnsQueryResult(res);
    } catch (err) {
      setDnsQueryResult({ error: err instanceof Error ? err.message : '查询失败' });
    }
  };

  const runTrace = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const payload: Record<string, unknown> = { network: traceNet, domain: traceDomain.trim() };
      const port = Number(tracePort);
      if (port >= 1 && port <= 65535) payload.dst_port = port;
      if (traceSrc.trim()) payload.src_ip = traceSrc.trim();
      const res = await apiFetch<Record<string, unknown>>('/api/routing/trace', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      setTraceRes(res);
    } catch (err) {
      setTraceRes({ error: err instanceof Error ? err.message : '追踪失败' });
    }
  };

  const evals = (traceRes as { evaluations?: { rules?: { rule_id: string; expression: string; result: string }[] }[] } | null)?.evaluations;
  const traceRules = evals?.[0]?.rules || [];

  return (
    <div className="space-y-4">
      <div className="compact-heading flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight">实时诊断台</h1>
          <p className="text-xs muted-text mt-0.5">查看当前连接、最近 15 分钟的短流和路由日志。</p>
        </div>
        <div className="flex items-center gap-2">
          {tab !== 'trace' && (
            <button
              onClick={() => setPaused((p) => !p)}
              className={`inline-flex items-center gap-1.5 rounded-xl px-3 py-1.5 text-xs font-medium cursor-pointer ${
                paused ? 'bg-amber-500/20 text-amber-800 dark:text-amber-200 border border-amber-500/30' : 'pill-surface'
              }`}
            >
              {paused ? <Play className="h-3.5 w-3.5" /> : <Pause className="h-3.5 w-3.5" />}
              {paused ? '已冻结' : '暂停'}
            </button>
          )}
        </div>
      </div>

      {msg && <div className="rounded-xl bg-teal-500/12 border border-teal-500/25 px-4 py-2 text-xs text-teal-800 dark:text-teal-200">{msg}</div>}

      {/* 4-Tab Bar */}
      <div className="grid grid-cols-2 sm:flex sm:flex-wrap gap-1.5 p-1 rounded-xl pill-surface sm:w-fit">
        {([
          ['connections', '活跃连接'],
          ['flows', '历史短流'],
          ['dns', 'DNS 监视'],
          ['trace', '追踪与日志'],
        ] as [TabId, string][]).map(([id, label]) => (
          <button
            key={id}
            onClick={() => setTab(id)}
            className={`rounded-lg px-3.5 py-1.5 text-xs font-medium cursor-pointer ${
              tab === id ? 'bg-[var(--surface)] text-[var(--accent)] shadow-xs' : 'muted-text hover:text-[var(--text)]'
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {/* Connections Tab */}
      {tab === 'connections' && (
        <section className="card p-4 space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative flex-1 min-w-[180px] max-sm:basis-full sm:max-w-xs">
              <Search className="h-3.5 w-3.5 muted-text absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="筛选域名、设备、节点…"
                className="w-full rounded-lg border border-[var(--border)] bg-[var(--surface-muted)] pl-8 pr-3 py-1.5 text-xs outline-none focus:border-[var(--accent)]"
              />
            </div>
            <select aria-label="协议" value={network} onChange={e => setNetwork(e.target.value)} className="rounded-lg pill-surface px-2.5 py-1.5 text-xs">
              <option value="all">全部协议</option><option value="tcp">TCP</option><option value="udp">UDP</option>
            </select>
            <select aria-label="分组" value={groupFilter} onChange={(e) => setGroupFilter(e.target.value)} className="rounded-lg border border-[var(--border)] bg-[var(--surface-muted)] px-2.5 py-1.5 text-xs">
              <option value="all">全部分组</option>
              {groupChoices.map((g) => <option key={g} value={g}>{g}</option>)}
            </select>
            <select aria-label="设备" value={deviceFilter} onChange={(e) => setDeviceFilter(e.target.value)} className="rounded-lg border border-[var(--border)] bg-[var(--surface-muted)] px-2.5 py-1.5 text-xs">
              <option value="all">全部设备</option>
              {deviceChoices.map((d) => <option key={d} value={d}>{d}</option>)}
            </select>
            <span className="ml-auto text-xs muted-text">{visibleConns.length > 120 ? "显示前 120 / " : ""}{visibleConns.length} 条</span>
          </div>

          <div className="overflow-x-auto">
            <table className="connections w-full text-left text-xs sm:min-w-[760px]">
              <thead>
                <tr className="border-b border-[var(--border)] muted-text">
                  <th className="py-2 pr-2 font-medium">设备</th>
                  <th className="py-2 px-2 font-medium">目标</th>
                  <th className="py-2 px-2 font-medium">协议</th>
                  <th className="py-2 px-2 font-medium">链路</th>
                  <th className="py-2 px-2 font-medium">下载 / 上传</th>
                  {adminUnlocked && <th className="py-2 pl-2 font-medium text-right">操作</th>}
                </tr>
              </thead>
              <tbody>
                {visibleConns.slice(0, 120).map((c) => (
                  <tr key={c.id} className="border-b border-[var(--border)]/60 last:border-0 hover:bg-[var(--surface-muted)]/60">
                    <td className="py-2 pr-2 font-medium whitespace-nowrap">{c.device_name}</td>
                    <td className="py-2 px-2 sm:max-w-[260px] sm:truncate max-sm:break-all" title={c.domain || c.dst}>{c.domain || c.dst}</td>
                    <td className="py-2 px-2"><StatusBadge tone={c.network === 'tcp' ? 'accent' : 'warn'}>{c.network.toUpperCase()}</StatusBadge></td>
                    <td className="py-2 px-2 muted-text truncate max-w-[220px]">{c.chain.map((x) => x.name).join(' → ') || c.outbound || '—'}</td>
                    <td className="py-2 px-2 whitespace-nowrap">↓ {formatBytes(c.download_bytes)} · ↑ {formatBytes(c.upload_bytes)}</td>
                    {adminUnlocked && (
                      <td className="py-2 pl-2 text-right">
                        <button onClick={() => closeConn(c.id)} className="rounded-md p-1 muted-text hover:text-rose-600 cursor-pointer" title="断开连接" aria-label={`断开到 ${c.domain || c.dst} 的连接`}>
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* Flows Tab */}
      {tab === 'flows' && (
        <section className="card p-4 overflow-x-auto">
          <p className="text-xs muted-text mb-3">保留最近约 15 分钟已结束/活跃短流记录，便于排查瞬间失败请求。</p>
          <table className="w-full text-left text-xs min-w-[720px]">
            <thead>
              <tr className="border-b border-[var(--border)] muted-text">
                <th className="py-2 pr-2 font-medium">时间</th>
                <th className="py-2 px-2 font-medium">设备</th>
                <th className="py-2 px-2 font-medium">目标</th>
                <th className="py-2 px-2 font-medium">链路</th>
                <th className="py-2 pl-2 font-medium text-right">状态</th>
              </tr>
            </thead>
            <tbody>
              {flows.slice(0, 120).map((f) => (
                <tr key={f.id} className="border-b border-[var(--border)]/60 last:border-0">
                  <td className="py-2 pr-2 whitespace-nowrap muted-text">{formatTime(f.started_at)}</td>
                  <td className="py-2 px-2 whitespace-nowrap font-medium">{f.device_name}</td>
                  <td className="py-2 px-2 truncate max-w-[260px]">{f.domain || f.dst}</td>
                  <td className="py-2 px-2 muted-text truncate max-w-[240px]">{f.chain.map((x) => x.name).join(' → ') || f.outbound || '—'}</td>
                  <td className="py-2 pl-2 text-right"><StatusBadge tone={f.state === 'closed' ? 'neutral' : 'good'}>{f.state}</StatusBadge></td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}

      {/* DNS Tab */}
      {tab === 'dns' && (
        <div className="space-y-4">
          <section className="card p-4">
            {adminUnlocked ? (<form onSubmit={runDnsQuery} className="flex flex-wrap items-center gap-2">
              <input
                value={dnsQueryDomain}
                onChange={(e) => setDnsQueryDomain(e.target.value)}
                placeholder="输入域名进行实时 DNS 解析测试…"
                className="flex-1 min-w-[200px] rounded-lg border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-1.5 text-xs outline-none focus:border-[var(--accent)]"
              />
              <select value={dnsCacheMode} onChange={(e) => setDnsCacheMode(e.target.value as 'normal' | 'bypass')} className="rounded-lg border border-[var(--border)] bg-[var(--surface-muted)] px-2.5 py-1.5 text-xs">
                <option value="normal">正常（含缓存）</option>
                <option value="bypass">绕过缓存</option>
              </select>
              <button type="submit" className="inline-flex items-center gap-1 rounded-lg bg-teal-700 px-3 py-1.5 text-xs font-medium text-white cursor-pointer">
                <Zap className="h-3.5 w-3.5" />
                查询
              </button>
              {adminUnlocked && (
                <button type="button" onClick={flushCache} className="rounded-lg px-3 py-1.5 text-xs font-medium border border-rose-500/30 text-rose-600 dark:text-rose-300 cursor-pointer">
                  清空 DNS 缓存 ({dnsCache.length})
                </button>
              )}
            </form>) : <p className="text-xs muted-text">此操作需要管理员权限。</p>}
            {dnsQueryResult && (
              <pre className="mt-3 rounded-xl bg-[var(--surface-muted)] p-3 text-[11px] overflow-x-auto max-h-56">
                {JSON.stringify(dnsQueryResult, null, 2)}
              </pre>
            )}
          </section>

          <section className="card p-4 space-y-3 overflow-x-auto">
            <div className="flex flex-wrap items-center gap-2">
              {([
                ['all', '全部'],
                ['error', '异常'],
                ['uncached', '未命中缓存'],
                ['ptr', 'PTR 反查'],
              ] as const).map(([k, label]) => (
                <button
                  key={k}
                  onClick={() => setDnsFilter(k)}
                  className={`rounded-lg px-2.5 py-1 text-xs font-medium cursor-pointer ${dnsFilter === k ? 'bg-teal-700 text-white' : 'pill-surface muted-text'}`}
                >
                  {label}
                </button>
              ))}
              <input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="过滤域名/设备…"
                className="ml-auto rounded-lg border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-1 text-xs outline-none"
              />
            </div>
            <table className="w-full text-left text-xs min-w-[700px]">
              <thead>
                <tr className="border-b border-[var(--border)] muted-text">
                  <th className="py-2 pr-2 font-medium">时间</th>
                  <th className="py-2 px-2 font-medium">设备</th>
                  <th className="py-2 px-2 font-medium">域名</th>
                  <th className="py-2 px-2 font-medium">类型</th>
                  <th className="py-2 px-2 font-medium">上游</th>
                  <th className="py-2 pl-2 font-medium text-right">状态 / 耗时</th>
                </tr>
              </thead>
              <tbody>
                {visibleDns.slice(0, 120).map((r) => (
                  <tr key={r.id} className="border-b border-[var(--border)]/60 last:border-0">
                    <td className="py-2 pr-2 whitespace-nowrap muted-text">{formatTime(r.observed_at)}</td>
                    <td className="py-2 px-2 whitespace-nowrap">{r.device_name}</td>
                    <td className="py-2 px-2 truncate max-w-[240px]">{r.domain}</td>
                    <td className="py-2 px-2">{r.type}</td>
                    <td className="py-2 px-2 muted-text truncate max-w-[180px]">{r.cached ? '缓存命中' : r.upstream || '—'}</td>
                    <td className="py-2 pl-2 text-right whitespace-nowrap">
                      <StatusBadge tone={r.status === 'NOERROR' ? 'good' : 'bad'}>
                        {r.status} · {r.elapsed_ms} ms
                      </StatusBadge>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>
        </div>
      )}

      {/* Routing Trace & Live Logs */}
      {tab === 'trace' && (
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
          <section className="card p-4 space-y-3">
            <h2 className="font-semibold text-sm">路由模拟追踪（不发真实流量）</h2>
            {adminUnlocked ? (<form onSubmit={runTrace} className="grid grid-cols-2 gap-2 text-xs">
              <input value={traceDomain} onChange={(e) => setTraceDomain(e.target.value)} placeholder="域名，如 www.google.com" className="col-span-2 rounded-lg border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-1.5 outline-none" />
              <select value={traceNet} onChange={(e) => setTraceNet(e.target.value as 'tcp' | 'udp')} className="rounded-lg border border-[var(--border)] bg-[var(--surface-muted)] px-2.5 py-1.5">
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
              </select>
              <input value={tracePort} onChange={(e) => setTracePort(e.target.value)} placeholder="端口 443" className="rounded-lg border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-1.5 outline-none" />
              <input value={traceSrc} onChange={(e) => setTraceSrc(e.target.value)} placeholder="源 IP（可选）" className="rounded-lg border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-1.5 outline-none" />
              <button type="submit" className="inline-flex items-center justify-center gap-1 rounded-lg bg-teal-700 px-3 py-1.5 font-medium text-white cursor-pointer">
                <RefreshCw className="h-3.5 w-3.5" />
                模拟追踪
              </button>
            </form>) : <p className="text-xs muted-text">此操作需要管理员权限。</p>}
            <div className="max-h-[420px] overflow-y-auto space-y-1.5">
              {traceRules.map((r) => (
                <div
                  key={r.rule_id}
                  className={`rounded-lg border px-3 py-2 text-[11px] font-mono break-all ${
                    r.result === 'matched'
                      ? 'border-emerald-500/40 bg-emerald-500/12 text-emerald-800 dark:text-emerald-200'
                      : 'border-[var(--border)] bg-[var(--surface-muted)] muted-text'
                  }`}
                >
                  <div className="flex justify-between gap-2 mb-0.5 font-sans">
                    <span className="font-semibold">{r.rule_id}</span>
                    <span>{r.result}</span>
                  </div>
                  {r.expression}
                </div>
              ))}
              {traceRes && !traceRules.length && (
                <pre className="text-[11px] rounded-lg bg-[var(--surface-muted)] p-3 overflow-x-auto">{JSON.stringify(traceRes, null, 2)}</pre>
              )}
            </div>
          </section>

          <section className="card p-4 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <h2 className="font-semibold text-sm">DAE 实时日志流</h2>
              <div className="flex items-center gap-1.5">
                {(['all', 'warn', 'error'] as const).map((lv) => (
                  <button
                    key={lv}
                    onClick={() => setLogLevel(lv)}
                    className={`rounded-md px-2 py-1 text-[11px] cursor-pointer ${logLevel === lv ? 'bg-teal-700 text-white' : 'pill-surface muted-text'}`}
                  >
                    {lv}
                  </button>
                ))}
                <button onClick={() => setLogPaused((p) => !p)} className="rounded-md px-2 py-1 text-[11px] pill-surface cursor-pointer">
                  {logPaused ? '继续' : '冻结'}
                </button>
              </div>
            </div>
            <div className="max-h-[460px] overflow-y-auto space-y-1.5 font-mono text-[11px]">
              {visibleLogs.length === 0 && <div className="muted-text text-xs font-sans">等待实时日志事件…</div>}
              {visibleLogs.map((l, idx) => (
                <div key={`${l.ts}-${idx}`} className="rounded-lg bg-[var(--surface-muted)] px-2.5 py-1.5 border border-[var(--border)]/60">
                  <div className="flex items-center gap-2">
                    <span className="muted-text">{formatTime(l.ts)}</span>
                    <StatusBadge tone={l.level === 'error' ? 'bad' : l.level === 'warn' ? 'warn' : 'neutral'}>{l.level}</StatusBadge>
                    <span className="font-sans text-[var(--text)]">{l.message}</span>
                  </div>
                  {l.fields && Object.keys(l.fields).length > 0 && (
                    <div className="mt-0.5 muted-text break-all">{JSON.stringify(l.fields)}</div>
                  )}
                </div>
              ))}
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
