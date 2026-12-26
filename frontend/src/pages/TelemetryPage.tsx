import { useEffect, useMemo, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import { apiFetch, formatTime } from '../api/client';
import { LatencyScatterChart } from '../components/SparkChart';
import { StatusBadge } from '../components/StatusBadge';
import type { ProbeRow, TelemetrySummary } from '../types/api';

const SERVICE_NAMES: Record<string, string> = {
  chatgpt: 'ChatGPT',
  openai_api: 'OpenAI API',
  openai_auth: 'OpenAI 登录',
  google: 'Google',
  control: '百度对照',
  gemini: 'Gemini',
  agy: 'agy 接口',
  gstatic: 'gstatic',
};

export function TelemetryPage({
  adminUnlocked,
  summary,
  onReload,
}: {
  adminUnlocked: boolean;
  summary: TelemetrySummary | null;
  onReload: () => void;
}) {
  const [probes, setProbes] = useState<ProbeRow[]>([]);
  const [sinceMs, setSinceMs] = useState<number>(0);
  const [expected, setExpected] = useState<Record<string, number>>({});
  const [service, setService] = useState('chatgpt');
  const [hours, setHours] = useState<0 | 24 | 168>(0);
  const [refreshing, setRefreshing] = useState(false);
  const [note, setNote] = useState('');

  useEffect(() => {
    apiFetch<{ probes: ProbeRow[]; since: number | null; expected: Record<string, number> }>('/api/telemetry/probes')
      .then((r) => {
        setProbes(r.probes || []);
        setSinceMs(r.since || Date.now() - 86400000);
        setExpected(r.expected || {});
      })
      .catch(() => {});
  }, [summary?.generated_at]);

  const triggerRefresh = async () => {
    setRefreshing(true);
    setNote('');
    try {
      const r = await apiFetch<{ ok: boolean; message: string }>('/api/actions/refresh', { method: 'POST' });
      setNote(r.ok ? '巡检已刷新完成' : `刷新失败：${r.message}`);
      onReload();
    } catch (err) {
      setNote(err instanceof Error ? err.message : '触发失败');
    } finally {
      setRefreshing(false);
    }
  };

  const nowMs = Date.now();
  const startMs = hours ? nowMs - hours * 3600000 : sinceMs || nowMs - 86400000;
  const rows = useMemo(
    () => probes.filter((p) => p.service === service && p.at >= startMs && p.at <= nowMs),
    [probes, service, startMs, nowMs],
  );
  const expCode = expected[service] ?? 200;
  const goodMs = useMemo(() => rows.filter((r) => r.code === expCode).map((r) => r.ms).sort((a, b) => a - b), [rows, expCode]);
  const pct = (p: number) => (goodMs.length ? `${goodMs[Math.ceil(goodMs.length * p) - 1]} ms` : '—');

  const yesterday = new Date(nowMs);
  yesterday.setDate(yesterday.getDate() - 1);
  const until = yesterday.getTime();
  yesterday.setHours(0, 0, 0, 0);
  const midnight = new Date(nowMs).setHours(0, 0, 0, 0);
  const sameService = probes.filter(p => p.service === service);
  const successes = (from: number, to: number) => {
    const samples = sameService.filter(p => p.at >= from && p.at <= to);
    return samples.length ? `${samples.filter(p => p.code === expCode).length}/${samples.length}` : '暂无样本';
  };

  if (!summary) return <p role="status">正在读取巡检数据…</p>;
  if (!summary.enabled) {
    return (
      <div className="card p-6 text-sm muted-text">
        <h1 className="text-[var(--text)] mb-4">趋势与巡检</h1>
        <h2 className="text-[var(--text)] font-semibold mb-2">尚未启用巡检</h2>
        <p>启用后可查看探测耗时、昨日同期对比和选路记录。</p>
        <p className="mt-3">请管理员在 config.yaml 中配置巡检数据源并启用 telemetry.enabled。</p>
      </div>
    );
  }

  const cur = summary.current;
  const dnsOk = cur ? Object.values(cur.dns).filter(Boolean).length : 0;
  const sitesOk = cur ? cur.sites.filter((s) => s.code === s.expected).length : 0;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight">趋势与巡检</h1>
          <p className="text-xs muted-text mt-0.5">
            {cur ? `巡检时间 ${formatTime(cur.at, true)} · 共 ${summary.snapshot_count || 0} 份快照` : '等待巡检快照'}
            {summary.backup ? ` · ${summary.backup}` : ''}
          </p>
        </div>
        {adminUnlocked && (
          <button onClick={triggerRefresh} disabled={refreshing} className="inline-flex items-center gap-1.5 rounded-xl bg-teal-700 px-3.5 py-1.5 text-xs font-medium text-white cursor-pointer disabled:opacity-50">
            <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? 'animate-spin' : ''}`} />
            {refreshing ? '执行中…' : '立即巡检'}
          </button>
        )}
      </div>

      {note && <div className="rounded-xl pill-surface px-4 py-2 text-xs">{note}</div>}

      {/* KPI Tiles matching legacy index.html */}
      {cur && (
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 sm:gap-4">
          <div className="rounded-2xl bg-gradient-to-br from-teal-900 to-teal-700 p-4 text-white">
            <div className="text-xs text-teal-100/80">HTTPS 预期响应</div>
            <div className="mt-1.5 text-2xl font-bold">{sitesOk} / {cur.sites.length}</div>
            <div className="text-xs text-teal-100/80 mt-0.5">最近一次匿名探测</div>
          </div>
          <div className="card p-4">
            <div className="text-xs muted-text">DNS 验收</div>
            <div className="mt-1.5 text-2xl font-bold">{dnsOk} / 3</div>
            <div className="text-xs muted-text mt-0.5">PTR / TCP / UDP</div>
          </div>
          <div className="card p-4">
            <div className="text-xs muted-text">全天采样</div>
            <div className="mt-1.5 text-2xl font-bold">{cur.sample.done ?? '—'} / {cur.sample.planned ?? '—'}</div>
            <div className="text-xs muted-text mt-0.5">{cur.sample.continuous ? '连续无缺口' : '存在缺口'}</div>
          </div>
          <div className="card p-4">
            <div className="text-xs muted-text">地区错误 · agy / Codex</div>
            <div className="mt-1.5 text-2xl font-bold">{cur.app.agy_after ?? '—'} / {cur.app.codex_region ?? '—'}</div>
            <div className="text-xs muted-text mt-0.5">agy 请求 {cur.app.agy_requests ?? 0} 条</div>
          </div>
        </div>
      )}

      {/* Latency Scatter Chart */}
      <section className="card p-4 sm:p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <h2 className="font-semibold text-sm">探测耗时分布</h2>
            <select value={service} onChange={(e) => setService(e.target.value)} className="rounded-lg border border-[var(--border)] bg-[var(--surface-muted)] px-2.5 py-1 text-xs">
              {Object.entries(SERVICE_NAMES).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
            </select>
          </div>
          <div className="flex items-center gap-1.5">
            {([[0, '统计期'], [24, '24 小时'], [168, '7 天']] as const).map(([h, label]) => (
              <button
                key={h}
                onClick={() => setHours(h)}
                className={`rounded-lg px-2.5 py-1 text-xs font-medium cursor-pointer ${hours === h ? 'bg-teal-700 text-white' : 'pill-surface muted-text'}`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>
        <div className="flex flex-wrap gap-5 text-xs muted-text">
          <span>符合预期 <b className="text-[var(--text)] ml-1">{goodMs.length} / {rows.length}</b></span>
          <span>中位数 <b className="text-[var(--text)] ml-1">{pct(0.5)}</b></span>
          <span>P95 <b className="text-[var(--text)] ml-1">{pct(0.95)}</b></span>
        </div>
        <p className="text-xs muted-text">符合预期的探测次数 · 今日零时至今 {successes(midnight, nowMs)} · 昨日同期 {successes(yesterday.getTime(), until)}</p>
        <LatencyScatterChart rows={rows} expected={expCode} startMs={startMs} endMs={nowMs} showDate={hours === 168} />
      </section>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Latest HTTPS Sites */}
        {cur && (
          <section className="card p-4 sm:p-5">
            <h3 className="font-semibold text-sm mb-3">最近一次匿名站点探测</h3>
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[var(--border)] muted-text">
                  <th className="py-2 font-medium">站点</th>
                  <th className="py-2 font-medium">状态码</th>
                  <th className="py-2 font-medium text-right">耗时</th>
                </tr>
              </thead>
              <tbody>
                {cur.sites.map((s) => (
                  <tr key={s.host} className="border-b border-[var(--border)]/60 last:border-0">
                    <td className="py-2 font-medium">{s.host}</td>
                    <td className="py-2"><StatusBadge tone={s.code === s.expected ? 'good' : 'bad'}>{s.code || '无响应'}</StatusBadge></td>
                    <td className="py-2 text-right">{s.ms} ms</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>
        )}

        {/* AI Selection History */}
        <section className="card p-4 sm:p-5">
          <h3 className="font-semibold text-sm mb-3">AI 策略组选路快照</h3>
          <div className="max-h-72 overflow-y-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[var(--border)] muted-text">
                  <th className="py-2 font-medium">时间</th>
                  <th className="py-2 font-medium">TCP</th>
                  <th className="py-2 font-medium text-right">UDP</th>
                </tr>
              </thead>
              <tbody>
                {(summary.ai_history || []).slice().reverse().slice(0, 30).map((h, i) => (
                  <tr key={`${h.at}-${i}`} className="border-b border-[var(--border)]/60 last:border-0">
                    <td className="py-2 muted-text">{formatTime(h.at, true)}</td>
                    <td className="py-2 font-medium">{h.tcp}</td>
                    <td className="py-2 text-right">{h.udp}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      </div>
    </div>
  );
}
