import { useEffect, useMemo, useState } from 'react';
import { Activity, RefreshCw } from 'lucide-react';
import { apiFetch, formatTime } from '../api/client';
import { LatencyScatterChart } from '../components/SparkChart';
import { StatusBadge } from '../components/StatusBadge';
import type { ProbeRow, TelemetrySummary } from '../types/api';

const SERVICE_NAMES: Record<string, string> = {
  google: 'Google',
  gemini: 'Gemini',
  chatgpt: 'ChatGPT',
  openai_api: 'OpenAI API',
  openai_auth: 'OpenAI 登录',
  agy: 'agy 接口',
  gstatic: 'gstatic',
  control: '百度对照',
};

const INTERVAL_OPTIONS = [5, 10, 30, 60];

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
  const [service, setService] = useState('google');
  const [hours, setHours] = useState<0 | 24 | 168>(0);
  const [refreshing, setRefreshing] = useState(false);
  const [toggling, setToggling] = useState(false);
  const [note, setNote] = useState('');

  useEffect(() => {
    if (!summary?.enabled) return;
    apiFetch<{ probes: ProbeRow[]; since: number | null; expected: Record<string, number> }>('/api/telemetry/probes')
      .then((r) => {
        const list = r.probes || [];
        setProbes(list);
        setSinceMs(r.since || Date.now() - 86400000);
        setExpected(r.expected || {});
        if (list.length > 0 && !list.some((p) => p.service === service)) {
          setService(list[0].service);
        }
      })
      .catch(() => {});
  }, [summary?.enabled, summary?.generated_at, summary?.snapshot_count]);

  // Auto-poll once shortly after enabling built-in telemetry while the first sample is running
  useEffect(() => {
    if (!summary?.enabled || !summary.builtin || summary.current) return;
    const id = setTimeout(() => onReload(), 3500);
    return () => clearTimeout(id);
  }, [summary?.enabled, summary?.builtin, summary?.current, onReload]);

  const updateConfig = async (enabled: boolean, intervalMinutes?: number) => {
    setToggling(true);
    setNote('');
    try {
      await apiFetch('/api/telemetry/config', {
        method: 'PUT',
        body: JSON.stringify({
          enabled,
          interval_minutes: intervalMinutes ?? summary?.interval_minutes ?? 10,
        }),
      });
      setNote(enabled ? '已开启定时巡检，正在采集最新状态…' : '已关闭定时巡检');
      onReload();
    } catch (err) {
      setNote(err instanceof Error ? err.message : '操作失败');
    } finally {
      setToggling(false);
    }
  };

  const triggerRefresh = async () => {
    setRefreshing(true);
    setNote('');
    try {
      const r = await apiFetch<{ ok: boolean; message?: string; error?: string }>('/api/actions/refresh', {
        method: 'POST',
      });
      setNote(r.ok ? '巡检已刷新完成' : `刷新失败：${r.message || r.error || '未知错误'}`);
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
  const goodMs = useMemo(
    () => rows.filter((r) => r.code === expCode).map((r) => r.ms).sort((a, b) => a - b),
    [rows, expCode],
  );
  const pct = (p: number) => (goodMs.length ? `${goodMs[Math.ceil(goodMs.length * p) - 1]} ms` : '—');

  const yesterday = new Date(nowMs);
  yesterday.setDate(yesterday.getDate() - 1);
  const until = yesterday.getTime();
  yesterday.setHours(0, 0, 0, 0);
  const midnight = new Date(nowMs).setHours(0, 0, 0, 0);
  const sameService = probes.filter((p) => p.service === service);
  const successes = (from: number, to: number) => {
    const samples = sameService.filter((p) => p.at >= from && p.at <= to);
    return samples.length ? `${samples.filter((p) => p.code === expCode).length}/${samples.length}` : '暂无样本';
  };

  if (!summary) return <p role="status">正在读取巡检数据…</p>;

  if (!summary.enabled) {
    return (
      <div className="space-y-4">
        <div className="card p-6 space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="space-y-1.5">
              <h1 className="text-xl font-bold tracking-tight flex items-center gap-2">
                <Activity className="h-5 w-5 text-[var(--accent)]" />
                趋势与巡检
              </h1>
              <p className="text-sm muted-text">
                开启后将定时匿名探测 Google、Gemini、ChatGPT 等服务连通性与 DNS 状态，并记录 AI 组选路历史（最近 7 天）。
              </p>
            </div>
            {adminUnlocked ? (
              <button
                type="button"
                role="switch"
                aria-checked={false}
                disabled={toggling}
                onClick={() => updateConfig(true, summary.interval_minutes ?? 10)}
                className="inline-flex items-center gap-2 rounded-xl bg-teal-700 px-4 py-2.5 text-sm font-semibold text-white cursor-pointer disabled:opacity-50 shrink-0"
              >
                {toggling ? '开启中…' : '开启定时巡检'}
              </button>
            ) : (
              <StatusBadge tone="neutral">解锁管理模式后可开启</StatusBadge>
            )}
          </div>
          {note && <div className="rounded-xl pill-surface px-4 py-2 text-xs">{note}</div>}
        </div>
      </div>
    );
  }

  const cur = summary.current;
  const dnsOk = cur ? Object.values(cur.dns).filter(Boolean).length : 0;
  const sitesOk = cur ? cur.sites.filter((s) => s.code === s.expected).length : 0;
  const aiGroup = cur?.groups?.find((g) => g.name === 'ai_service');

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight">趋势与巡检</h1>
          <p className="text-xs muted-text mt-0.5">
            {cur ? `最近巡检 ${formatTime(cur.at, true)} · 共 ${summary.snapshot_count || 0} 份快照` : '等待首次巡检结果…'}
            {summary.backup ? ` · ${summary.backup}` : ''}
          </p>
        </div>
        {adminUnlocked && (
          <div className="flex flex-wrap items-center gap-2">
            {summary.can_toggle && (
              <>
                <select
                  aria-label="巡检间隔"
                  disabled={toggling}
                  value={summary.interval_minutes ?? 10}
                  onChange={(e) => updateConfig(true, Number(e.target.value))}
                  className="rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] px-2.5 py-1.5 text-xs"
                >
                  {INTERVAL_OPTIONS.map((m) => (
                    <option key={m} value={m}>
                      每 {m} 分钟
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  role="switch"
                  aria-checked={true}
                  disabled={toggling}
                  onClick={() => updateConfig(false)}
                  className="inline-flex items-center gap-2 rounded-xl px-3 py-1.5 text-xs font-medium pill-surface cursor-pointer disabled:opacity-50"
                >
                  <span className="h-2 w-2 rounded-full bg-emerald-500" />
                  {toggling ? '切换中…' : '巡检已开启'}
                </button>
              </>
            )}
            <button
              onClick={triggerRefresh}
              disabled={refreshing}
              className="inline-flex items-center gap-1.5 rounded-xl bg-teal-700 px-3.5 py-1.5 text-xs font-medium text-white cursor-pointer disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? 'animate-spin' : ''}`} />
              {refreshing ? '执行中…' : '立即巡检'}
            </button>
          </div>
        )}
      </div>

      {note && <div className="rounded-xl pill-surface px-4 py-2 text-xs">{note}</div>}

      {!cur && (
        <div className="card p-6 text-sm muted-text" role="status">
          首次巡检采集中，请稍候几秒自动刷新…
        </div>
      )}

      {cur && (
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 sm:gap-4">
          <div className="rounded-2xl bg-gradient-to-br from-teal-900 to-teal-700 p-4 text-white">
            <div className="text-xs text-teal-100/80">HTTPS 预期响应</div>
            <div className="mt-1.5 text-2xl font-bold">
              {sitesOk} / {cur.sites.length}
            </div>
            <div className="text-xs text-teal-100/80 mt-0.5">最近一次匿名探测</div>
          </div>
          <div className="card p-4">
            <div className="text-xs muted-text">DNS 探活</div>
            <div className="mt-1.5 text-2xl font-bold">{dnsOk} / 3</div>
            <div className="text-xs muted-text mt-0.5">PTR / TCP / UDP</div>
          </div>
          {summary.builtin ? (
            <>
              <div className="card p-4">
                <div className="text-xs muted-text">已记录快照</div>
                <div className="mt-1.5 text-2xl font-bold">{summary.snapshot_count || 0}</div>
                <div className="text-xs muted-text mt-0.5">保留最近 7 天</div>
              </div>
              <div className="card p-4">
                <div className="text-xs muted-text">AI 组当前主选</div>
                <div className="mt-1.5 text-base font-bold truncate" title={aiGroup?.tcp || '—'}>
                  {aiGroup?.tcp || '—'}
                </div>
                <div className="text-xs muted-text mt-0.5 truncate">UDP · {aiGroup?.udp || '—'}</div>
              </div>
            </>
          ) : (
            <>
              <div className="card p-4">
                <div className="text-xs muted-text">全天采样</div>
                <div className="mt-1.5 text-2xl font-bold">
                  {cur.sample.done ?? '—'} / {cur.sample.planned ?? '—'}
                </div>
                <div className="text-xs muted-text mt-0.5">{cur.sample.continuous ? '连续无缺口' : '存在缺口'}</div>
              </div>
              <div className="card p-4">
                <div className="text-xs muted-text">地区错误 · agy / Codex</div>
                <div className="mt-1.5 text-2xl font-bold">
                  {cur.app.agy_after ?? '—'} / {cur.app.codex_region ?? '—'}
                </div>
                <div className="text-xs muted-text mt-0.5">agy 请求 {cur.app.agy_requests ?? 0} 条</div>
              </div>
            </>
          )}
        </div>
      )}

      {/* Latency Scatter Chart */}
      <section className="card p-4 sm:p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <h2 className="font-semibold text-sm">探测耗时分布</h2>
            <select
              value={service}
              onChange={(e) => setService(e.target.value)}
              className="rounded-lg border border-[var(--border)] bg-[var(--surface-muted)] px-2.5 py-1 text-xs"
            >
              {Object.entries(SERVICE_NAMES).map(([k, v]) => (
                <option key={k} value={k}>
                  {v}
                </option>
              ))}
            </select>
          </div>
          <div className="flex items-center gap-1.5">
            {([[0, '统计期'], [24, '24 小时'], [168, '7 天']] as const).map(([h, label]) => (
              <button
                key={h}
                onClick={() => setHours(h)}
                className={`rounded-lg px-2.5 py-1 text-xs font-medium cursor-pointer ${
                  hours === h ? 'bg-teal-700 text-white' : 'pill-surface muted-text'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>
        <div className="flex flex-wrap gap-5 text-xs muted-text">
          <span>
            符合预期{' '}
            <b className="text-[var(--text)] ml-1">
              {goodMs.length} / {rows.length}
            </b>
          </span>
          <span>
            中位数 <b className="text-[var(--text)] ml-1">{pct(0.5)}</b>
          </span>
          <span>
            P95 <b className="text-[var(--text)] ml-1">{pct(0.95)}</b>
          </span>
        </div>
        <p className="text-xs muted-text">
          符合预期的探测次数 · 今日零时至今 {successes(midnight, nowMs)} · 昨日同期{' '}
          {successes(yesterday.getTime(), until)}
        </p>
        <LatencyScatterChart rows={rows} expected={expCode} startMs={startMs} endMs={nowMs} showDate={hours === 168} />
      </section>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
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
                    <td className="py-2">
                      <StatusBadge tone={s.code === s.expected ? 'good' : 'bad'}>
                        {s.code || '无响应'}
                      </StatusBadge>
                    </td>
                    <td className="py-2 text-right">{s.ms} ms</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>
        )}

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
                {(summary.ai_history || [])
                  .slice()
                  .reverse()
                  .slice(0, 30)
                  .map((h, i) => (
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
