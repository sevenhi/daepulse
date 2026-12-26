import { useEffect, useState } from 'react';
import { HardDrive, RefreshCw, Router, ShieldCheck } from 'lucide-react';
import { apiFetch, formatTime } from '../api/client';
import { StatusBadge } from '../components/StatusBadge';
import type { AuditEntry } from '../types/api';

interface InfraData {
  enabled: boolean;
  available: boolean;
  error?: string;
  fetched_at?: string;
  qnap?: {
    available: boolean;
    model?: string;
    hostname?: string;
    firmware?: string;
    system_health?: string;
    uptime_days?: number;
    cpu_usage_pct?: number;
    cpu_temp_c?: number;
    sys_temp_c?: number;
    mem_used_pct?: number;
    disks?: { no: string; model: string; health: string; temp_c: number; capacity: string }[];
    volumes?: { label: string; raid: string; total_gb: number; used_pct: number }[];
  };
  router?: {
    available: boolean;
    model?: string;
    firmware?: string;
    uptime_days?: number;
    wan_online?: boolean;
    cpu_temp_c?: number;
    load_1m?: number;
    mem_used_pct?: number;
    clients_cable?: number;
    clients_wireless?: number;
  };
  issues?: { level: string; category: string; msg: string }[];
}

export function InfraAuditPage() {
  const [infra, setInfra] = useState<InfraData | null>(null);
  const [audit, setAudit] = useState<AuditEntry[]>([]);
  const [caps, setCaps] = useState<Record<string, unknown> | null>(null);
  const [loading, setLoading] = useState(false);

  const load = async (force = false) => {
    setLoading(true);
    try {
      const [i, a, c] = await Promise.all([
        apiFetch<InfraData>(`/api/infra/health${force ? '?refresh=true' : ''}`),
        apiFetch<{ entries: AuditEntry[] }>('/api/audit?limit=50'),
        apiFetch<{ capabilities: { resources?: Record<string, { available?: boolean }> } | null }>('/api/capabilities'),
      ]);
      setInfra(i);
      setAudit(a.entries || []);
      setCaps(c.capabilities?.resources || null);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load(false);
  }, []);

  const capList = caps ? Object.entries(caps).sort(([a], [b]) => a.localeCompare(b)) : [];

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight">设备健康与审计</h1>
          <p className="text-xs muted-text mt-0.5">
            {infra?.fetched_at ? `最近采集 ${formatTime(infra.fetched_at, true)}` : '路由器、NAS、操作审计与 DAE 能力矩阵'}
          </p>
        </div>
        <button onClick={() => load(true)} className="inline-flex items-center gap-1.5 rounded-xl px-3 py-1.5 text-xs font-medium pill-surface cursor-pointer">
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          刷新设备
        </button>
      </div>

      {/* Hardware Issues */}
      {infra?.issues && infra.issues.length > 0 && (
        <div className="space-y-2">
          {infra.issues.map((iss, idx) => (
            <div key={idx} className={`rounded-xl border px-4 py-2.5 text-xs ${iss.level === 'alert' ? 'border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-200' : 'border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-200'}`}>
              <b>{iss.category}</b>：{iss.msg}
            </div>
          ))}
        </div>
      )}

      {/* Router & NAS Cards */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <section className="card p-5 space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 font-semibold text-sm">
              <Router className="h-4 w-4 text-[var(--accent)]" />
              主路由器
            </div>
            <StatusBadge tone={infra?.router?.wan_online ? 'good' : 'neutral'}>
              {infra?.router?.available ? (infra.router.wan_online ? 'WAN 在线' : 'WAN 离线') : '未接入'}
            </StatusBadge>
          </div>
          {infra?.router?.available ? (
            <div className="grid grid-cols-2 gap-3 text-xs">
              <div><div className="muted-text">型号 / 固件</div><div className="font-medium mt-0.5">{infra.router.model} · {infra.router.firmware}</div></div>
              <div><div className="muted-text">运行时长</div><div className="font-medium mt-0.5">{infra.router.uptime_days ?? '—'} 天</div></div>
              <div><div className="muted-text">CPU 温度 / 负载</div><div className="font-medium mt-0.5">{infra.router.cpu_temp_c ?? '—'}°C · {infra.router.load_1m ?? '—'}</div></div>
              <div><div className="muted-text">内存使用率</div><div className="font-medium mt-0.5">{infra.router.mem_used_pct ?? '—'}%</div></div>
              <div><div className="muted-text">在线客户端</div><div className="font-medium mt-0.5">有线 {infra.router.clients_cable ?? 0} / 无线 {infra.router.clients_wireless ?? 0}</div></div>
            </div>
          ) : (
            <p className="text-xs muted-text">{infra?.error || '未启用基础设施适配器或采集失败'}</p>
          )}
        </section>

        <section className="card p-5 space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 font-semibold text-sm">
              <HardDrive className="h-4 w-4 text-[var(--accent)]" />
              QNAP NAS
            </div>
            <StatusBadge tone={infra?.qnap?.available ? (infra.qnap.system_health?.toLowerCase() === 'good' ? 'good' : 'warn') : 'neutral'}>
              {infra?.qnap?.available ? infra.qnap.system_health || 'unknown' : '未接入'}
            </StatusBadge>
          </div>
          {infra?.qnap?.available ? (
            <div className="space-y-3 text-xs">
              <div className="grid grid-cols-2 gap-3">
                <div><div className="muted-text">型号 / 主机</div><div className="font-medium mt-0.5">{infra.qnap.model} / {infra.qnap.hostname}</div></div>
                <div><div className="muted-text">运行 / CPU</div><div className="font-medium mt-0.5">{infra.qnap.uptime_days ?? '—'} 天 · {infra.qnap.cpu_usage_pct ?? '—'}%</div></div>
                <div><div className="muted-text">CPU / 系统温度</div><div className="font-medium mt-0.5">{infra.qnap.cpu_temp_c ?? '—'}°C / {infra.qnap.sys_temp_c ?? '—'}°C</div></div>
                <div><div className="muted-text">内存使用率</div><div className="font-medium mt-0.5">{infra.qnap.mem_used_pct ?? '—'}%</div></div>
              </div>
              {(infra.qnap.disks || []).length > 0 && (
                <div className="border-t border-[var(--border)] pt-2 space-y-1">
                  {infra.qnap.disks!.map((d) => (
                    <div key={d.no} className="flex items-center justify-between">
                      <span className="muted-text">盘位 {d.no} · {d.capacity}</span>
                      <StatusBadge tone={d.health.toUpperCase() === 'OK' ? 'good' : 'bad'}>{d.health} · {d.temp_c ?? '—'}°C</StatusBadge>
                    </div>
                  ))}
                </div>
              )}
              {(infra.qnap.volumes || []).length > 0 && (
                <div className="border-t border-[var(--border)] pt-2 space-y-1.5">
                  {infra.qnap.volumes!.map((v) => (
                    <div key={v.label}>
                      <div className="flex justify-between mb-1">
                        <span>{v.label} ({v.raid})</span>
                        <span>{v.used_pct}%</span>
                      </div>
                      <div className="h-1.5 rounded-full bg-[var(--surface-muted)] overflow-hidden">
                        <div className="h-full bg-teal-600" style={{ width: `${Math.min(100, v.used_pct || 0)}%` }} />
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          ) : (
            <p className="text-xs muted-text">{infra?.error || '未启用基础设施适配器或采集失败'}</p>
          )}
        </section>
      </div>

      {/* Audit Log */}
      <section className="card p-4 sm:p-5 overflow-x-auto">
        <div className="flex items-center gap-2 font-semibold text-sm mb-3">
          <ShieldCheck className="h-4 w-4 text-[var(--accent)]" />
          Phase 2 操作审计日志
        </div>
        {audit.length === 0 ? (
          <p className="text-xs muted-text">暂无管理操作记录</p>
        ) : (
          <table className="w-full text-left text-xs min-w-[600px]">
            <thead>
              <tr className="border-b border-[var(--border)] muted-text">
                <th className="py-2 pr-2 font-medium">时间</th>
                <th className="py-2 px-2 font-medium">动作</th>
                <th className="py-2 px-2 font-medium">目标</th>
                <th className="py-2 px-2 font-medium">来源</th>
                <th className="py-2 pl-2 font-medium text-right">结果</th>
              </tr>
            </thead>
            <tbody>
              {audit.map((a) => (
                <tr key={a.id} className="border-b border-[var(--border)]/60 last:border-0">
                  <td className="py-2 pr-2 whitespace-nowrap muted-text">{formatTime(a.at, true)}</td>
                  <td className="py-2 px-2 font-mono">{a.action}</td>
                  <td className="py-2 px-2 truncate max-w-[260px]">{a.target}</td>
                  <td className="py-2 px-2 muted-text">{a.client_ip || '—'}</td>
                  <td className="py-2 pl-2 text-right"><StatusBadge tone={a.status === 'ok' ? 'good' : 'bad'}>{a.status}</StatusBadge></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      {/* Capability Matrix */}
      {capList.length > 0 && (
        <section className="card p-4 sm:p-5">
          <h3 className="font-semibold text-sm mb-3">DAE Native API 能力矩阵</h3>
          <div className="flex flex-wrap gap-2">
            {capList.map(([name, info]) => {
              const avail = Boolean((info as { available?: boolean })?.available);
              return <StatusBadge key={name} tone={avail ? 'good' : 'neutral'}>{name}</StatusBadge>;
            })}
          </div>
        </section>
      )}
    </div>
  );
}
