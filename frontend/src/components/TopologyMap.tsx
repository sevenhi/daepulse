import type { GroupSummary, OutboundStat, RankingItem, RuntimeSnapshot } from '../types/api';
import { formatRate } from '../api/client';

export function TopologyMap({
  connected,
  runtime,
  groups,
  outbounds,
  topDevices,
}: {
  connected: boolean;
  runtime?: RuntimeSnapshot;
  groups: GroupSummary[];
  outbounds: OutboundStat[];
  topDevices: RankingItem[];
}) {
  const obMap = new Map(outbounds.map((o) => [o.name, o]));
  const deviceLabel = topDevices.length ? '最活跃设备' : 'LAN 设备';
  const visibleGroups = groups.slice(0, 4);

  return (
    <div>
      <ul className="sm:hidden divide-y divide-[var(--border)]">
        {visibleGroups.map((group) => (
          <li key={group.id} className="grid grid-cols-2 gap-3 py-2 text-sm">
            <div className="truncate font-medium">{group.name}</div>
            <div className="truncate text-right text-[var(--accent)]">{group.selection.tcp_member_name || '—'}</div>
            <div className="col-span-2 -mt-2 text-xs muted-text">
              {obMap.get(group.name)?.active_connections ?? 0} 连接 · {group.member_count} 节点
            </div>
          </li>
        ))}
        {!visibleGroups.length && <li className="text-xs muted-text">暂无策略组</li>}
      </ul>
      <svg viewBox="0 0 880 220" className="hidden sm:block w-full h-auto" role="img" aria-label="家庭网络实时流向拓扑">
        <defs>
          <linearGradient id="flow-grad" x1="0" y1="0" x2="1" y2="0">
            <stop offset="0%" stopColor="#14b8a6" stopOpacity="0.35" />
            <stop offset="100%" stopColor="#0f766e" stopOpacity="0.85" />
          </linearGradient>
        </defs>

        {/* Connection lines: Devices -> Router */}
        <path className={connected ? "flow-path" : undefined} d="M170 110 C225 110, 235 110, 290 110" fill="none" stroke={connected ? 'url(#flow-grad)' : 'var(--border)'} strokeWidth="3" strokeDasharray={connected ? '6 5' : undefined} />

        {/* Connection lines: Router -> Groups */}
        {visibleGroups.map((g, i) => {
          const y = 34 + i * 50;
          const active = (obMap.get(g.name)?.active_connections || 0) > 0;
          return (
            <path
              className={active ? "flow-path" : undefined}
              key={g.id}
              d={`M480 110 C535 110, 530 ${y}, 585 ${y}`}
              fill="none"
              stroke={active ? '#0d9488' : 'var(--border)'}
              strokeOpacity={active ? 0.7 : 0.9}
              strokeWidth={active ? 2.6 : 1.5}
              strokeDasharray={active ? '5 4' : undefined}
             />
          );
        })}

        {/* LAN Devices Node */}
        <rect x="20" y="64" width="150" height="92" rx="18" fill="var(--surface-muted)" stroke="var(--border)" strokeWidth="1.2" />
        <text x="95" y="96" textAnchor="middle" fontSize="13" fontWeight="600" fill="var(--text)">{deviceLabel}</text>
        <text x="95" y="117" textAnchor="middle" fontSize="11" fill="var(--text-muted)">
          {topDevices[0]?.name.slice(0, 17) || '等待流量'}
        </text>
        <text x="95" y="138" textAnchor="middle" fontSize="11" fontWeight="600" fill="var(--accent)">
          ↓ {formatRate(runtime?.rates.download_bps)}
        </text>

        {/* Router + DAE eBPF Node */}
        <rect x="290" y="50" width="190" height="120" rx="22" fill={connected ? '#0f3d44' : 'var(--surface-muted)'} stroke={connected ? '#14b8a6' : 'var(--border)'} strokeWidth="1.6" />
        <text x="385" y="84" textAnchor="middle" fontSize="14" fontWeight="700" fill={connected ? '#ffffff' : 'var(--text)'}>
          路由器 · DAE eBPF
        </text>
        <text x="385" y="106" textAnchor="middle" fontSize="11" fill={connected ? '#99f6e4' : 'var(--text-muted)'}>
          {connected ? `${runtime?.datapath_health === 'healthy' ? '正常' : runtime?.datapath_health || '未知'} · ${runtime?.generation_id?.slice(0, 12) || '—'}` : '实时通道离线'}
        </text>
        <text x="385" y="129" textAnchor="middle" fontSize="12" fill={connected ? '#e6f7f5' : 'var(--text-muted)'}>
          TCP {runtime?.connections.tcp ?? 0} · UDP {runtime?.connections.udp ?? 0}
        </text>
        <text x="385" y="150" textAnchor="middle" fontSize="11" fill={connected ? '#99f6e4' : 'var(--text-muted)'}>
          ↑ {formatRate(runtime?.rates.upload_bps)}
        </text>

        {/* Strategy Groups -> Active Exits */}
        {visibleGroups.map((g, i) => {
          const y = 14 + i * 50;
          const ob = obMap.get(g.name);
          return (
            <g key={g.id}>
              <rect x="585" y={y} width="275" height="40" rx="12" fill="var(--surface-muted)" stroke="var(--border)" strokeWidth="1.2" />
              <circle cx="604" cy={y + 20} r="4.5" fill={(ob?.active_connections || 0) > 0 ? '#10b981' : '#94a3b8'} />
              <text x="617" y={y + 18} fontSize="12" fontWeight="600" fill="var(--text)">{g.name}</text>
              <text x="617" y={y + 32} fontSize="10.5" fill="var(--text-muted)">
                {ob?.active_connections ?? 0} 连接 · {g.member_count} 节点
              </text>
              <text x="846" y={y + 24} textAnchor="end" fontSize="11.5" fontWeight="600" fill="var(--accent)">
                {g.selection.tcp_member_name?.slice(0, 14) || '—'}
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}
