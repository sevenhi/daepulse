import { useEffect, useRef, useState } from 'react';
import { formatBytes, formatRate, formatTime } from '../api/client';

export interface DualPoint {
  at: string;
  a: number;
  b: number;
}

export function DualAreaChart({
  points,
  labelA,
  labelB,
  colorA = 'var(--accent)',
  colorB = 'var(--upload)',
  unit = 'rate',
  height = 190,
}: {
  points: DualPoint[];
  labelA: string;
  labelB: string;
  colorA?: string;
  colorB?: string;
  unit?: 'rate' | 'bytes';
  height?: number;
}) {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const plot = useRef<HTMLDivElement>(null);
  const [W, setWidth] = useState(720);
  useEffect(() => {
    if (!plot.current) return;
    const observer = new ResizeObserver(([entry]) => setWidth(Math.max(220, entry.contentRect.width)));
    observer.observe(plot.current);
    return () => observer.disconnect();
  }, [points.length > 0]);
  const padL = W < 460 ? 71 : 82;
  const padR = 19;
  const padT = 16;
  const padB = 28;
  const fmt = unit === 'rate' ? formatRate : formatBytes;

  if (!points.length) {
    return (
      <div className="flex items-center justify-center text-sm muted-text" style={{ height }}>
        暂无时间序列数据
      </div>
    );
  }

  const maxVal = Math.max(1024, ...points.flatMap((p) => [p.a, p.b])) * 1.12;
  const innerW = W - padL - padR;
  const innerH = height - padT - padB;
  const xAt = (i: number) => (points.length === 1 ? padL + innerW / 2 : padL + (innerW * i) / (points.length - 1));
  const yAt = (v: number) => padT + innerH - (innerH * Math.max(0, v)) / maxVal;

  const lineA = points.map((p, i) => `${i === 0 ? 'M' : 'L'}${xAt(i).toFixed(1)},${yAt(p.a).toFixed(1)}`).join('');
  const lineB = points.map((p, i) => `${i === 0 ? 'M' : 'L'}${xAt(i).toFixed(1)},${yAt(p.b).toFixed(1)}`).join('');
  const areaA = `${lineA}L${xAt(points.length - 1).toFixed(1)},${(padT + innerH).toFixed(1)}L${xAt(0).toFixed(1)},${(padT + innerH).toFixed(1)}Z`;

  const hovered = hoverIdx != null ? points[hoverIdx] : null;
  const describe = (p: DualPoint) => `${formatTime(p.at)} · ${labelA} ${fmt(p.a)} · ${labelB} ${fmt(p.b)}`;
  const gridTicks = [0, 0.25, 0.5, 0.75, 1];
  const labelTicks = W < 460 && points.length > 1 ? [0, points.length - 1] : points.length <= 4 ? points.map((_, i) => i) : [0, Math.floor((points.length - 1) / 3), Math.floor(((points.length - 1) * 2) / 3), points.length - 1];

  return (
    <div ref={plot} className="relative select-none">
      <div className="mb-2 flex flex-wrap items-center gap-2 text-xs muted-text">
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2.5 w-2.5 rounded-full" style={{ background: colorA }} />
          {labelA}
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2.5 w-2.5 rounded-full" style={{ background: colorB }} />
          {labelB}
        </span>
        {hovered && (
          <span className="ml-auto font-medium text-[var(--text)]">
            {formatTime(hovered.at)} · {labelA} {fmt(hovered.a)} · {labelB} {fmt(hovered.b)}
          </span>
        )}
      </div>
      <svg
        role="slider"
        tabIndex={0}
        aria-label={labelA + '和' + labelB + '历史采样'}
        aria-valuemin={0}
        aria-valuemax={points.length - 1}
        aria-valuenow={hovered ? hoverIdx! : points.length - 1}
        aria-valuetext={describe(hovered ?? points[points.length - 1])}
        onFocus={() => setHoverIdx(points.length - 1)}
        onBlur={() => setHoverIdx(null)}
        onKeyDown={e => {
          const i = hovered ? hoverIdx! : points.length - 1;
          const next = { ArrowLeft: i - 1, ArrowRight: i + 1, ArrowDown: i - 1, ArrowUp: i + 1, Home: 0, End: points.length - 1 }[e.key];
          if (next === undefined) return;
          e.preventDefault();
          setHoverIdx(Math.max(0, Math.min(points.length - 1, next)));
        }}
        viewBox={`0 0 ${W} ${height}`}
        className="w-full h-auto overflow-visible"
        onPointerMove={(e) => {
          const rect = e.currentTarget.getBoundingClientRect();
          const relX = ((e.clientX - rect.left) / rect.width) * W;
          const idx = Math.round(((relX - padL) / innerW) * (points.length - 1));
          setHoverIdx(Math.max(0, Math.min(points.length - 1, idx)));
        }}
        onPointerLeave={() => setHoverIdx(null)}
      >
        <defs>
          <linearGradient id={`grad-${unit}`} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={colorA} stopOpacity="0.22" />
            <stop offset="100%" stopColor={colorA} stopOpacity="0.01" />
          </linearGradient>
        </defs>
        {gridTicks.map((t) => {
          const y = padT + innerH * (1 - t);
          return (
            <g key={t}>
              <line x1={padL} x2={W - padR} y1={y} y2={y} stroke="var(--border)" strokeDasharray={t === 0 ? undefined : '3 3'} />
              <text x={padL - 8} y={y + 4} textAnchor="end" fontSize="11" fill="var(--text-muted)">
                {fmt(Math.round(maxVal * t))}
              </text>
            </g>
          );
        })}
        {labelTicks.map((idx) => (
          <text key={idx} x={xAt(idx)} y={height - 6} textAnchor="middle" fontSize="11" fill="var(--text-muted)">
            {formatTime(points[idx].at).slice(0, 5)}
          </text>
        ))}
        <path d={areaA} fill={`url(#grad-${unit})`} />
        <path d={lineA} fill="none" stroke={colorA} strokeWidth="2.1" strokeLinejoin="round" />
        <path d={lineB} fill="none" stroke={colorB} strokeDasharray="6 3" strokeWidth="1.9" strokeLinejoin="round" />
        {hovered && hoverIdx != null && (
          <g>
            <line x1={xAt(hoverIdx)} x2={xAt(hoverIdx)} y1={padT} y2={padT + innerH} stroke="var(--border)" strokeWidth="1.5" />
            <circle cx={xAt(hoverIdx)} cy={yAt(points[hoverIdx].a)} r="4" fill={colorA} />
            <circle cx={xAt(hoverIdx)} cy={yAt(points[hoverIdx].b)} r="4" fill={colorB} />
          </g>
        )}
      </svg>
    </div>
  );
}

export interface ScatterPoint {
  at: number;
  ms: number;
  code: number;
}

export function LatencyScatterChart({
  rows,
  expected,
  startMs,
  endMs,
  showDate = false,
}: {
  rows: ScatterPoint[];
  expected: number;
  startMs: number;
  endMs: number;
  showDate?: boolean;
}) {
  const [hover, setHover] = useState<ScatterPoint | null>(null);
  const W = 720;
  const H = 212;
  const padL = 48;
  const padR = 14;
  const padT = 16;
  const padB = 28;

  if (!rows.length) {
    return <div className="flex h-52 items-center justify-center text-sm muted-text">此时间范围内没有样本</div>;
  }

  const span = Math.max(1, endMs - startMs);
  const maxMs = Math.ceil(Math.max(400, ...rows.map((r) => r.ms)) / 400) * 400;
  const X = (t: number) => padL + ((W - padL - padR) * (t - startMs)) / span;
  const Y = (v: number) => padT + (H - padT - padB) * (1 - v / maxMs);

  let lastOk = 0;
  let path = '';
  for (const r of rows) {
    const ok = r.code === expected;
    if (ok) {
      path += `${r.at - lastOk < 1200000 ? 'L' : 'M'}${X(r.at).toFixed(1)},${Y(r.ms).toFixed(1)}`;
    }
    lastOk = ok ? r.at : 0;
  }

  const ticks = 5;
  return (
    <div className="relative select-none">
      <div className="mb-1 flex h-5 items-center justify-between text-xs muted-text">
        <span>绿点符合预期 ({expected}) · 橙点异常</span>
        {hover && (
          <span className="font-medium text-[var(--text)]">
            {formatTime(hover.at, true)} · {hover.ms} ms · {hover.code ? `HTTP ${hover.code}` : '无响应'}
          </span>
        )}
      </div>
      <svg
        viewBox={`0 0 ${W} ${H}`}
        className="w-full h-auto"
        onPointerMove={(e) => {
          const rect = e.currentTarget.getBoundingClientRect();
          const relX = ((e.clientX - rect.left) / rect.width) * W;
          const nearest = rows.reduce((a, b) => (Math.abs(X(a.at) - relX) < Math.abs(X(b.at) - relX) ? a : b));
          setHover(Math.abs(X(nearest.at) - relX) <= 22 ? nearest : null);
        }}
        onPointerLeave={() => setHover(null)}
      >
        {[0, 0.25, 0.5, 0.75, 1].map((t) => {
          const v = maxMs * t;
          const y = Y(v);
          return (
            <g key={t}>
              <line x1={padL} x2={W - padR} y1={y} y2={y} stroke="var(--border)" strokeDasharray={t === 0 ? undefined : '3 3'} />
              <text x={padL - 8} y={y + 4} textAnchor="end" fontSize="11" fill="var(--text-muted)">
                {Math.round(v)}
              </text>
            </g>
          );
        })}
        {Array.from({ length: ticks + 1 }).map((_, i) => {
          const t = startMs + (span * i) / ticks;
          return (
            <text key={i} x={padL + ((W - padL - padR) * i) / ticks} y={H - 6} textAnchor="middle" fontSize="11" fill="var(--text-muted)">
              {showDate ? formatTime(t, true).slice(0, 5) : formatTime(t).slice(0, 5)}
            </text>
          );
        })}
        <path d={path} fill="none" stroke="#0d9488" strokeWidth="1.8" />
        {rows.map((r, i) => {
          const ok = r.code === expected;
          return <circle key={`${r.at}-${i}`} cx={X(r.at)} cy={Y(r.ms)} r={ok ? 2.6 : 4} fill={ok ? '#0d9488' : '#d97706'} />;
        })}
      </svg>
    </div>
  );
}
