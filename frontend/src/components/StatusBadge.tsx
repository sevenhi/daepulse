import type { ReactNode } from 'react';

type Tone = 'good' | 'warn' | 'bad' | 'neutral' | 'accent' | 'info';

const TONES: Record<Tone, string> = {
  good: 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-300 border-emerald-500/20',
  warn: 'bg-amber-500/14 text-amber-800 dark:text-amber-300 border-amber-500/25',
  bad: 'bg-rose-500/12 text-rose-700 dark:text-rose-300 border-rose-500/25',
  neutral: 'bg-slate-500/10 text-slate-700 dark:text-slate-300 border-slate-500/20',
  accent: 'bg-teal-500/12 text-teal-800 dark:text-teal-300 border-teal-500/25',
  info: 'bg-sky-500/12 text-sky-700 dark:text-sky-300 border-sky-500/25',
};

export function StatusBadge({ tone = 'neutral', children, className = '' }: { tone?: Tone; children: ReactNode; className?: string }) {
  return (
    <span className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-xs font-medium whitespace-nowrap ${TONES[tone]} ${className}`}>
      {children}
    </span>
  );
}
