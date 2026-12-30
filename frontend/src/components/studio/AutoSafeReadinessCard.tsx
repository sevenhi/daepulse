import { useEffect, useState } from 'react';
import { CheckCircle2, ClipboardList, Clock, RefreshCw, ShieldAlert } from 'lucide-react';
import { StatusBadge } from '../StatusBadge';
import type {
  AutoSafeReadiness,
  AutoSafeReadinessStatus,
  QualityPolicy,
} from '../../types/api';

export const READINESS_STATUS_LABELS: Record<AutoSafeReadinessStatus, string> = {
  pass: '通过',
  pending: '待完成',
  warn: '注意',
  block: '阻塞',
  unknown: '未知',
  no_data: '暂无数据',
  not_applicable: '不适用',
  pending_commit_recheck: '提交前复核',
};

export const BUILTIN_DISCLOSURE =
  'builtin_reachability 仅证明 ChatGPT/OpenAI、Gemini、Cloud Code、Claude 五项服务的匿名可达性，不代表登录、模型调用或流式响应，StreamDone 恒为 false；这是较弱的证据等级，自动发布必须由管理员显式确认。';

export const RECOMMENDED_SCHEDULE_LABEL = '填入推荐周期（每 6 小时、锚点 02:30）';

export type EvidenceTierChoice = 'monitor_streaming' | 'builtin_reachability';

export function recommendedSchedulePatch(): {
  schedule_mode: 'interval';
  schedule_interval_h: number;
  schedule_anchor_hhmm: string;
} {
  return { schedule_mode: 'interval', schedule_interval_h: 6, schedule_anchor_hhmm: '02:30' };
}

export function buildAutoSafePolicyPayload(args: {
  selectedTier: string;
  confirmBuiltin: boolean;
  includeEvidenceTier?: boolean;
  scheduleMode: 'manual' | 'interval' | 'weekly';
  intervalH: number;
  anchorHHMM: string;
  timezone: string;
  weekdays: number[];
  timeHHMM: string;
}): Record<string, unknown> {
  const body: Record<string, unknown> = {
    schedule_mode: args.scheduleMode,
    schedule_interval_h: args.intervalH,
    schedule_anchor_hhmm: args.anchorHHMM,
    timezone: args.timezone.trim(),
    schedule_weekdays: args.weekdays,
    schedule_time_hhmm: args.timeHHMM,
  };
  // Only send evidence_tier (and its confirmation flag) when the administrator
  // explicitly changed the tier. Schedule-only saves must preserve whatever raw
  // tier is stored, including unknown tiers that remain fail-closed server-side.
  if (args.includeEvidenceTier) {
    body.evidence_tier = args.selectedTier;
    if (args.selectedTier === 'builtin_reachability' && args.confirmBuiltin) {
      body.confirm_builtin_reachability = true;
    }
  }
  return body;
}

export function isAutoSafeSaveEnabled(args: {
  adminUnlocked: boolean;
  saving?: boolean;
  policyLoaded?: boolean;
  policyError?: string | null;
  hasPolicy: boolean;
}): boolean {
  if (!args.adminUnlocked || args.saving) return false;
  if (!args.hasPolicy || args.policyLoaded === false) return false;
  if (args.policyError) return false;
  return true;
}

function statusTone(status: AutoSafeReadinessStatus): 'good' | 'warn' | 'bad' | 'neutral' | 'accent' | 'info' {
  switch (status) {
    case 'pass':
      return 'good';
    case 'warn':
    case 'pending':
      return 'warn';
    case 'block':
      return 'bad';
    case 'pending_commit_recheck':
      return 'info';
    case 'not_applicable':
      return 'neutral';
    default:
      return 'neutral';
  }
}

export function AutoSafeReadinessCard({
  readiness,
  policy,
  policyLoaded = true,
  policyError = null,
  adminUnlocked,
  saving = false,
  onSave,
  onReload,
}: {
  readiness: AutoSafeReadiness | null;
  policy: QualityPolicy | null;
  policyLoaded?: boolean;
  policyError?: string | null;
  adminUnlocked: boolean;
  saving?: boolean;
  onSave: (payload: Record<string, unknown>) => Promise<void> | void;
  onReload?: () => void;
}) {
  const [selectedTier, setSelectedTier] = useState<string>('monitor_streaming');
  const [tierTouched, setTierTouched] = useState(false);
  const [confirmBuiltin, setConfirmBuiltin] = useState(false);
  const [scheduleMode, setScheduleMode] = useState<'manual' | 'interval' | 'weekly'>('interval');
  const [intervalH, setIntervalH] = useState(6);
  const [anchorHHMM, setAnchorHHMM] = useState('02:30');
  const [timezone, setTimezone] = useState('Asia/Shanghai');
  const [weekdays, setWeekdays] = useState<number[]>([6]);
  const [timeHHMM, setTimeHHMM] = useState('03:00');
  const [formNotice, setFormNotice] = useState('');

  useEffect(() => {
    if (!policy) return;
    setSelectedTier(typeof policy.evidence_tier === 'string' ? policy.evidence_tier : 'monitor_streaming');
    setTierTouched(false);
    setConfirmBuiltin(false);
    setScheduleMode(
      policy.schedule_mode === 'manual' || policy.schedule_mode === 'weekly' ? policy.schedule_mode : 'interval',
    );
    setIntervalH(policy.schedule_interval_h || 6);
    setAnchorHHMM(policy.schedule_anchor_hhmm || '02:30');
    setTimezone(policy.timezone || 'Asia/Shanghai');
    setWeekdays(policy.schedule_weekdays?.length ? policy.schedule_weekdays : [6]);
    setTimeHHMM(policy.schedule_time_hhmm || '03:00');
  }, [policy]);

  const storedTier = readiness?.raw_evidence_tier ?? policy?.evidence_tier ?? '';
  const storedTierDisplay =
    storedTier === ''
      ? 'monitor_streaming（未显式配置，保持旧策略）'
      : storedTier === 'monitor_streaming' || storedTier === 'builtin_reachability'
      ? storedTier
      : 'unknown（原始值已保留，自动发布保持阻塞）';
  const storedConfirmed = Boolean(readiness?.evidence_tier_confirmed || policy?.evidence_tier_confirmed);
  const capabilityNote =
    readiness?.evidence_capability_note ||
    policy?.evidence_capability_note ||
    (selectedTier === 'builtin_reachability' ? BUILTIN_DISCLOSURE : '');
  const items = readiness?.items || [];
  const saveEnabled = isAutoSafeSaveEnabled({
    adminUnlocked,
    saving,
    policyLoaded,
    policyError,
    hasPolicy: Boolean(policy),
  });
  const selectedTierKnown = selectedTier === 'monitor_streaming' || selectedTier === 'builtin_reachability';

  const handleSave = () => {
    if (!saveEnabled) {
      setFormNotice('策略尚未加载成功或当前无保存权限，保存已禁用；只读就绪清单仍可查看。');
      return;
    }
    const payload = buildAutoSafePolicyPayload({
      selectedTier,
      confirmBuiltin,
      includeEvidenceTier: tierTouched,
      scheduleMode,
      intervalH,
      anchorHHMM,
      timezone,
      weekdays,
      timeHHMM,
    });
    setFormNotice('正在保存策略…');
    void Promise.resolve(onSave(payload))
      .then(() => {
        setFormNotice('策略已保存；就绪清单仅为只读摘要，最终发布仍由提交锁内实时门禁复核。');
      })
      .catch(() => {
        setFormNotice('保存失败，请查看页面提示后重试；未静默变更证据等级或发布模式。');
      });
  };

  return (
    <div className="card p-4 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-sm font-semibold flex items-center gap-2">
            <ClipboardList className="h-4 w-4 text-[var(--accent)]" />
            <span>自动托管就绪清单（只读）</span>
            <StatusBadge tone="info">只读摘要 · 不构成发布授权</StatusBadge>
          </h2>
          <p className="text-[11px] muted-text mt-1">
            仅读取内存快照，不触发探测、重建或磁盘写入；真正的自动发布仍由提交锁内实时门禁决定。
          </p>
        </div>
        {onReload && (
          <button
            type="button"
            onClick={onReload}
            className="inline-flex items-center gap-1 rounded-lg px-2.5 py-1 text-xs pill-surface hover:border-[var(--accent)] cursor-pointer"
          >
            <RefreshCw className="h-3 w-3" />
            刷新只读清单
          </button>
        )}
      </div>

      {readiness?.notice && (
        <div className="rounded-lg border border-sky-500/35 bg-sky-500/8 px-3 py-2 text-[11px] text-sky-800 dark:text-sky-200 flex items-start gap-2">
          <ShieldAlert className="h-3.5 w-3.5 mt-0.5 shrink-0" />
          <span>{readiness.notice}</span>
        </div>
      )}

      {!readiness ? (
        <div className="text-xs muted-text">正在读取只读就绪清单…</div>
      ) : (
        <ol className="grid gap-2 md:grid-cols-2">
          {items.map((it, idx) => (
            <li
              key={it.id}
              data-readiness-id={it.id}
              data-readiness-status={it.status}
              className={`rounded-xl border p-3 text-xs space-y-1 ${
                it.status === 'pass'
                  ? 'border-emerald-500/30 bg-emerald-500/5'
                  : it.status === 'block'
                  ? 'border-rose-500/35 bg-rose-500/5'
                  : it.status === 'warn' || it.status === 'pending'
                  ? 'border-amber-500/35 bg-amber-500/5'
                  : 'border-[var(--border)] bg-[var(--surface-muted)]'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold">
                  {idx + 1}. {it.title}
                </span>
                <StatusBadge tone={statusTone(it.status)}>
                  {READINESS_STATUS_LABELS[it.status] || it.status}
                </StatusBadge>
              </div>
              <p className="muted-text leading-snug">{it.detail}</p>
              <div className="flex flex-wrap items-center gap-2 text-[11px] muted-text">
                {it.id === 'best_candidate_windows' && (
                  <span className="font-mono">
                    {it.current_windows ?? 0}/{it.required_windows ?? 3} 窗口
                  </span>
                )}
                {it.next_run_at && (
                  <span className="inline-flex items-center gap-1">
                    <Clock className="h-3 w-3" />
                    下次调度：{it.next_run_at}
                  </span>
                )}
              </div>
            </li>
          ))}
        </ol>
      )}

      <div className="rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] p-3.5 space-y-3 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="font-semibold">证据等级与调度设置</div>
          <div className="flex flex-wrap items-center gap-1.5 muted-text">
            <span>当前策略证据等级：{storedTierDisplay}</span>
            <StatusBadge tone={storedConfirmed ? 'good' : 'warn'}>
              {storedConfirmed ? '已显式确认' : '未确认'}
            </StatusBadge>
          </div>
        </div>

        <div className="grid sm:grid-cols-2 gap-3">
          <div>
            <label className="muted-text font-medium" htmlFor="autosafe-evidence-tier">
              自动发布证据等级 evidence_tier
            </label>
            <select
              id="autosafe-evidence-tier"
              value={selectedTier}
              onChange={(e) => {
                const v = e.target.value === 'builtin_reachability' ? 'builtin_reachability' : 'monitor_streaming';
                setSelectedTier(v);
                setTierTouched(true);
                setConfirmBuiltin(false);
                setFormNotice(
                  v === 'builtin_reachability'
                    ? '已选择较弱证据等级；请阅读下方说明并勾选确认，保存后才会写入策略。'
                    : '已选择 monitor_streaming；保存后需保持 daepulse-monitor 可用。',
                );
              }}
              className="mt-1 w-full rounded-xl border border-[var(--border)] bg-[var(--surface)] px-3 py-2 text-xs"
            >
              <option value="monitor_streaming">monitor_streaming（流式监测，需要 daepulse-monitor）</option>
              <option value="builtin_reachability">builtin_reachability（内置 5 项匿名可达性，较弱证据）</option>
              {!selectedTierKnown && (
                <option value={selectedTier}>
                  {selectedTier === ''
                    ? '未显式配置（保持旧策略，仅在有显式改动时发送 evidence_tier）'
                    : '未知 evidence_tier（保持原值；不会静默降级，自动发布保持阻塞）'}
                </option>
              )}
            </select>
          </div>
          <div>
            <label className="muted-text font-medium" htmlFor="autosafe-timezone">
              策略时区（IANA，如 Asia/Shanghai）
            </label>
            <input
              id="autosafe-timezone"
              value={timezone}
              onChange={(e) => setTimezone(e.target.value)}
              placeholder="Asia/Shanghai"
              className="mt-1 w-full rounded-xl border border-[var(--border)] bg-[var(--surface)] px-3 py-2 text-xs"
            />
          </div>
        </div>

        {(selectedTier === 'builtin_reachability' || storedTier === 'builtin_reachability') && (
          <div className="rounded-xl border border-amber-500/40 bg-amber-500/8 p-3 space-y-2 text-amber-900 dark:text-amber-100">
            <div className="font-semibold flex items-center gap-1.5">
              <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
              <span>弱证据等级诚实披露</span>
            </div>
            <p className="leading-relaxed">{BUILTIN_DISCLOSURE}</p>
            {capabilityNote && capabilityNote !== BUILTIN_DISCLOSURE && (
              <p className="muted-text leading-relaxed">服务端说明：{capabilityNote}</p>
            )}
            <label className="flex items-start gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={confirmBuiltin}
                onChange={(e) => {
                  setConfirmBuiltin(e.target.checked);
                  setFormNotice(
                    e.target.checked
                      ? '已显式确认 builtin_reachability 弱证据说明；保存时才会提交确认字段。'
                      : '未确认弱证据说明；服务端将拒绝选择或启用 builtin_reachability 自动发布。',
                  );
                }}
                className="mt-0.5"
              />
              <span>
                我已知悉并确认：builtin_reachability 仅证明 5 项服务匿名可达，不代表登录、模型调用或流式响应，StreamDone 恒为 false。
              </span>
            </label>
          </div>
        )}

        <div className="flex flex-wrap items-center gap-2 pt-1 border-t border-[var(--border)]">
          <label className="muted-text font-medium" htmlFor="autosafe-schedule-mode">
            评测周期
          </label>
          <select
            id="autosafe-schedule-mode"
            value={scheduleMode}
            onChange={(e) => {
              const v = e.target.value;
              setScheduleMode(v === 'manual' || v === 'weekly' ? v : 'interval');
              setFormNotice('已修改表单；点击保存后才会写入策略。');
            }}
            className="rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1.5 text-xs"
          >
            <option value="interval">interval（固定间隔）</option>
            <option value="weekly">weekly（每周）</option>
            <option value="manual">manual（仅手动）</option>
          </select>
          <span className="muted-text">每</span>
          <input
            type="number"
            min={1}
            max={720}
            value={intervalH}
            onChange={(e) => {
              setIntervalH(Number(e.target.value) || 1);
              setFormNotice('已修改表单；点击保存后才会写入策略。');
            }}
            className="w-20 rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1.5 text-xs"
            aria-label="评测间隔小时"
          />
          <span className="muted-text">小时，锚点</span>
          <input
            type="time"
            value={anchorHHMM || '02:30'}
            onChange={(e) => {
              setAnchorHHMM(e.target.value);
              setFormNotice('已修改表单；点击保存后才会写入策略。');
            }}
            className="rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1.5 text-xs"
            aria-label="周期锚点 HH:MM"
          />
          <button
            type="button"
            onClick={() => {
              const patch = recommendedSchedulePatch();
              setScheduleMode(patch.schedule_mode);
              setIntervalH(patch.schedule_interval_h);
              setAnchorHHMM(patch.schedule_anchor_hhmm);
              setFormNotice('已填入推荐周期到表单（尚未写入磁盘）；请点击保存策略后生效。');
            }}
            className="rounded-lg pill-surface hover:border-[var(--accent)] px-2.5 py-1.5 text-xs font-medium cursor-pointer"
          >
            {RECOMMENDED_SCHEDULE_LABEL}
          </button>
        </div>

        {timeHHMM && weekdays.length > 0 && (
          <div className="text-[11px] muted-text">
            保留现有 weekly 设置：周 {weekdays.join('、')} {timeHHMM}（修改周期模式不会丢弃该字段）。
          </div>
        )}

        {formNotice && (
          <div className="text-[11px] text-[var(--accent)] flex items-center gap-1.5">
            <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
            <span>{formNotice}</span>
          </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
          <span className="text-[11px] muted-text">
            {policyError
              ? '策略加载失败（可能无管理员权限或请求失败）；保存已禁用，只读就绪清单仍独立展示。'
              : !policyLoaded || !policy
              ? '策略尚未加载成功，保存已禁用；只读就绪清单仍可查看。'
              : '保存只更新本表单中的策略字段，不会自动切换发布模式，也不会清除自动暂停状态；未修改证据等级时不会发送 evidence_tier。'}
          </span>
          <button
            type="button"
            disabled={!saveEnabled}
            onClick={handleSave}
            className="rounded-xl bg-teal-700 hover:bg-teal-800 disabled:opacity-50 text-white px-4 py-2 text-xs font-semibold cursor-pointer"
          >
            {saving ? '保存中...' : '保存证据等级与调度策略'}
          </button>
        </div>
      </div>
    </div>
  );
}
