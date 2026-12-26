import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Pin,
  Play,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  Upload,
} from 'lucide-react';
import { apiFetch, formatTime } from '../api/client';
import { StatusBadge } from '../components/StatusBadge';
import type { StudioCandidateReport, StudioPublishResult, StudioStepResult } from '../types/api';

const STEP_LABELS: Record<string, string> = {
  rollback_status: '基线状态记录',
  sha_guard: '线上指纹一致性',
  stage_validate: '暂存并 dae validate',
  dae_validate: 'dae validate 预校验',
  backup: '备份旧配置',
  write_config: '原子写入配置',
  reload_dae: '重载/启动 dae',
  manager_apply: 'dae-manager 热重载',
  manager_rollback: 'dae-manager 安全回滚',
  auto_rollback: '自动回滚恢复',
  domestic_direct: '国内直连 (baidu)',
  global_proxy: '国际代理 (gstatic)',
  ai_gemini: 'AI 连通 (Gemini)',
  ai_cloudcode: 'AI 连通 (Cloud Code)',
  dae_groups: 'DAE 在线分组健康',
};

const PUBLISH_MODES: { id: 'manual' | 'assisted' | 'auto_safe'; label: string; desc: string }[] = [
  { id: 'manual', label: '仅评测预览', desc: '只评测和展示差异，不改动路由器配置' },
  { id: 'assisted', label: '手动确认更新', desc: '评测发现优化后，点击确认即可校验并更新' },
  { id: 'auto_safe', label: '评测后自动更新', desc: '定时评测通过后自动备份、校验、更新，异常自动回滚' },
];

export function StudioPage({ adminUnlocked }: { adminUnlocked: boolean }) {
  const [report, setReport] = useState<StudioCandidateReport | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [switchingMode, setSwitchingMode] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [verifySteps, setVerifySteps] = useState<StudioStepResult[] | null>(null);
  const [showDiagnostics, setShowDiagnostics] = useState(false);
  const [showPreview, setShowPreview] = useState(false);
  const [toast, setToast] = useState<{ tone: 'good' | 'bad'; text: string } | null>(null);

  const notify = (tone: 'good' | 'bad', text: string) => {
    setToast({ tone, text });
    window.setTimeout(() => setToast(null), 5500);
  };

  const load = useCallback(async () => {
    try {
      const data = await apiFetch<StudioCandidateReport>('/api/studio/candidate');
      setReport(data);
      if (data.lint_passed < data.lint_total) {
        setShowDiagnostics(true);
      }
    } catch {
      // ignore transient error
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const handleModeChange = async (mode: 'manual' | 'assisted' | 'auto_safe') => {
    if (!adminUnlocked) {
      notify('bad', '请先解锁管理模式');
      return;
    }
    if (report?.publish_mode === mode) return;
    if (
      mode === 'auto_safe' &&
      !window.confirm('切换为「评测后自动更新」后，定时评测通过且满足保护条件时将自动备份并热重载路由器配置（验收失败会自动回滚并暂停自动更新）。是否继续？')
    ) {
      return;
    }
    setSwitchingMode(true);
    try {
      await apiFetch('/api/quality/policy', {
        method: 'PUT',
        body: JSON.stringify({ publish_mode: mode }),
      });
      const label = PUBLISH_MODES.find((m) => m.id === mode)?.label || mode;
      notify('good', `已切换为「${label}」模式`);
      await load();
    } catch (err) {
      notify('bad', err instanceof Error ? err.message : '切换模式失败');
    } finally {
      setSwitchingMode(false);
    }
  };

  const handleRebuild = async () => {
    if (!adminUnlocked) {
      notify('bad', '请先解锁管理模式');
      return;
    }
    setBusy(true);
    try {
      const data = await apiFetch<StudioCandidateReport>('/api/studio/candidate/rebuild', { method: 'POST' });
      setReport(data);
      if (data.lint_passed < data.lint_total) {
        setShowDiagnostics(true);
      }
      notify('good', `已刷新差异与校验（通过 ${data.lint_passed}/${data.lint_total}）`);
    } catch (err) {
      notify('bad', err instanceof Error ? err.message : '刷新失败');
    } finally {
      setBusy(false);
    }
  };

  const handleVerify = async () => {
    if (!adminUnlocked) {
      notify('bad', '请先解锁管理模式');
      return;
    }
    setVerifying(true);
    try {
      const res = await apiFetch<{ ok: boolean; steps: StudioStepResult[] }>('/api/studio/verify', { method: 'POST' });
      setVerifySteps(res.steps || []);
      notify(res.ok ? 'good' : 'bad', res.ok ? '连通性自检全部通过' : '部分连通性检查未通过，请查看明细');
    } catch (err) {
      notify('bad', err instanceof Error ? err.message : '自检失败');
    } finally {
      setVerifying(false);
    }
  };

  const handleResumeAuto = async () => {
    if (!adminUnlocked) {
      notify('bad', '请先解锁管理模式');
      return;
    }
    try {
      await apiFetch('/api/studio/auto/resume', { method: 'POST' });
      notify('good', '已恢复自动更新');
      await load();
    } catch (err) {
      notify('bad', err instanceof Error ? err.message : '恢复失败');
    }
  };

  const handlePublish = async () => {
    if (!adminUnlocked) {
      notify('bad', '请先解锁管理模式');
      return;
    }
    const label = report?.config_mode === 'fresh_managed'
      ? '确定生成安全基线配置并写入/启动 dae 吗？写入前将执行 validate 并自动备份旧配置。'
      : '确定校验并更新路由器配置吗？将自动执行：校验 → 备份当前配置 → 热重载 → 连通性验收 → 异常自动回滚。';
    if (!window.confirm(label)) return;
    setBusy(true);
    try {
      const res = await apiFetch<StudioPublishResult>('/api/studio/publish', { method: 'POST' });
      notify('good', res.message || '更新成功');
      await load();
    } catch (err) {
      notify('bad', err instanceof Error ? err.message : '更新已拦截或自动回滚');
      await load();
    } finally {
      setBusy(false);
    }
  };

  const handleRollback = async () => {
    if (!adminUnlocked) {
      notify('bad', '请先解锁管理模式');
      return;
    }
    if (!window.confirm('确定回滚到上一已验证版本吗？')) return;
    setBusy(true);
    try {
      const res = await apiFetch<StudioPublishResult>('/api/studio/rollback', { method: 'POST' });
      notify('good', res.message || '回滚完成');
      await load();
    } catch (err) {
      notify('bad', err instanceof Error ? err.message : '回滚已拦截');
      await load();
    } finally {
      setBusy(false);
    }
  };

  const rbTone =
    report?.rollback.state === 'SYNCED' || report?.rollback.state === 'FRESH_READY'
      ? 'good'
      : report?.rollback.state === 'STALE' || report?.rollback.state === 'ERROR'
      ? 'bad'
      : 'neutral';

  const canRollback = Boolean(
    adminUnlocked &&
      report?.rollback.deploy_enabled &&
      (report.rollback.state === 'SYNCED' ||
        (report.config_mode === 'fresh_managed' && Boolean(report.rollback.prev_sha))),
  );

  const publishLabel =
    report?.config_mode === 'fresh_managed' ? '生成并启动基线' : '校验并更新配置';

  const hasChanges = Boolean(report?.has_changes);
  const currentModeMeta = PUBLISH_MODES.find((m) => m.id === (report?.publish_mode || 'assisted')) || PUBLISH_MODES[1];
  const allLintPass = Boolean(report && report.lint_passed >= report.lint_total);

  return (
    <div className="space-y-5">
      {toast && (
        <div
          className={`rounded-xl px-4 py-3 text-sm border ${
            toast.tone === 'good'
              ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
              : 'border-rose-500/40 bg-rose-500/10 text-rose-700 dark:text-rose-300'
          }`}
        >
          {toast.text}
        </div>
      )}

      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight flex flex-wrap items-center gap-2">
            <SlidersHorizontal className="h-5 w-5 text-[var(--accent)]" />
            <span>配置管理</span>
            {report && (
              <StatusBadge tone={report.config_mode === 'existing_layered' ? 'good' : 'accent'}>
                {report.config_mode === 'existing_layered' ? '保护现有配置' : '新设备托管'}
              </StatusBadge>
            )}
          </h1>
          <p className="text-xs muted-text mt-1">
            根据节点评测结果生成受管分组差异，校验通过后即可安全更新（自动备份，异常自动回滚）。
            {report?.generated_at ? ` · 更新于 ${formatTime(report.generated_at, true)}` : ''}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleRebuild}
            disabled={busy || !adminUnlocked}
            className="inline-flex items-center gap-1.5 rounded-xl px-3.5 py-2 text-xs font-medium pill-surface hover:border-[var(--accent)] disabled:opacity-50 cursor-pointer"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${busy ? 'animate-spin' : ''}`} />
            重新生成
          </button>
          <button
            type="button"
            onClick={handleRollback}
            disabled={busy || !canRollback}
            className="inline-flex items-center gap-1.5 rounded-xl px-3.5 py-2 text-xs font-medium pill-surface hover:border-amber-500 disabled:opacity-45 cursor-pointer"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            回滚上一版
          </button>
          <button
            type="button"
            onClick={handlePublish}
            disabled={busy || !adminUnlocked || !report?.deploy_ready}
            className="inline-flex items-center gap-1.5 rounded-xl bg-teal-700 hover:bg-teal-800 disabled:opacity-45 text-white px-4 py-2 text-xs font-semibold cursor-pointer"
          >
            <Upload className="h-3.5 w-3.5" />
            {publishLabel}
          </button>
        </div>
      </div>

      {/* Unified Publish Mode Switcher */}
      <div className="card p-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="text-sm font-semibold">配置更新模式</div>
          <div className="text-xs muted-text mt-0.5">{currentModeMeta.desc}</div>
        </div>
        <div className="inline-flex rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] p-1 gap-1">
          {PUBLISH_MODES.map((m) => {
            const active = (report?.publish_mode || 'assisted') === m.id;
            return (
              <button
                key={m.id}
                type="button"
                disabled={switchingMode || !adminUnlocked}
                onClick={() => handleModeChange(m.id)}
                className={`rounded-lg px-3 py-1.5 text-xs font-medium transition cursor-pointer disabled:opacity-50 ${
                  active
                    ? 'bg-teal-700 text-white shadow-sm'
                    : 'hover:bg-[var(--surface)] muted-text'
                }`}
              >
                {m.label}
              </button>
            );
          })}
        </div>
      </div>

      {/* Auto-paused alert */}
      {report?.auto_paused && (
        <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-xs text-amber-800 dark:text-amber-200 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            <span>
              <strong>自动更新已暂停</strong>：{report.auto_pause_reason || '上次自动更新验收未通过并已回滚'}
            </span>
          </div>
          {adminUnlocked && (
            <button
              type="button"
              onClick={handleResumeAuto}
              className="inline-flex items-center gap-1 rounded-lg bg-amber-600 hover:bg-amber-700 text-white px-3 py-1 font-medium cursor-pointer"
            >
              <Play className="h-3 w-3" />
              恢复自动更新
            </button>
          )}
        </div>
      )}

      {/* Single Clean Status Summary Banner */}
      {report && (
        report.deploy_block_msg ? (
          <div className="rounded-xl border border-amber-500/35 bg-amber-500/8 px-4 py-3 text-xs text-amber-800 dark:text-amber-200 flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 shrink-0" />
            <span>{report.deploy_block_msg}</span>
          </div>
        ) : report.config_mode === 'existing_layered' && !hasChanges ? (
          <div className="rounded-xl border border-emerald-500/35 bg-emerald-500/8 px-4 py-3 text-xs text-emerald-800 dark:text-emerald-200 flex items-center gap-2">
            <CheckCircle2 className="h-4 w-4 shrink-0" />
            <span>校验通过（{report.lint_passed}/{report.lint_total}）· 当前线上配置已是最优，无需更新</span>
          </div>
        ) : (
          <div className="rounded-xl border border-emerald-500/35 bg-emerald-500/8 px-4 py-3 text-xs text-emerald-800 dark:text-emerald-200 flex items-center gap-2">
            <CheckCircle2 className="h-4 w-4 shrink-0" />
            <span>校验通过（{report.lint_passed}/{report.lint_total}）· 发现可优化分组，可安全更新（更新前自动备份，异常自动回滚）</span>
          </div>
        )
      )}

      {loading ? (
        <div className="card p-6 text-center text-sm muted-text">正在生成优化差异与校验结果…</div>
      ) : (
        <>
          {/* Primary Card: Group Diff */}
          <div className="card p-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="text-sm font-semibold flex items-center gap-2">
                <Sparkles className="h-4 w-4 text-[var(--accent)]" />
                分组优化差异（Diff）
              </div>
              <span className="text-xs muted-text">订阅池 {report?.node_count ?? 0} 个节点</span>
            </div>
            {(report?.group_diffs?.length || 0) > 0 ? (
              <div className="grid md:grid-cols-2 gap-3">
                {report!.group_diffs!.map((d) => (
                  <div key={d.group} className="rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] p-3.5 space-y-1.5 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-sm">{d.group}</span>
                      <StatusBadge tone={(d.added?.length || 0) + (d.removed?.length || 0) > 0 ? 'warn' : 'good'}>
                        {d.reason || ((d.added?.length || 0) + (d.removed?.length || 0) > 0 ? '有变更' : '无需变更')}
                      </StatusBadge>
                    </div>
                    {(d.pinned?.length || 0) > 0 && (
                      <div className="flex items-center gap-1 text-[var(--accent)]">
                        <Pin className="h-3 w-3" />
                        <span>已保护置顶：{d.pinned!.join('、')}</span>
                      </div>
                    )}
                    {(d.kept?.length || 0) > 0 && <div className="muted-text">保留：{d.kept!.join('、')}</div>}
                    {(d.added?.length || 0) > 0 && (
                      <div className="text-emerald-700 dark:text-emerald-300">+ 将加入：{d.added!.join('、')}</div>
                    )}
                    {(d.removed?.length || 0) > 0 && (
                      <div className="text-rose-700 dark:text-rose-300">- 将移出：{d.removed!.join('、')}</div>
                    )}
                    {(d.skipped?.length || 0) > 0 && (
                      <div className="text-amber-700 dark:text-amber-300">跳过（线上未定义）：{d.skipped!.join('、')}</div>
                    )}
                  </div>
                ))}
              </div>
            ) : !report?.recommendations?.length ? (
              <div className="text-xs muted-text py-2">
                当前线上分组未触发滞回替换阈值（或尚未完成首轮节点评测）。
              </div>
            ) : (
              <div className="grid md:grid-cols-2 gap-3">
                {report.recommendations.map((rec) => (
                  <div key={rec.group} className="rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] p-3.5 space-y-1.5 text-xs">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-sm">{rec.group}</span>
                      <StatusBadge tone="warn">{rec.reason}</StatusBadge>
                    </div>
                    <div className="muted-text">当前在用：{rec.current.join('、')}</div>
                    {rec.added?.length > 0 && (
                      <div className="text-emerald-700 dark:text-emerald-300">+ 推荐加入：{rec.added.join('、')}</div>
                    )}
                    {rec.removed?.length > 0 && (
                      <div className="text-rose-700 dark:text-rose-300">- 建议移出：{rec.removed.join('、')}</div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Last Deploy Timeline (only when present) */}
          {report?.last_deploy && (
            <div className="card p-5 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="text-sm font-semibold flex items-center gap-2">
                  <Upload className="h-4 w-4 text-[var(--accent)]" />
                  <span>最近一次更新 / 回滚记录</span>
                  <StatusBadge tone={report.last_deploy.ok ? 'good' : report.last_deploy.rolled_back ? 'warn' : 'bad'}>
                    {report.last_deploy.ok ? '成功' : report.last_deploy.rolled_back ? '已自动回滚' : '失败'}
                  </StatusBadge>
                </div>
                <div className="text-xs muted-text">
                  {report.last_deploy.trigger} · {formatTime(report.last_deploy.at, true)}
                </div>
              </div>
              <div className="text-xs muted-text">{report.last_deploy.message}</div>
              {(report.last_deploy.steps?.length || 0) > 0 && (
                <div className="flex flex-wrap gap-2">
                  {report.last_deploy.steps!.map((s, idx) => (
                    <StatusBadge key={`${s.name}-${idx}`} tone={s.status === 'ok' ? 'good' : s.status === 'fail' ? 'bad' : 'neutral'}>
                      {STEP_LABELS[s.name] || s.name} · {s.detail || s.status}
                    </StatusBadge>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* Collapsed-by-default Diagnostics Accordion */}
          <div className="card p-5 space-y-4">
            <button
              type="button"
              onClick={() => setShowDiagnostics((v) => !v)}
              className="w-full flex items-center justify-between text-sm font-semibold cursor-pointer"
            >
              <span className="flex items-center gap-2">
                <ShieldCheck className="h-4 w-4 text-[var(--accent)]" />
                <span>校验明细与运维诊断（Lint / 指纹 / 自检 / 脱敏预览）</span>
                {report && (
                  <StatusBadge tone={allLintPass ? 'good' : 'bad'}>
                    Lint {report.lint_passed}/{report.lint_total}
                  </StatusBadge>
                )}
              </span>
              {showDiagnostics ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
            </button>

            {showDiagnostics && (
              <div className="space-y-4 pt-1 border-t border-[var(--border)]">
                {/* 8-item Lint grid */}
                <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-2.5 pt-2">
                  {(report?.lint_checks || []).map((c) => (
                    <div
                      key={c.id}
                      className={`rounded-xl border p-3 text-xs space-y-1 ${
                        c.status === 'pass'
                          ? 'border-emerald-500/35 bg-emerald-500/5'
                          : c.status === 'warn'
                          ? 'border-amber-500/35 bg-amber-500/5'
                          : 'border-rose-500/35 bg-rose-500/5'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-1 font-semibold">
                        <span className="truncate">{c.title}</span>
                        {c.status === 'pass' ? (
                          <CheckCircle2 className="h-3.5 w-3.5 text-emerald-500 shrink-0" />
                        ) : (
                          <AlertTriangle className={`h-3.5 w-3.5 shrink-0 ${c.status === 'warn' ? 'text-amber-500' : 'text-rose-500'}`} />
                        )}
                      </div>
                      <div className="text-[11px] muted-text leading-snug">{c.detail}</div>
                    </div>
                  ))}
                </div>

                {/* Rollback Baseline + On-demand Verify */}
                <div className="rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] p-4 flex flex-wrap items-center justify-between gap-3">
                  <div className="space-y-1 text-xs">
                    <div className="flex items-center gap-2 font-semibold">
                      <span>回滚快照基线</span>
                      <StatusBadge tone={rbTone}>{report?.rollback.state || '—'}</StatusBadge>
                    </div>
                    <div className="muted-text">{report?.rollback.detail || '只读模式'}</div>
                    {(report?.rollback.live_sha || report?.rollback.prev_sha) && (
                      <div className="text-[11px] font-mono muted-text">
                        {report.rollback.live_sha ? `线上 SHA: ${report.rollback.live_sha}` : ''}
                        {report.rollback.live_sha && report.rollback.prev_sha ? ' · ' : ''}
                        {report.rollback.prev_sha ? `上一版 SHA: ${report.rollback.prev_sha}` : ''}
                      </div>
                    )}
                    {report?.last_auto_publish_at && (
                      <div className="text-[11px] muted-text">
                        上次自动更新：{formatTime(report.last_auto_publish_at, true)}
                      </div>
                    )}
                  </div>
                  <button
                    type="button"
                    onClick={handleVerify}
                    disabled={verifying || !adminUnlocked}
                    className="inline-flex items-center gap-1.5 rounded-xl px-3.5 py-2 text-xs font-medium pill-surface hover:border-[var(--accent)] disabled:opacity-50 cursor-pointer"
                  >
                    <Activity className={`h-3.5 w-3.5 ${verifying ? 'animate-pulse' : ''}`} />
                    {verifying ? '检测中…' : '连通性自检'}
                  </button>
                </div>

                {verifySteps && verifySteps.length > 0 && (
                  <div className="flex flex-wrap gap-2">
                    {verifySteps.map((s) => (
                      <StatusBadge key={s.name} tone={s.status === 'ok' ? 'good' : s.status === 'fail' ? 'bad' : 'neutral'}>
                        <span>{STEP_LABELS[s.name] || s.name}</span>
                        <span className="opacity-75">· {s.detail || s.status} ({s.duration_ms}ms)</span>
                      </StatusBadge>
                    ))}
                  </div>
                )}

                {/* Collapsible Redacted Preview */}
                <div className="rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] p-3.5 space-y-2.5">
                  <button
                    type="button"
                    onClick={() => setShowPreview((v) => !v)}
                    className="w-full flex items-center justify-between text-xs font-semibold cursor-pointer"
                  >
                    <span>脱敏候选配置预览（零明文凭据 / 零节点 IP）</span>
                    {showPreview ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
                  </button>
                  {showPreview && (
                    <pre className="rounded-lg bg-[var(--surface)] border border-[var(--border)] p-3 text-[11px] font-mono overflow-x-auto max-h-96 leading-relaxed">
                      {report?.starter_preview || '暂无预览'}
                    </pre>
                  )}
                </div>
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}
