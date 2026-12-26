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
  rollback_status: '回滚基线核验',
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

export function StudioPage({ adminUnlocked }: { adminUnlocked: boolean }) {
  const [report, setReport] = useState<StudioCandidateReport | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [verifySteps, setVerifySteps] = useState<StudioStepResult[] | null>(null);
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
    } catch {
      // ignore transient error
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const handleRebuild = async () => {
    if (!adminUnlocked) {
      notify('bad', '请先解锁管理模式');
      return;
    }
    setBusy(true);
    try {
      const data = await apiFetch<StudioCandidateReport>('/api/studio/candidate/rebuild', { method: 'POST' });
      setReport(data);
      notify('good', `已重新生成候选与 8 项不变量校验（通过 ${data.lint_passed}/${data.lint_total}）`);
    } catch (err) {
      notify('bad', err instanceof Error ? err.message : '重新生成失败');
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
      notify('good', '已恢复 auto_safe 自动优选发布');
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
      : '确定通过 dae-manager 受控发布到路由器吗？将执行 校验 → 备份 → 热重载 → 验收 → 失败自动回滚。';
    if (!window.confirm(label)) return;
    setBusy(true);
    try {
      const res = await apiFetch<StudioPublishResult>('/api/studio/publish', { method: 'POST' });
      notify('good', res.message || '发布成功');
      await load();
    } catch (err) {
      notify('bad', err instanceof Error ? err.message : '发布已拦截或自动回滚');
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
    if (!window.confirm('确定执行安全回滚到上一已验证基线吗？')) return;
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

  const publishLabel =
    report?.config_mode === 'fresh_managed' ? '一键生成并启动基线' : '校验并热重载发布';

  const publishModeText =
    report?.publish_mode === 'auto_safe'
      ? 'auto_safe 自动优选'
      : report?.publish_mode === 'assisted'
      ? 'assisted 辅助确认'
      : 'manual 手动';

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
            {report?.publish_mode && (
              <StatusBadge tone={report.auto_paused ? 'warn' : 'neutral'}>
                {publishModeText}
              </StatusBadge>
            )}
          </h1>
          <p className="text-xs muted-text mt-1">
            聚合订阅库与节点评测评分，执行 8 项安全不变量 Lint、脱敏 Diff 预览与受控发布/自动回滚闭环。
            {report?.generated_at ? ` · 生成于 ${formatTime(report.generated_at, true)}` : ''}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleVerify}
            disabled={verifying || !adminUnlocked}
            className="inline-flex items-center gap-1.5 rounded-xl px-3.5 py-2 text-xs font-medium pill-surface hover:border-[var(--accent)] disabled:opacity-50 cursor-pointer"
          >
            <Activity className={`h-3.5 w-3.5 ${verifying ? 'animate-pulse' : ''}`} />
            连通性自检
          </button>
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
            disabled={busy || !adminUnlocked || !report?.rollback.deploy_enabled}
            className="inline-flex items-center gap-1.5 rounded-xl px-3.5 py-2 text-xs font-medium pill-surface hover:border-amber-500 disabled:opacity-45 cursor-pointer"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            一键安全回滚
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

      {/* Auto-paused alert */}
      {report?.auto_paused && (
        <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-xs text-amber-800 dark:text-amber-200 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            <span>
              <strong>auto_safe 已自动暂停</strong>：{report.auto_pause_reason || '上次自动发布验收失败并已回滚'}
            </span>
          </div>
          {adminUnlocked && (
            <button
              type="button"
              onClick={handleResumeAuto}
              className="inline-flex items-center gap-1 rounded-lg bg-amber-600 hover:bg-amber-700 text-white px-3 py-1 font-medium cursor-pointer"
            >
              <Play className="h-3 w-3" />
              恢复自动优选
            </button>
          )}
        </div>
      )}

      {/* Safety notice */}
      {report?.deploy_block_msg && (
        <div className="rounded-xl border border-teal-500/35 bg-teal-500/8 px-4 py-3 text-xs text-teal-800 dark:text-teal-200 flex items-center gap-2">
          <ShieldCheck className="h-4 w-4 shrink-0" />
          <span>{report.deploy_block_msg}</span>
        </div>
      )}

      {/* On-demand verify timeline */}
      {verifySteps && verifySteps.length > 0 && (
        <div className="card p-4 space-y-2.5">
          <div className="text-xs font-semibold flex items-center gap-2">
            <Activity className="h-4 w-4 text-[var(--accent)]" />
            <span>实时连通性自检结果</span>
          </div>
          <div className="flex flex-wrap gap-2">
            {verifySteps.map((s) => (
              <StatusBadge key={s.name} tone={s.status === 'ok' ? 'good' : s.status === 'fail' ? 'bad' : 'neutral'}>
                <span>{STEP_LABELS[s.name] || s.name}</span>
                <span className="opacity-75">· {s.detail || s.status} ({s.duration_ms}ms)</span>
              </StatusBadge>
            ))}
          </div>
        </div>
      )}

      {/* KPI Row */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="card p-4">
          <div className="text-xs muted-text">8 项不变量校验</div>
          <div className="text-2xl font-bold mt-1">
            {report?.lint_passed ?? 0}
            <span className="text-xs font-normal muted-text ml-1">/ {report?.lint_total ?? 8}</span>
          </div>
        </div>
        <div className="card p-4">
          <div className="text-xs muted-text">回滚基线状态</div>
          <div className="mt-2">
            <StatusBadge tone={rbTone}>{report?.rollback.state || '—'}</StatusBadge>
          </div>
          <div className="text-[11px] muted-text mt-1 truncate">{report?.rollback.detail || '只读模式'}</div>
          {(report?.rollback.live_sha || report?.rollback.prev_sha) && (
            <div className="text-[10px] font-mono muted-text mt-0.5 truncate">
              {report.rollback.live_sha ? `线上 ${report.rollback.live_sha}` : ''}
              {report.rollback.live_sha && report.rollback.prev_sha ? ' · ' : ''}
              {report.rollback.prev_sha ? `回滚 ${report.rollback.prev_sha}` : ''}
            </div>
          )}
        </div>
        <div className="card p-4">
          <div className="text-xs muted-text">候选分组变更</div>
          <div className="text-2xl font-bold mt-1">
            {(report?.group_diffs?.length ? report.group_diffs.filter((d) => (d.added?.length || 0) + (d.removed?.length || 0) > 0).length : report?.recommendations?.length) ?? 0} 组
          </div>
          {report?.last_auto_publish_at && (
            <div className="text-[10px] muted-text mt-1">
              上次自动发布 {formatTime(report.last_auto_publish_at, true)}
            </div>
          )}
        </div>
        <div className="card p-4">
          <div className="text-xs muted-text">统一订阅池节点</div>
          <div className="text-2xl font-bold mt-1">{report?.node_count ?? 0}</div>
        </div>
      </div>

      {/* Last Deploy Timeline */}
      {report?.last_deploy && (
        <div className="card p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="text-sm font-semibold flex items-center gap-2">
              <Upload className="h-4 w-4 text-[var(--accent)]" />
              <span>最近一次发布 / 回滚记录</span>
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

      {loading ? (
        <div className="card p-6 text-center text-sm muted-text">正在生成候选配置报告…</div>
      ) : (
        <>
          {/* 8-item Invariant Lint Grid */}
          <div className="card p-5 space-y-3">
            <div className="text-sm font-semibold flex items-center gap-2">
              <ShieldCheck className="h-4 w-4 text-[var(--accent)]" />
              8 项不变量安全校验（Lint）
            </div>
            <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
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
          </div>

          {/* Group Diff (Mapped Patcher Diff or Quality Recommendations) */}
          <div className="card p-5 space-y-3">
            <div className="text-sm font-semibold flex items-center gap-2">
              <Sparkles className="h-4 w-4 text-[var(--accent)]" />
              分组级脱敏优化建议（Diff）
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

          {/* Collapsible Redacted Preview */}
          <div className="card p-5 space-y-3">
            <button
              type="button"
              onClick={() => setShowPreview((v) => !v)}
              className="w-full flex items-center justify-between text-sm font-semibold cursor-pointer"
            >
              <span>脱敏候选配置预览（零明文凭据 / 零节点 IP）</span>
              {showPreview ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
            </button>
            {showPreview && (
              <pre className="rounded-xl bg-[var(--surface-muted)] border border-[var(--border)] p-4 text-[11px] font-mono overflow-x-auto max-h-96 leading-relaxed">
                {report?.starter_preview || '暂无预览'}
              </pre>
            )}
          </div>
        </>
      )}
    </div>
  );
}
