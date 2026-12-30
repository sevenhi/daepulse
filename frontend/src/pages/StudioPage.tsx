import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  BarChart3,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  Cpu,

  Play,
  RefreshCw,
  RotateCcw,
  Route,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  Square,
  Upload,
} from 'lucide-react';
import { apiFetch, formatTime } from '../api/client';
import { StatusBadge } from '../components/StatusBadge';

import { NodeScoresTab } from '../components/studio/NodeScoresTab';
import { AutoSafeReadinessCard } from '../components/studio/AutoSafeReadinessCard';
import { loadAutoSafeData, policyRequestSequence, refreshAfterCandidate } from '../components/studio/autosafeData';

import type {
  AutoSafeReadiness,
  NodeScore,
  QualityCoreStatus,
  QualityPolicy,
  QualityStatus,
  StudioCandidateReport,
  StudioPublishResult,
  StudioStepResult,
} from '../types/api';

type StudioTab = 'diff' | 'scores';

const WEEKDAYS = [
  { val: 1, label: '一' },
  { val: 2, label: '二' },
  { val: 3, label: '三' },
  { val: 4, label: '四' },
  { val: 5, label: '五' },
  { val: 6, label: '六' },
  { val: 0, label: '日' },
];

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

export function StudioPage({
  onRouting,
  adminUnlocked,
  onCore,
}: {
  onRouting?: () => void;
  adminUnlocked: boolean;
  onCore: () => void;
}) {
  const [tab, setTab] = useState<StudioTab>('diff');
  const [report, setReport] = useState<StudioCandidateReport | null>(null);
  const [qStatus, setQStatus] = useState<QualityStatus | null>(null);
  const [policy, setPolicy] = useState<QualityPolicy | null>(null);
  const [policyLoaded, setPolicyLoaded] = useState(false);
  const [policyError, setPolicyError] = useState<string | null>(null);
  const [readiness, setReadiness] = useState<AutoSafeReadiness | null>(null);
  const [readinessStale, setReadinessStale] = useState(false);
  const [core, setCore] = useState<QualityCoreStatus | null>(null);
  const [household, setHousehold] = useState<Record<string, number>>({});
  const [scores, setScores] = useState<NodeScore[]>([]);

  // Leaderboard filter state
  const [groupTab, setGroupTab] = useState('');
  const [query, setQuery] = useState('');
  const [aliveOnly, setAliveOnly] = useState(false);
  const [liveOnly, setLiveOnly] = useState(false);

  // UI state
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [switchingMode, setSwitchingMode] = useState(false);
  const [savingPolicy, setSavingPolicy] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [verifySteps, setVerifySteps] = useState<StudioStepResult[] | null>(null);
  const [showDiagnostics, setShowDiagnostics] = useState(false);
  const [showPreview, setShowPreview] = useState(false);
  const [toast, setToast] = useState<{ tone: 'good' | 'bad'; text: string } | null>(null);

  const prevRunningRef = useRef<boolean>(false);

  const notify = useCallback((tone: 'good' | 'bad', text: string) => {
    setToast({ tone, text });
    window.setTimeout(() => setToast(null), 5000);
  }, []);

  const loadCandidate = useCallback(async () => {
    try {
      const data = await apiFetch<StudioCandidateReport>('/api/studio/candidate');
      setReport(data);
      if (data.lint_passed < data.lint_total) {
        setShowDiagnostics(true);
      }
    } catch {
      // ignore transient error
    }
  }, []);

  const loadQualityAndScores = useCallback(async () => {
    try {
      const [st, cs] = await Promise.all([
        apiFetch<QualityStatus>('/api/quality/status'),
        apiFetch<QualityCoreStatus>('/api/quality/core/status'),
      ]);
      setQStatus(st);
      setCore(cs);
      if (st.enabled) {
        const sc = await apiFetch<{ total: number; nodes: NodeScore[]; household_windows?: Record<string, number> }>(
          `/api/quality/scores?group=${encodeURIComponent(groupTab)}&q=${encodeURIComponent(query)}&alive_only=${aliveOnly ? '1' : '0'}&live_only=${liveOnly ? '1' : '0'}`,
        );
        setScores(sc.nodes || []);
        setHousehold(sc.household_windows || {});
      } else {
        setScores([]);
        setHousehold({});
      }
    } catch {
      // ignore transient error
    }
  }, [groupTab, query, aliveOnly, liveOnly]);

  const beginPolicyRequest = useRef(policyRequestSequence());
  const loadAutoSafe = useCallback(async (keepPolicyOnError = false) => {
    const current = await beginPolicyRequest.current.read();
    if (!current()) return;
    const result = await loadAutoSafeData(
      () => apiFetch<QualityPolicy>('/api/quality/policy'),
      () => apiFetch<AutoSafeReadiness>('/api/studio/auto-safe/readiness'),
    );
    if (!current()) return;
    if (result.readinessOk && result.readiness) {
      setReadiness(result.readiness);
      setReadinessStale(false);
    } else {
      // Keep the last known readiness summary for context, but mark it stale so
      // the UI never presents cached values as the current server state.
      setReadinessStale(true);
    }
    if (result.policyOk && result.policy) {
      setPolicy(result.policy);
      setPolicyLoaded(true);
      setPolicyError(null);
    } else if (keepPolicyOnError) {
      // The PUT response already provided the authoritative saved policy; a
      // failed follow-up GET must not erase or invalidate that displayed state.
      setReadinessStale(true);
    } else {
      // Admin policy failed (for example 403 for a viewer). Disable saving until a
      // policy is loaded again, but keep the independently fetched readiness summary.
      setPolicy(null);
      setPolicyLoaded(false);
      setPolicyError(result.policyError || 'policy request failed');
    }
  }, []);

  const loadCandidateAndReadiness = useCallback((keepPolicy = false) =>
    refreshAfterCandidate(loadCandidate, () => loadAutoSafe(keepPolicy)),
    [loadCandidate, loadAutoSafe]);

  const loadAll = useCallback(async () => {
    await Promise.all([loadCandidateAndReadiness(), loadQualityAndScores()]);
    setLoading(false);
  }, [loadCandidateAndReadiness, loadQualityAndScores]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  // Poll rapidly while evaluating or installing core
  useEffect(() => {
    if (!qStatus?.running && !core?.installing) return;
    const t = window.setInterval(loadQualityAndScores, 2000);
    return () => window.clearInterval(t);
  }, [qStatus?.running, core?.installing, loadQualityAndScores]);

  // Auto-refresh candidate diff when an evaluation run finishes
  useEffect(() => {
    const runningNow = Boolean(qStatus?.running);
    if (prevRunningRef.current && !runningNow) {
      void loadCandidateAndReadiness();
      loadQualityAndScores();
    }
    prevRunningRef.current = runningNow;
  }, [qStatus?.running, loadCandidateAndReadiness, loadQualityAndScores]);

  const currentMode: 'manual' | 'auto_safe' =
    report?.publish_mode === 'auto_safe' ? 'auto_safe' : 'manual';

  const handleModeChange = async (mode: 'manual' | 'auto_safe') => {
    if (!adminUnlocked) {
      notify('bad', '请先解锁管理模式');
      return;
    }
    if (currentMode === mode) return;
    if (
      mode === 'auto_safe' &&
      !window.confirm(
        '切换为「自动托管」后，定时评测通过且满足内置防抖与校验规则时，将自动备份并更新路由器配置（验收失败会自动回滚并暂停）。是否继续？',
      )
    ) {
      return;
    }
    setSwitchingMode(true);
    const { current, finish } = beginPolicyRequest.current.write();
    try {
      const body: Record<string, unknown> = { publish_mode: mode };
      const storedTier = policy?.evidence_tier || qStatus?.evidence_tier || '';
      if (mode === 'auto_safe' && storedTier === 'builtin_reachability') {
        if (
          !window.confirm(
            '当前证据等级为 builtin_reachability：仅证明 5 项服务匿名可达，不代表登录、模型调用或流式响应，StreamDone 恒为 false。确认使用该较弱证据等级启用自动托管？',
          )
        ) {
          finish();
          setSwitchingMode(false);
          return;
        }
        body.confirm_builtin_reachability = true;
        body.expected_evidence_tier = storedTier;
        body.expected_evidence_generation = policy?.evidence_generation ?? 0;
      }
      const saved = await apiFetch<QualityPolicy>('/api/quality/policy', {
        method: 'PUT',
        body: JSON.stringify(body),
      });
      finish();
      if (!current()) return;
      if (saved && typeof saved === 'object' && ('evidence_tier' in saved || 'publish_mode' in saved)) {
        setPolicy(saved);
        setPolicyLoaded(true);
        setPolicyError(null);
      }
      notify('good', mode === 'auto_safe' ? '已切换为「自动托管」模式' : '已切换为「手动管理」模式');
      await Promise.all([loadCandidateAndReadiness(true), loadQualityAndScores()]);
    } catch (err) {
      finish();
      if (current() && (err as { status?: number })?.status === 409) await loadAutoSafe();
      notify('bad', err instanceof Error ? err.message : '切换模式失败');
    } finally {
      setSwitchingMode(false);
    }
  };

  const handleSaveAutoPolicy = async (payload: Record<string, unknown>) => {
    if (!adminUnlocked) {
      notify('bad', '请先解锁管理模式');
      throw new Error('admin required');
    }
    if (!policyLoaded || !policy) {
      notify('bad', '策略尚未加载成功，无法保存');
      throw new Error('policy not loaded');
    }
    setSavingPolicy(true);
    const { current, finish } = beginPolicyRequest.current.write();
    try {
      const saved = await apiFetch<QualityPolicy>('/api/quality/policy', {
        method: 'PUT',
        body: JSON.stringify(payload),
      });
      finish();
      if (!current()) return;
      const savedPolicy =
        saved && typeof saved === 'object' && ('evidence_tier' in saved || 'schedule_mode' in saved)
          ? saved
          : null;
      if (savedPolicy) {
        // Use the authoritative PUT response immediately; the follow-up reload
        // only refreshes advisory readiness/candidate data.
        setPolicy(savedPolicy);
        setPolicyLoaded(true);
        setPolicyError(null);
      }
      notify('good', '证据等级与调度策略已保存');
      void Promise.all([loadCandidateAndReadiness(true), loadQualityAndScores()])
        .catch(() => notify('bad', '策略已保存，刷新失败'));
      return savedPolicy ?? undefined;
    } catch (err) {
      finish();
      if (current() && (err as { status?: number })?.status === 409) await loadAutoSafe();
      notify('bad', err instanceof Error ? err.message : '保存失败');
      throw err;
    } finally {
      setSavingPolicy(false);
    }
  };

  const handleStartRun = async () => {
    if (!adminUnlocked) {
      notify('bad', '请先解锁管理模式');
      return;
    }
    if (qStatus?.in_blackout_now && !window.confirm('当前处于晚高峰避让窗口，立即评测可能占用带宽，是否继续？')) {
      return;
    }
    try {
      await apiFetch('/api/quality/runs', { method: 'POST' });
      notify('good', '已启动全量节点评测');
      await loadQualityAndScores();
    } catch (err) {
      notify('bad', err instanceof Error ? err.message : '启动失败');
    }
  };

  const handleCancelRun = async () => {
    if (!qStatus?.current_run) return;
    try {
      await apiFetch(`/api/quality/runs/${qStatus.current_run.id}/cancel`, { method: 'POST' });
      notify('good', '已发送停止指令');
      await loadQualityAndScores();
    } catch (err) {
      notify('bad', err instanceof Error ? err.message : '停止失败');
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
      notify('good', '已恢复自动托管');
      await loadCandidateAndReadiness();
    } catch (err) {
      notify('bad', err instanceof Error ? err.message : '恢复失败');
    }
  };

  const handlePublish = async () => {
    if (!adminUnlocked) {
      notify('bad', '请先解锁管理模式');
      return;
    }
    const label =
      report?.config_mode === 'fresh_managed'
        ? '确定生成安全基线配置并写入/启动 dae 吗？写入前将执行 validate 并自动备份旧配置。'
        : '确定校验并更新路由器配置吗？将自动执行：校验 → 备份当前配置 → 热重载 → 连通性验收 → 异常自动回滚。';
    if (!window.confirm(label)) return;
    setBusy(true);
    try {
      const res = await apiFetch<StudioPublishResult>('/api/studio/publish', { method: 'POST',body:JSON.stringify({revision:report?.revision}) });
      notify('good', res.message || '更新成功');
      await loadCandidateAndReadiness();
    } catch (err) {
      notify('bad', err instanceof Error ? err.message : '更新已拦截或自动回滚');
      await loadCandidateAndReadiness();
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
      await loadCandidateAndReadiness();
    } catch (err) {
      notify('bad', err instanceof Error ? err.message : '回滚已拦截');
      await loadCandidateAndReadiness();
    } finally {
      setBusy(false);
    }
  };

  const scheduleSummary = useMemo(() => {
    if (!qStatus) return '—';
    if (qStatus.schedule_mode === 'manual') return '仅手动评测';
    if (qStatus.schedule_mode === 'interval') return `每 ${qStatus.schedule_interval_h} 小时一次`;
    const names = (qStatus.schedule_weekdays || [])
      .map((d) => '周' + (WEEKDAYS.find((w) => w.val === d)?.label || d))
      .join('、');
    return `每${names || '周六'} ${qStatus.schedule_time_hhmm}`;
  }, [qStatus]);

  const coreReady = Boolean(qStatus?.enabled && qStatus?.core_ready);
  const allLintPass = Boolean(report && report.lint_passed >= report.lint_total);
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

  const changedGroupCount = useMemo(() => {
    if (report?.group_diffs?.length) {
      return report.group_diffs.filter((d) => (d.added?.length || 0) + (d.removed?.length || 0) > 0).length;
    }
    return report?.recommendations?.length || 0;
  }, [report]);

  const publishLabel =
    report?.config_mode === 'fresh_managed' ? '生成并启动基线' : '校验并更新配置';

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

      {onRouting && <button className="card flex w-full items-center gap-3 p-4 text-left text-sm" onClick={onRouting}>
        <Route size={20} className="text-[var(--accent)] shrink-0" />
        <span className="flex-1"><strong>规则变更</strong><span className="block muted-text text-xs mt-1">前往规则中心查看发布记录和回滚点</span></span>
        <ChevronDown className="-rotate-90" size={18} />
      </button>}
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
            <button
              type="button"
              onClick={onCore}
              title="点击切换或管理评测内核与规则库"
              className="cursor-pointer hover:opacity-85 transition"
            >
              <StatusBadge tone={coreReady ? 'good' : 'warn'}>
                {coreReady ? `${qStatus?.core_type || 'sing-box'} ▾` : '未启用内核'}
              </StatusBadge>
            </button>
          </h1>
          <p className="text-xs muted-text mt-1">
            节点更新不会发布规则中心的草稿。
            {report?.generated_at ? ` · 差异生成于 ${formatTime(report.generated_at, true)}` : ''}
          </p>
        </div>
        {adminUnlocked && <div className="flex flex-wrap items-center gap-2">
          {qStatus?.running ? (
            <button
              type="button"
              onClick={handleCancelRun}
              className="inline-flex items-center gap-1.5 rounded-xl bg-rose-600 hover:bg-rose-700 text-white px-3.5 py-2 text-xs font-semibold cursor-pointer"
            >
              <Square className="h-3.5 w-3.5" />
              停止评测
            </button>
          ) : coreReady ? (
            <button
              type="button"
              disabled={!adminUnlocked}
              onClick={handleStartRun}
              className="inline-flex items-center gap-1.5 rounded-xl px-3.5 py-2 text-xs font-medium pill-surface hover:border-[var(--accent)] disabled:opacity-50 cursor-pointer"
            >
              <Play className="h-3.5 w-3.5" />
              立即评测
            </button>
          ) : (
            <button
              type="button"
              onClick={onCore}
              className="inline-flex items-center gap-1.5 rounded-xl px-3.5 py-2 text-xs font-medium pill-surface hover:border-[var(--accent)] cursor-pointer"
            >
              <Cpu className="h-3.5 w-3.5" />
              启用评测内核
            </button>
          )}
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
        </div>}
      </div>

      {report && (
        <div className="flex flex-wrap items-center gap-3 text-xs muted-text">
          <StatusBadge tone={report.deploy_ready ? 'good' : 'neutral'}>{report.deploy_ready ? '可发布' : '暂不可发布'}</StatusBadge>
          <span>校验 {report.lint_passed}/{report.lint_total}</span>
          <span>线上版本 {report.rollback.live_sha?.slice(0, 10) || '未知'}</span>
          <span>回滚点 {report.rollback.prev_sha?.slice(0, 10) || '暂无'}</span>
        </div>
      )}

      {/* Two-Mode Switcher Card: Manual vs Auto */}
      <div className="card p-4 space-y-3">
        <div className="grid sm:grid-cols-2 gap-3">
          <button
            type="button"
            disabled={switchingMode || !adminUnlocked}
            onClick={() => handleModeChange('manual')}
            className={`text-left rounded-xl p-3.5 transition cursor-pointer disabled:cursor-default ${
              currentMode === 'manual'
                ? 'border-2 border-teal-600/80 bg-teal-500/8'
                : 'border border-[var(--border)] bg-[var(--surface-muted)] hover:border-[var(--accent)]'
            }`}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="text-sm font-semibold">手动管理</span>
              {currentMode === 'manual' && <StatusBadge tone="good">当前</StatusBadge>}
            </div>
            <div className="text-xs muted-text mt-1">
              按计划评测，所有节点变更由你审核后发布。
            </div>
          </button>
          <button
            type="button"
            disabled={switchingMode || !adminUnlocked}
            onClick={() => handleModeChange('auto_safe')}
            className={`text-left rounded-xl p-3.5 transition cursor-pointer disabled:cursor-default ${
              currentMode === 'auto_safe'
                ? 'border-2 border-teal-600/80 bg-teal-500/8'
                : 'border border-[var(--border)] bg-[var(--surface-muted)] hover:border-[var(--accent)]'
            }`}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="text-sm font-semibold">自动托管</span>
              {currentMode === 'auto_safe' && <StatusBadge tone="good">当前</StatusBadge>}
            </div>
            <div className="text-xs muted-text mt-1">
              按计划评测并更新通过核验的节点。各组都需连续通过三个业务窗口，含晚高峰。AI 还需完成五项服务验证。
            </div>
          </button>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 text-xs muted-text pt-1 border-t border-[var(--border)]">
          <div className="flex flex-wrap items-center gap-1.5">
            <Clock className="h-3.5 w-3.5" />
            <span>
              计划：{scheduleSummary}
              {qStatus?.schedule_anchor_hhmm ? ` · 锚点 ${qStatus.schedule_anchor_hhmm}` : ''}
              {qStatus?.timezone ? ` · 时区 ${qStatus.timezone}` : ''}
            </span>
            {qStatus?.next_run_at && <span>· 下次：{formatTime(qStatus.next_run_at, true)}</span>}
          </div>
          <div>
            上轮已评 <strong>{qStatus?.total_scored ?? 0}</strong> · 存活{' '}
            <strong className="text-emerald-600 dark:text-emerald-400">{qStatus?.alive_count ?? 0}</strong> · AI 初筛通过{' '}
            <strong className="text-teal-600 dark:text-teal-400">{qStatus?.ai_ready_count ?? 0}</strong>
          </div>
        </div>
      </div>

      <AutoSafeReadinessCard
        readiness={readiness}
        policy={policy}
        policyLoaded={policyLoaded}
        policyError={policyError}
        readinessStale={readinessStale}
        adminUnlocked={adminUnlocked}
        saving={savingPolicy}
        onSave={handleSaveAutoPolicy}
        onReload={() => { void loadAutoSafe(); }}
      />

      {/* Onboarding banner when core not ready */}
      {adminUnlocked && qStatus && !coreReady && (
        <div className="rounded-xl border border-teal-500/35 bg-teal-500/8 px-4 py-3 text-xs flex flex-wrap items-center justify-between gap-2">
          <span className="flex items-center gap-2">
            <Sparkles className="h-4 w-4 text-[var(--accent)] shrink-0" />
            <span>尚未启用评测内核（推荐 sing-box v1.14.11），启用后即可采集节点可达性和出口地区。</span>
          </span>
          <button
            type="button"
            onClick={onCore}
            className="rounded-lg bg-teal-700 hover:bg-teal-800 text-white px-3 py-1 font-medium cursor-pointer"
          >
            前往启用
          </button>
        </div>
      )}

      {/* Active run progress bar */}
      {qStatus?.running && qStatus.current_run && (
        <div className="card p-4 border-teal-500/40 bg-teal-500/5 space-y-2">
          <div className="flex items-center justify-between text-xs font-semibold">
            <span>{qStatus.current_run.phase}</span>
            <span>{qStatus.current_run.progress_pct}%</span>
          </div>
          <div className="h-2 rounded-full bg-teal-900/15 overflow-hidden">
            <div className="h-full bg-teal-500 transition-all" style={{ width: `${qStatus.current_run.progress_pct}%` }} />
          </div>
          <div className="text-xs muted-text">
            已检测 {qStatus.current_run.stage2_done} / {qStatus.current_run.total_nodes} 个节点，存活{' '}
            {qStatus.current_run.stage1_alive}
          </div>
        </div>
      )}

      {/* Auto-paused alert */}
      {report?.auto_paused && (
        <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-xs text-amber-800 dark:text-amber-200 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            <span>
              <strong>自动托管已暂停</strong>：{report.auto_pause_reason || '上次自动更新验收未通过并已回滚'}
            </span>
          </div>
          {adminUnlocked && (
            <button
              type="button"
              onClick={handleResumeAuto}
              className="inline-flex items-center gap-1 rounded-lg bg-amber-600 hover:bg-amber-700 text-white px-3 py-1 font-medium cursor-pointer"
            >
              <Play className="h-3 w-3" />
              恢复自动托管
            </button>
          )}
        </div>
      )}

      {/* Single Clean Status Summary Line */}
      {report && (
        report.deploy_block_msg ? (
          <div className="rounded-xl border border-amber-500/35 bg-amber-500/8 px-4 py-3 text-xs text-amber-800 dark:text-amber-200 flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 shrink-0" />
            <span>{report.deploy_block_msg}</span>
          </div>
        ) : report.group_diffs?.some(d=>!d.added?.length) ? (
          <p className="card p-4 text-sm">部分分组证据不足，已保留原成员。可发布的变更仅包含下方标为「待审核」的分组。</p>
        ) : report.config_mode === 'existing_layered' && !report.has_changes ? (
          <div className="rounded-xl border border-emerald-500/35 bg-emerald-500/8 px-4 py-3 text-xs text-emerald-800 dark:text-emerald-200 flex items-center gap-2">
            <CheckCircle2 className="h-4 w-4 shrink-0" />
            <span>校验通过（{report.lint_passed}/{report.lint_total}）· 没有待更新的受管配置</span>
          </div>
        ) : (
          <div className="rounded-xl border border-emerald-500/35 bg-emerald-500/8 px-4 py-3 text-xs text-emerald-800 dark:text-emerald-200 flex items-center gap-2">
            <CheckCircle2 className="h-4 w-4 shrink-0" />
            <span>
              校验通过（{report.lint_passed}/{report.lint_total}）·{' '}
              {changedGroupCount > 0 ? `${changedGroupCount} 个分组待审核，` : ''}
              {report.custom_rules_changed ? '自定义规则待生效，' : ''}
              发布前请核对具体出口
            </span>
          </div>
        )
      )}

      {/* 2 In-Page Tabs (Apple-style Segmented Control) */}
      <div className="segmented-track flex-wrap" role="tablist" aria-label="配置管理模块">
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'diff'}
          onClick={() => setTab('diff')}
          className={`segmented-item cursor-pointer ${tab === 'diff' ? 'segmented-item-active' : ''}`}
        >
          <Sparkles className="h-3.5 w-3.5" />
          <span>更新与差异</span>
          {(changedGroupCount > 0 || report?.custom_rules_changed) && (
            <StatusBadge tone="warn">
              {changedGroupCount + (report?.custom_rules_changed ? 1 : 0)}
            </StatusBadge>
          )}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'scores'}
          onClick={() => setTab('scores')}
          className={`segmented-item cursor-pointer ${tab === 'scores' ? 'segmented-item-active' : ''}`}
        >
          <BarChart3 className="h-3.5 w-3.5" />
          <span>节点评分榜</span>
          <StatusBadge tone="neutral">
            {qStatus?.alive_count ?? 0}/{qStatus?.total_scored ?? 0}
          </StatusBadge>
        </button>
      </div>

      {/* Tab Content */}
      {tab === 'diff' && (
        loading ? (
          <div className="card p-6 text-center text-sm muted-text">正在生成优化差异与校验结果…</div>
        ) : (
          <div className="space-y-5">
            {/* Primary Card: Group Diff */}
            <div className="card p-5 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="text-sm font-semibold flex flex-wrap items-center gap-2">
                  <Sparkles className="h-4 w-4 text-[var(--accent)]" />
                  <span>节点变更审核</span>
                  <span className="text-xs font-normal muted-text">· 订阅池 {report?.node_count ?? 0} 个节点</span>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => setTab('scores')}
                    className="text-xs text-[var(--accent)] hover:underline cursor-pointer"
                  >
                    查看完整评分榜 →
                  </button>
                  <button
                    type="button"
                    onClick={handleRebuild}
                    disabled={busy || !adminUnlocked}
                    className="inline-flex items-center gap-1 rounded-lg px-2.5 py-1 text-xs pill-surface hover:border-[var(--accent)] disabled:opacity-50 cursor-pointer"
                  >
                    <RefreshCw className={`h-3 w-3 ${busy ? 'animate-spin' : ''}`} />
                    刷新差异
                  </button>
                </div>
              </div>
              {report?.ai_review && <AIReviewPanel review={report.ai_review} />}
              {(report?.group_diffs?.length || 0) > 0 ? (
                <div className="grid gap-3">
                  {report!.group_diffs!.map((d) => (
                    <div
                      key={d.group}
                      className="rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] p-3.5 space-y-1.5 text-xs"
                    >
                      <div className="flex items-center gap-2 flex-wrap">
                        <strong className="text-sm">{d.group}</strong>
                        <StatusBadge tone={d.added?.length?'accent':'warn'}>{d.added?.length?'待审核':'保留原组'}</StatusBadge>
                      </div>
                      <p className="break-words">{d.reason}</p>
                      {d.added?.length?<p className="font-mono text-sm break-all">{d.removed?.join('、')} → {d.added.join('、')}</p>:null}
                      {d.skipped?.length?<p className="break-all text-amber-800 dark:text-amber-300">未放行 · {d.skipped.join('、')}</p>:null}
                      {(!!d.pinned?.length||!!d.kept?.length)&&<details><summary className="cursor-pointer py-2">未变更成员</summary>
                        {!!d.pinned?.length&&<p>置顶保护 · {d.pinned.join('、')}</p>}
                        {!!d.kept?.length&&<p>保留 · {d.kept.join('、')}</p>}
                      </details>}
                    </div>
                  ))}
                </div>
              ) : !report?.recommendations?.length ? (
                <div className="text-xs muted-text py-2">
                  暂无符合替换条件的节点。
                </div>
              ) : (
                <div className="grid gap-3">
                  {report.recommendations.map((rec) => (
                    <div
                      key={rec.group}
                      className="rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] p-3.5 space-y-1.5 text-xs"
                    >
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

            {/* Last Deploy Timeline */}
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
                      <StatusBadge
                        key={`${s.name}-${idx}`}
                        tone={s.status === 'ok' ? 'good' : s.status === 'fail' ? 'bad' : 'neutral'}
                      >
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
                            <AlertTriangle
                              className={`h-3.5 w-3.5 shrink-0 ${c.status === 'warn' ? 'text-amber-500' : 'text-rose-500'}`}
                            />
                          )}
                        </div>
                        <div className="text-[11px] muted-text leading-snug">{c.detail}</div>
                      </div>
                    ))}
                  </div>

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
                        <StatusBadge
                          key={s.name}
                          tone={s.status === 'ok' ? 'good' : s.status === 'fail' ? 'bad' : 'neutral'}
                        >
                          <span>{STEP_LABELS[s.name] || s.name}</span>
                          <span className="opacity-75">
                            · {s.detail || s.status} ({s.duration_ms}ms)
                          </span>
                        </StatusBadge>
                      ))}
                    </div>
                  )}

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
          </div>
        )
      )}

      {tab === 'scores' && (
        <NodeScoresTab
          scores={scores}
          household={household}
          groupTab={groupTab}
          onGroupTabChange={setGroupTab}
          query={query}
          onQueryChange={setQuery}
          aliveOnly={aliveOnly}
          onAliveOnlyChange={setAliveOnly}
          liveOnly={liveOnly}
          onLiveOnlyChange={setLiveOnly}
          coreReady={coreReady}
          onGoToRules={onCore}
          onStartRun={handleStartRun}
          running={Boolean(qStatus?.running)}
          adminUnlocked={adminUnlocked}
        />
      )}

    </div>
  );
}


function AIReviewPanel({ review }: { review: NonNullable<StudioCandidateReport['ai_review']> }) {
  return (
    <section className="mb-3 space-y-3 rounded-xl border border-[var(--border)] p-3.5 text-xs">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h3 className="text-sm font-semibold">AI 出口复测建议</h3>
        <span className="muted-text">{review.historical ? '历史批次匹配' : '近 24 小时匹配'} {review.matched} / {review.total} 个订阅节点 · TCP 等效 {review.tcp}</span>
      </div>
      {review.historical && <p>评分已超过 24 小时，仅展示上次复测记录。请重新评测后再判断。</p>}
      {review.candidates.length ? (
        <div className="grid gap-2 sm:grid-cols-2">
          {review.candidates.map(n => (
            <div key={n.name} className="min-w-0 rounded-lg bg-[var(--surface-muted)] p-3 leading-5">
              <strong className="break-all">{n.name}</strong> · {n.country} · {n.asn}
              <div>{n.reason} · {n.score} 分 · 两轮较高 P95 {n.p95} ms</div>
              <div className="muted-text">同出口两轮通过 4 项检查 · 连续 {n.streak} 个初筛窗口</div>
            </div>
          ))}
        </div>
      ) : (
        <p>{!review.members.length ? '未能读取在用成员。' : !review.matched ? '请重新评测并核对订阅与线上配置。' : '暂无通过同出口复测且符合分散条件的备选。'}</p>
      )}
      <details>
        <summary className="cursor-pointer font-medium">在用节点与家庭 AI 流量（{review.members.length}）</summary>
        {review.members.map(m => (
          <div className="mt-2 flex flex-wrap justify-between gap-1 border-t border-[var(--border)] pt-2" key={m.name}>
            <span className="break-all"><strong>{m.name}</strong> · {m.reason}</span>
            <span className="muted-text">连接快照 {m.seen ?? 0} 次 · 活跃传输 {m.moving ?? 0} 个窗口</span>
          </div>
        ))}
        <p className="muted-text mt-2">近 24 小时按别名统计连接快照，按配置版本和节点 ID 统计双向传输，间隔至少 30 分钟。未采到流量不扣分。</p>
      </details>
      <p className="muted-text">匿名探测和家庭传输无法确认模型生成成功。复测名单不参与发布。</p>
    </section>
  );
}
