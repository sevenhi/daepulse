import { UpgradeControls } from './UpgradeControls';
import { RefreshCw, ShieldCheck } from 'lucide-react';
import { formatBytes, formatTime } from '../api/client';
import type { SystemComponentUpdate, SystemUpdateStatus, SystemUpdatesResponse } from '../types/api';

export function systemUpdateStatusText(status: SystemUpdateStatus | string): string {
  switch (status) {
    case 'up_to_date':
      return '已是最新';
    case 'update_available':
      return '发现新版本';
    case 'check_failed':
      return '检查失败';
    case 'unknown':
      return '未知';
    case 'not_checked':
      return '未检查';
    case 'installed':
      return '已安装';
    case 'latest':
      return '最新元数据';
    default:
      return '未知';
  }
}

function statusTone(status: SystemUpdateStatus | string): string {
  switch (status) {
    case 'up_to_date':
      return 'text-emerald-700 dark:text-emerald-300';
    case 'update_available':
      return 'text-sky-700 dark:text-sky-300';
    case 'check_failed':
      return 'text-red-700 dark:text-red-300';
    default:
      return 'muted-text';
  }
}

function ComponentRow({ title, component, dataTestId }: { title: string; component: SystemComponentUpdate; dataTestId: string }) {
  const usedPercentFree = component.disk_free_bytes == null ? '—' : formatBytes(component.disk_free_bytes);
  const latest = component.latest_version || '—';
  const backupLatest = component.backup.latest_at ? formatTime(component.backup.latest_at, true) : '—';
  return (
    <div className="rounded-xl border border-[var(--border)] p-4 space-y-3" data-testid={dataTestId}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-sm font-semibold">{title}</h3>
        <span className={`text-xs font-semibold ${statusTone(component.status)}`} data-testid={`${dataTestId}-status`}>
          {systemUpdateStatusText(component.status)}
        </span>
      </div>
      <dl className="grid gap-x-4 gap-y-2 text-xs sm:grid-cols-2">
        <div>
          <dt className="muted-text">当前版本</dt>
          <dd className="font-mono">{component.installed_version || 'unknown'}</dd>
        </div>
        <div>
          <dt className="muted-text">最新版本 / 状态</dt>
          <dd className="font-mono">
            {latest}
            {component.latest_version_status !== 'not_checked' ? (
              <span className="ml-1.5 font-sans muted-text">({systemUpdateStatusText(component.latest_version_status)})</span>
            ) : null}
          </dd>
        </div>
        <div>
          <dt className="muted-text">架构 / 系统</dt>
          <dd className="font-mono">
            {component.arch || 'unknown'} / {component.os || 'unknown'}
          </dd>
        </div>
        <div>
          <dt className="muted-text">二进制路径</dt>
          <dd className="font-mono break-all" title={component.binary.path}>
            {component.binary.path}
            <span className="ml-1.5 font-sans muted-text">
              {component.binary.exists ? `${formatBytes(component.binary.size_bytes)} · 存在` : '不存在'}
            </span>
          </dd>
        </div>
        <div>
          <dt className="muted-text">分区可用空间</dt>
          <dd className="font-mono">{usedPercentFree}</dd>
        </div>
        <div>
          <dt className="muted-text">备份摘要</dt>
          <dd>
            <span className="font-mono">{component.backup.count}</span> 个 · 最新{' '}
            <span className="font-mono">{backupLatest}</span>
          </dd>
        </div>
        <div>
          <dt className="muted-text">校验材料</dt>
          <dd className={component.checksum_material_available ? 'text-emerald-700 dark:text-emerald-300' : 'muted-text'}>
            {component.checksum_material_available ? '可用' : '缺失/未知'}
          </dd>
        </div>
      </dl>
    </div>
  );
}

export function SystemUpdatesCard({
  data,
  loading = false,
  checking = false,
  error,
  canCheck = true,
  onCheck,
}: {
  data?: SystemUpdatesResponse | null;
  loading?: boolean;
  checking?: boolean;
  error?: string;
  canCheck?: boolean;
  onCheck: () => void;
}) {
  return (
    <section className="card p-5 space-y-4" aria-label="系统与核心版本">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="flex items-center gap-2 text-base font-semibold">
            <ShieldCheck className="h-4 w-4 text-teal-700 dark:text-teal-300" />
            系统与核心版本
          </h2>
          <p className="text-xs muted-text mt-1">
            只读版本诊断默认使用本地信息。点击“检查更新”仅查询官方发布信息，不会安装或重启。
          </p>
        </div>
        <button
          type="button"
          onClick={onCheck}
          disabled={checking || !canCheck}
          title={!canCheck ? '需要管理员权限' : '显式向官方 Release 元数据发起只读检查'}
          className="inline-flex items-center gap-1.5 rounded-xl bg-teal-700 px-3.5 py-2 text-xs font-semibold text-white hover:bg-teal-800 disabled:opacity-50 cursor-pointer"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${checking ? 'animate-spin' : ''}`} />
          {checking ? '检查中…' : '检查更新'}
        </button>
      </div>

      {error && (
        <p role="status" className="text-xs text-red-700 dark:text-red-300">
          {error}
        </p>
      )}
      {data?.rate_limited && (
        <p role="status" className="text-xs muted-text">
          检查冷却中：请约 {Math.max(1, data.cooldown_remaining_seconds || 0)} 秒后再试，当前显示上次检查结果。
        </p>
      )}
      {data?.checked_at && (
        <p className="text-[11px] muted-text">上次显式检查：{formatTime(data.checked_at, true)}</p>
      )}

      {data ? (
        <div className="space-y-3">
          <ComponentRow title="DaePulse 面板" component={data.daepulse} dataTestId="updates-daepulse" />
          <ComponentRow title="dae 核心引擎" component={data.dae} dataTestId="updates-dae" />
        </div>
      ) : (
        <p className="text-xs muted-text" role="status">
          {loading ? '正在读取本地版本信息…' : '尚未读取本地版本信息，请点击“检查更新”。'}
        </p>
      )}
      <UpgradeControls canCheck={canCheck} />
    </section>
  );
}
