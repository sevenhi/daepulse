import { useEffect, useState } from 'react';
import { Activity, CheckCircle2, Lock, RefreshCw, Unlock } from 'lucide-react';
import { apiFetch } from '../api/client';
import { StatusBadge } from './StatusBadge';

export interface DetectCandidate {
  api_url: string;
  host_header?: string;
  label: string;
  reachable: boolean;
  version?: string;
  group_count?: number;
  error?: string;
}

export function SetupWizard({ onComplete }: { onComplete: () => Promise<void> }) {
  const [candidates, setCandidates] = useState<DetectCandidate[]>([]);
  const [detecting, setDetecting] = useState(true);
  const [apiUrl, setApiUrl] = useState('');
  const [hostHeader, setHostHeader] = useState('');
  const [authMode, setAuthMode] = useState<'password' | 'lan_open'>('password');
  const [password, setPassword] = useState('');
  const [confirmPw, setConfirmPw] = useState('');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const runDetect = async () => {
    setDetecting(true);
    try {
      const res = await apiFetch<{ candidates: DetectCandidate[] }>('/api/setup/detect');
      setCandidates(res.candidates || []);
      const firstOk = (res.candidates || []).find((c) => c.reachable);
      if (firstOk && !apiUrl) {
        setApiUrl(firstOk.api_url);
        setHostHeader(firstOk.host_header || '');
      }
    } catch {
      // ignore
    } finally {
      setDetecting(false);
    }
  };

  useEffect(() => {
    runDetect();
  }, []);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    if (authMode === 'password') {
      if (password.trim().length < 4) {
        setError('管理员密码至少需要 4 位字符');
        return;
      }
      if (password !== confirmPw) {
        setError('两次输入的密码不一致');
        return;
      }
    }
    setSubmitting(true);
    try {
      await apiFetch('/api/setup/complete', {
        method: 'POST',
        body: JSON.stringify({
          auth_mode: authMode,
          password: authMode === 'password' ? password : '',
          api_url: apiUrl.trim(),
          host_header: hostHeader.trim(),
        }),
      });
      await onComplete();
    } catch (err) {
      setError(err instanceof Error ? err.message : '初始化失败');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4 backdrop-blur-sm overflow-y-auto">
      <div className="card w-full max-w-xl p-6 sm:p-8 my-auto space-y-6">
        <div className="flex items-center gap-3">
          <div className="h-11 w-11 rounded-2xl bg-gradient-to-br from-teal-500 to-teal-900 flex items-center justify-center text-teal-100 shadow-sm">
            <Activity className="h-6 w-6" />
          </div>
          <div>
            <h1 className="text-xl font-bold tracking-tight">欢迎使用 DaePulse</h1>
            <p className="text-xs muted-text">无需翻找服务器配置文件，30 秒完成初始化</p>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="space-y-5">
          {/* Step 1: Auto-detect DAE */}
          <div className="space-y-2.5">
            <div className="flex items-center justify-between">
              <div className="text-sm font-semibold">1. 连接 DAE 控制面</div>
              <button type="button" onClick={runDetect} className="inline-flex items-center gap-1 text-xs text-[var(--accent)] cursor-pointer">
                <RefreshCw className={`h-3 w-3 ${detecting ? 'animate-spin' : ''}`} />
                重新探测
              </button>
            </div>
            <div className="space-y-1.5">
              {candidates.map((c) => {
                const selected = apiUrl === c.api_url && hostHeader === (c.host_header || '');
                return (
                  <button
                    key={`${c.api_url}|${c.host_header || ''}`}
                    type="button"
                    onClick={() => {
                      setApiUrl(c.api_url);
                      setHostHeader(c.host_header || '');
                    }}
                    className={`w-full flex items-center justify-between rounded-xl px-3.5 py-2.5 text-left text-xs border transition cursor-pointer ${
                      selected
                        ? 'border-[var(--accent)] bg-[var(--accent-soft)]'
                        : 'border-[var(--border)] bg-[var(--surface-muted)] hover:border-[var(--accent)]/50'
                    }`}
                  >
                    <div className="min-w-0">
                      <div className="font-semibold flex items-center gap-1.5">
                        {selected && <CheckCircle2 className="h-3.5 w-3.5 text-[var(--accent)] shrink-0" />}
                        {c.label}
                      </div>
                      <div className="muted-text truncate font-mono text-[11px] mt-0.5">{c.api_url}</div>
                    </div>
                    <StatusBadge tone={c.reachable ? 'good' : 'neutral'}>
                      {c.reachable ? `dae ${c.version || ''} · ${c.group_count ?? 0} 组` : '不可达'}
                    </StatusBadge>
                  </button>
                );
              })}
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 pt-1">
              <input
                value={apiUrl}
                onChange={(e) => setApiUrl(e.target.value)}
                placeholder="自定义 DAE API URL（可留空保持默认）"
                className="rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-2 text-xs outline-none focus:border-[var(--accent)]"
              />
              <input
                value={hostHeader}
                onChange={(e) => setHostHeader(e.target.value)}
                placeholder="Host 头（SSH 隧道常用 127.0.0.1:9527）"
                className="rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-2 text-xs outline-none focus:border-[var(--accent)]"
              />
            </div>
          </div>

          {/* Step 2: Auth mode */}
          <div className="space-y-2.5">
            <div className="text-sm font-semibold">2. 选择管理解锁方式</div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              <button
                type="button"
                onClick={() => setAuthMode('password')}
                className={`rounded-xl border p-3.5 text-left transition cursor-pointer ${
                  authMode === 'password'
                    ? 'border-[var(--accent)] bg-[var(--accent-soft)]'
                    : 'border-[var(--border)] bg-[var(--surface-muted)]'
                }`}
              >
                <div className="flex items-center gap-2 font-semibold text-xs">
                  <Lock className="h-3.5 w-3.5 text-[var(--accent)]" />
                  自设管理员密码（推荐）
                </div>
                <p className="text-[11px] muted-text mt-1 leading-relaxed">
                  登录后 30 天免重输，浏览器 Cookie 自动保存，适合长期维护。
                </p>
              </button>
              <button
                type="button"
                onClick={() => setAuthMode('lan_open')}
                className={`rounded-xl border p-3.5 text-left transition cursor-pointer ${
                  authMode === 'lan_open'
                    ? 'border-[var(--accent)] bg-[var(--accent-soft)]'
                    : 'border-[var(--border)] bg-[var(--surface-muted)]'
                }`}
              >
                <div className="flex items-center gap-2 font-semibold text-xs">
                  <Unlock className="h-3.5 w-3.5 text-[var(--accent)]" />
                  局域网免密直用
                </div>
                <p className="text-[11px] muted-text mt-1 leading-relaxed">
                  适合受信任的纯家庭内网，打开网页即可切换节点，随时可在设置页改回密码。
                </p>
              </button>
            </div>

            {authMode === 'password' && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 pt-1">
                <input
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="设置管理员密码（≥ 4 位）"
                  className="rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-2 text-sm outline-none focus:border-[var(--accent)]"
                />
                <input
                  type="password"
                  value={confirmPw}
                  onChange={(e) => setConfirmPw(e.target.value)}
                  placeholder="再次输入确认"
                  className="rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-2 text-sm outline-none focus:border-[var(--accent)]"
                />
              </div>
            )}
          </div>

          {error && <div className="rounded-xl bg-rose-500/12 border border-rose-500/25 px-3 py-2 text-xs text-rose-700 dark:text-rose-300">{error}</div>}

          <button
            type="submit"
            disabled={submitting}
            className="w-full rounded-xl bg-teal-700 py-2.5 text-sm font-semibold text-white hover:bg-teal-800 disabled:opacity-50 cursor-pointer"
          >
            {submitting ? '正在保存…' : '完成初始化并进入面板'}
          </button>
        </form>
      </div>
    </div>
  );
}
