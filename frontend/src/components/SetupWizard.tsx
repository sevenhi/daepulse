import { useEffect, useState } from 'react';
import { Activity, CheckCircle2, Lock, RefreshCw, ShieldCheck, Unlock } from 'lucide-react';
import { apiFetch } from '../api/client';
import { StatusBadge } from './StatusBadge';
import type { SubscriptionPreview } from '../types/api';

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
  const [configMode, setConfigMode] = useState<'existing_layered' | 'fresh_managed'>('fresh_managed');
  const [subExpanded, setSubExpanded] = useState(false);
  const [subType, setSubType] = useState<'subscription_url' | 'manual_nodes'>('subscription_url');
  const [subName, setSubName] = useState('');
  const [subURL, setSubURL] = useState('');
  const [subRawURIs, setSubRawURIs] = useState('');
  const [subPreview, setSubPreview] = useState<SubscriptionPreview | null>(null);
  const [subPreviewing, setSubPreviewing] = useState(false);
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const selectedCandidate = candidates.find(
    (c) => c.api_url === apiUrl && (c.host_header || '') === hostHeader,
  );
  const hasExistingGroups = (selectedCandidate?.group_count ?? 0) > 0;

  useEffect(() => {
    if (hasExistingGroups) {
      setConfigMode('existing_layered');
      setSubExpanded(false);
    } else {
      setConfigMode('fresh_managed');
    }
  }, [hasExistingGroups]);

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

  const handlePreviewSub = async () => {
    setError('');
    setSubPreview(null);
    const val = subType === 'subscription_url' ? subURL.trim() : subRawURIs.trim();
    if (!val) {
      setError(subType === 'subscription_url' ? '请先粘贴订阅链接' : '请先粘贴至少一条节点 URI');
      return;
    }
    setSubPreviewing(true);
    try {
      const res = await apiFetch<SubscriptionPreview>('/api/subscriptions/preview', {
        method: 'POST',
        body: JSON.stringify(
          subType === 'subscription_url' ? { type: subType, url: val } : { type: subType, raw_uris: val },
        ),
      });
      setSubPreview(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : '订阅解析失败');
    } finally {
      setSubPreviewing(false);
    }
  };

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
      const payload: Record<string, unknown> = {
        auth_mode: authMode,
        password: authMode === 'password' ? password : '',
        api_url: apiUrl.trim(),
        host_header: hostHeader.trim(),
        config_mode: configMode,
      };
      const hasSubInput = subType === 'subscription_url' ? subURL.trim() !== '' : subRawURIs.trim() !== '';
      if (hasSubInput) {
        payload.initial_subscription = {
          name: subName.trim() || (subType === 'subscription_url' ? '初始订阅' : '手动节点'),
          type: subType,
          url: subType === 'subscription_url' ? subURL.trim() : '',
          raw_uris: subType === 'manual_nodes' ? subRawURIs.trim() : '',
        };
      }
      await apiFetch('/api/setup/complete', {
        method: 'POST',
        body: JSON.stringify(payload),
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

          {/* Step 3: Subscription & config protection mode */}
          <div className="space-y-2.5">
            <div className="flex items-center justify-between">
              <div className="text-sm font-semibold">3. 订阅与配置模式（可选）</div>
              <StatusBadge tone={configMode === 'existing_layered' ? 'good' : 'info'}>
                {configMode === 'existing_layered' ? '保护现有配置' : '新设备托管'}
              </StatusBadge>
            </div>

            {hasExistingGroups ? (
              <div className="rounded-xl border border-emerald-500/35 bg-emerald-500/10 p-3 text-xs text-emerald-700 dark:text-emerald-300 flex items-start gap-2">
                <ShieldCheck className="h-4 w-4 shrink-0 mt-0.5" />
                <div>
                  已检测到现有 DAE 活跃分组（{selectedCandidate?.group_count} 组），默认开启「保护现有配置」模式，绝不覆盖你原有的路由/DNS 规则。
                  <button
                    type="button"
                    onClick={() => setSubExpanded((v) => !v)}
                    className="ml-2 underline font-medium cursor-pointer"
                  >
                    {subExpanded ? '收起可选订阅' : '现在顺便添加订阅'}
                  </button>
                </div>
              </div>
            ) : (
              <div className="rounded-xl border border-teal-500/30 bg-teal-500/8 p-3 text-xs text-teal-800 dark:text-teal-200">
                暂未检测到现有分组，默认采用「新设备托管」模式。你可以现在粘贴订阅链接或单节点 URI，也可以先跳过稍后在「订阅管理」中添加。
              </div>
            )}

            {(!hasExistingGroups || subExpanded) && (
              <div className="rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] p-3.5 space-y-2.5">
                <div className="flex gap-2">
                  <button
                    type="button"
                    onClick={() => { setSubType('subscription_url'); setSubPreview(null); }}
                    className={`rounded-lg px-2.5 py-1 text-xs border cursor-pointer ${
                      subType === 'subscription_url'
                        ? 'border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--accent)]'
                        : 'border-[var(--border)] muted-text'
                    }`}
                  >
                    订阅链接
                  </button>
                  <button
                    type="button"
                    onClick={() => { setSubType('manual_nodes'); setSubPreview(null); }}
                    className={`rounded-lg px-2.5 py-1 text-xs border cursor-pointer ${
                      subType === 'manual_nodes'
                        ? 'border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--accent)]'
                        : 'border-[var(--border)] muted-text'
                    }`}
                  >
                    单节点 URI
                  </button>
                </div>
                <input
                  value={subName}
                  onChange={(e) => setSubName(e.target.value)}
                  placeholder="备注名称（可选，如：主力订阅）"
                  className="w-full rounded-lg border border-[var(--border)] bg-[var(--surface)] px-3 py-1.5 text-xs outline-none focus:border-[var(--accent)]"
                />
                {subType === 'subscription_url' ? (
                  <input
                    value={subURL}
                    onChange={(e) => setSubURL(e.target.value)}
                    placeholder="粘贴机场 / Sub-Store 订阅链接（可留空跳过）"
                    className="w-full rounded-lg border border-[var(--border)] bg-[var(--surface)] px-3 py-1.5 text-xs outline-none focus:border-[var(--accent)]"
                  />
                ) : (
                  <textarea
                    rows={2}
                    value={subRawURIs}
                    onChange={(e) => setSubRawURIs(e.target.value)}
                    placeholder="每行一条 ss:// / vless:// / trojan:// / vmess:// / hysteria2:// / anytls://"
                    className="w-full rounded-lg border border-[var(--border)] bg-[var(--surface)] px-3 py-1.5 text-[11px] font-mono outline-none focus:border-[var(--accent)]"
                  />
                )}
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <button
                    type="button"
                    onClick={handlePreviewSub}
                    disabled={subPreviewing}
                    className="rounded-lg px-3 py-1 text-xs pill-surface hover:border-[var(--accent)] cursor-pointer disabled:opacity-50"
                  >
                    {subPreviewing ? '解析中…' : '测试解析'}
                  </button>
                  {subPreview && (
                    <span className="text-[11px] text-emerald-700 dark:text-emerald-300 font-medium">
                      解析成功：{subPreview.node_count} 个节点（{subPreview.format_detected}）
                    </span>
                  )}
                </div>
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
