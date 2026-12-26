import { useState, type ReactNode } from 'react';
import {
  Activity,
  BarChart3,
  KeyRound,
  Layers,
  Lock,
  Moon,
  Radio,
  Server,
  Settings,
  Sun,
  Unlock,
  X,
} from 'lucide-react';
import { StatusBadge } from './StatusBadge';

export type PageId = 'overview' | 'groups' | 'live' | 'telemetry' | 'infra' | 'settings';

const NAV_ITEMS: { id: PageId; label: string; short: string; icon: typeof Activity }[] = [
  { id: 'overview', label: '总览', short: '总览', icon: Activity },
  { id: 'groups', label: '分组节点', short: '节点', icon: Layers },
  { id: 'live', label: '实时诊断', short: '诊断', icon: Radio },
  { id: 'telemetry', label: '趋势巡检', short: '巡检', icon: BarChart3 },
  { id: 'infra', label: '设备审计', short: '设备', icon: Server },
  { id: 'settings', label: '系统设置', short: '设置', icon: Settings },
];

export interface AdminControls {
  unlocked: boolean;
  isLanOpen: boolean;
  passwordConfigured: boolean;
  tokenConfigured: boolean;
  login: (pw: string) => Promise<void>;
  loginWithToken: (token: string) => Promise<void>;
  logout: () => Promise<void>;
}

export function Layout({
  page,
  onNavigate,
  dark,
  onToggleTheme,
  connected,
  daeVersion,
  streamState,
  admin,
  children,
}: {
  page: PageId;
  onNavigate: (p: PageId) => void;
  dark: boolean;
  onToggleTheme: () => void;
  connected: boolean;
  daeVersion?: string;
  streamState: 'connecting' | 'open' | 'error';
  admin: AdminControls;
  children: ReactNode;
}) {
  const [modalOpen, setModalOpen] = useState(false);
  const [useToken, setUseToken] = useState(false);
  const [inputVal, setInputVal] = useState('');
  const [authError, setAuthError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setAuthError('');
    try {
      if (useToken || !admin.passwordConfigured) {
        await admin.loginWithToken(inputVal);
      } else {
        await admin.login(inputVal);
      }
      setInputVal('');
      setModalOpen(false);
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : '验证失败');
    } finally {
      setSubmitting(false);
    }
  };

  const lockLabel = admin.isLanOpen ? '内网免密' : admin.unlocked ? '管理已解锁' : '只读模式';

  const onLockClick = () => {
    if (admin.isLanOpen) {
      onNavigate('settings');
      return;
    }
    if (admin.unlocked) {
      admin.logout();
      return;
    }
    setUseToken(!admin.passwordConfigured);
    setAuthError('');
    setInputVal('');
    setModalOpen(true);
  };

  return (
    <div className="min-h-screen flex flex-col lg:flex-row">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:w-60 lg:flex-col lg:fixed lg:inset-y-0 border-r border-[var(--border)] bg-[var(--surface)] px-4 py-5">
        <div className="flex items-center gap-3 px-2 mb-7">
          <div className="h-9 w-9 rounded-xl bg-gradient-to-br from-teal-500 to-teal-900 flex items-center justify-center text-teal-100 shadow-sm">
            <Activity className="h-5 w-5" />
          </div>
          <div>
            <div className="font-bold tracking-tight text-base">DaePulse</div>
            <div className="text-[11px] muted-text">{daeVersion ? `dae ${daeVersion}` : '控制面'}</div>
          </div>
        </div>

        <nav className="space-y-1 flex-1">
          {NAV_ITEMS.map(({ id, label, icon: Icon }) => {
            const active = page === id;
            return (
              <button
                key={id}
                onClick={() => onNavigate(id)}
                className={`w-full flex items-center gap-3 rounded-xl px-3 py-2.5 text-sm font-medium transition cursor-pointer ${
                  active
                    ? 'bg-[var(--accent-soft)] text-[var(--accent)]'
                    : 'muted-text hover:bg-[var(--surface-muted)] hover:text-[var(--text)]'
                }`}
              >
                <Icon className="h-4 w-4" />
                {label}
              </button>
            );
          })}
        </nav>

        <div className="space-y-2 pt-4 border-t border-[var(--border)]">
          <button
            onClick={onLockClick}
            className="w-full flex items-center justify-between rounded-xl px-3 py-2 text-xs font-medium pill-surface hover:border-[var(--accent)] transition cursor-pointer"
          >
            <span className="inline-flex items-center gap-2">
              {admin.unlocked ? <Unlock className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" /> : <Lock className="h-3.5 w-3.5 muted-text" />}
              {lockLabel}
            </span>
            <span className="text-[10px] muted-text">{admin.isLanOpen ? '设置' : admin.unlocked ? '退出' : '登录'}</span>
          </button>
          <div className="flex items-center justify-between px-1">
            <StatusBadge tone={connected ? (streamState === 'open' ? 'good' : 'warn') : 'bad'}>
              <span className={`h-1.5 w-1.5 rounded-full ${connected ? 'bg-emerald-500' : 'bg-rose-500'}`} />
              {connected ? (streamState === 'open' ? '实时在线' : '连接中') : '离线'}
            </StatusBadge>
            <button
              onClick={onToggleTheme}
              aria-label="切换主题"
              className="rounded-lg p-1.5 pill-surface muted-text hover:text-[var(--text)] cursor-pointer"
            >
              {dark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>
          </div>
        </div>
      </aside>

      {/* Mobile Top Bar */}
      <header className="lg:hidden sticky top-0 z-20 flex items-center justify-between border-b border-[var(--border)] bg-[var(--surface)]/95 backdrop-blur px-4 py-3">
        <div className="flex items-center gap-2.5">
          <div className="h-8 w-8 rounded-xl bg-gradient-to-br from-teal-500 to-teal-900 flex items-center justify-center text-teal-100">
            <Activity className="h-4 w-4" />
          </div>
          <span className="font-bold text-sm">DaePulse</span>
          <StatusBadge tone={connected ? 'good' : 'bad'}>{connected ? '在线' : '离线'}</StatusBadge>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={onLockClick}
            className="rounded-lg p-2 pill-surface cursor-pointer"
            aria-label={lockLabel}
          >
            {admin.unlocked ? <Unlock className="h-4 w-4 text-emerald-600 dark:text-emerald-400" /> : <Lock className="h-4 w-4 muted-text" />}
          </button>
          <button onClick={onToggleTheme} className="rounded-lg p-2 pill-surface cursor-pointer" aria-label="切换主题">
            {dark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
          </button>
        </div>
      </header>

      {/* Main Content */}
      <main className="flex-1 lg:pl-60 pb-20 lg:pb-8">
        <div className="mx-auto max-w-[1380px] px-4 py-5 sm:px-6 lg:px-8">{children}</div>
      </main>

      {/* Mobile Bottom Navigation */}
      <nav className="lg:hidden fixed bottom-0 inset-x-0 z-20 grid grid-cols-6 border-t border-[var(--border)] bg-[var(--surface)]/95 backdrop-blur pb-[env(safe-area-inset-bottom)]">
        {NAV_ITEMS.map(({ id, short, icon: Icon }) => {
          const active = page === id;
          return (
            <button
              key={id}
              onClick={() => onNavigate(id)}
              className={`flex flex-col items-center gap-1 py-2 text-[10px] font-medium cursor-pointer ${
                active ? 'text-[var(--accent)]' : 'muted-text'
              }`}
            >
              <Icon className="h-4 w-4" />
              {short}
            </button>
          );
        })}
      </nav>

      {/* Login Modal */}
      {modalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/45 p-4 backdrop-blur-xs">
          <div className="card w-full max-w-md p-6">
            <div className="flex items-center justify-between mb-4">
              <div className="flex items-center gap-2 font-semibold">
                <KeyRound className="h-4 w-4 text-[var(--accent)]" />
                {useToken || !admin.passwordConfigured ? '使用 API Token 解锁' : '登录管理模式'}
              </div>
              <button onClick={() => setModalOpen(false)} className="muted-text hover:text-[var(--text)] cursor-pointer">
                <X className="h-4 w-4" />
              </button>
            </div>
            <p className="text-xs muted-text mb-4 leading-relaxed">
              {useToken || !admin.passwordConfigured
                ? '高级方式：输入 config.yaml 中配置的 auth.admin_token。'
                : '输入初始化时设置的管理员密码（登录后 30 天免重输）。'}
            </p>
            <form onSubmit={handleSubmit} className="space-y-3">
              <input
                type="password"
                autoFocus
                value={inputVal}
                onChange={(e) => setInputVal(e.target.value)}
                placeholder={useToken || !admin.passwordConfigured ? '输入 Bearer admin_token' : '输入管理员密码'}
                className="w-full rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-2.5 text-sm outline-none focus:border-[var(--accent)]"
              />
              {authError && <div className="text-xs text-rose-600 dark:text-rose-400">{authError}</div>}
              <div className="flex items-center justify-between pt-1">
                {admin.passwordConfigured && admin.tokenConfigured ? (
                  <button
                    type="button"
                    onClick={() => { setUseToken((v) => !v); setAuthError(''); setInputVal(''); }}
                    className="text-xs text-[var(--accent)] cursor-pointer"
                  >
                    {useToken ? '改用密码登录' : '改用 API Token'}
                  </button>
                ) : <span />}
                <div className="flex gap-2">
                  <button type="button" onClick={() => setModalOpen(false)} className="rounded-xl px-4 py-2 text-sm pill-surface cursor-pointer">
                    取消
                  </button>
                  <button
                    type="submit"
                    disabled={!inputVal.trim() || submitting}
                    className="rounded-xl bg-teal-700 px-4 py-2 text-sm font-medium text-white hover:bg-teal-800 disabled:opacity-50 cursor-pointer"
                  >
                    {submitting ? '验证中…' : '登录'}
                  </button>
                </div>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
