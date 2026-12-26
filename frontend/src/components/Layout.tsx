import { useEffect, useState, type ReactNode } from 'react';
import {
  Activity,
  BarChart3,
  KeyRound,
  Layers,
  Lock,
  Monitor,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  Radio,
  Rss,
  Settings,
  SlidersHorizontal,
  Sun,
  Unlock,
  X,
} from 'lucide-react';
import type { ThemeMode } from '../hooks/useTheme';
import { StatusBadge } from './StatusBadge';

export type PageId = 'overview' | 'subscriptions' | 'groups' | 'studio' | 'live' | 'telemetry' | 'settings';

interface NavItem {
  id: PageId;
  label: string;
  short: string;
  icon: typeof Activity;
}

const NAV_GROUPS: { section: string; items: NavItem[] }[] = [
  {
    section: '观测',
    items: [
      { id: 'overview', label: '总览', short: '总览', icon: Activity },
      { id: 'groups', label: '分组节点', short: '节点', icon: Layers },
      { id: 'live', label: '实时诊断', short: '诊断', icon: Radio },
      { id: 'telemetry', label: '趋势巡检', short: '巡检', icon: BarChart3 },
    ],
  },
  {
    section: '管理',
    items: [
      { id: 'subscriptions', label: '订阅管理', short: '订阅', icon: Rss },
      { id: 'studio', label: '配置管理', short: '配置', icon: SlidersHorizontal },
      { id: 'settings', label: '系统设置', short: '设置', icon: Settings },
    ],
  },
];

const ALL_NAV_ITEMS: NavItem[] = NAV_GROUPS.flatMap((g) => g.items);

const THEME_META: Record<ThemeMode, { label: string; title: string; icon: typeof Sun }> = {
  system: { label: '自动', title: '主题：跟随系统（点击切换）', icon: Monitor },
  light: { label: '浅色', title: '主题：浅色（点击切换）', icon: Sun },
  dark: { label: '深色', title: '主题：深色（点击切换）', icon: Moon },
};

const SIDEBAR_KEY = 'daepulse_sidebar_collapsed';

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
  themeMode,
  onCycleTheme,
  connected,
  daeVersion,
  streamState,
  admin,
  children,
}: {
  page: PageId;
  onNavigate: (p: PageId) => void;
  themeMode: ThemeMode;
  onCycleTheme: () => void;
  connected: boolean;
  daeVersion?: string;
  streamState: 'connecting' | 'open' | 'error';
  admin: AdminControls;
  children: ReactNode;
}) {
  const [collapsed, setCollapsed] = useState<boolean>(() => {
    try {
      return localStorage.getItem(SIDEBAR_KEY) === '1';
    } catch {
      return false;
    }
  });
  const [modalOpen, setModalOpen] = useState(false);
  const [useToken, setUseToken] = useState(false);
  const [inputVal, setInputVal] = useState('');
  const [authError, setAuthError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (!modalOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setModalOpen(false);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [modalOpen]);

  const toggleSidebar = () => {
    setCollapsed((c) => {
      const next = !c;
      try {
        localStorage.setItem(SIDEBAR_KEY, next ? '1' : '0');
      } catch {
        // ignore storage errors
      }
      return next;
    });
  };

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
  const themeInfo = THEME_META[themeMode];
  const ThemeIcon = themeInfo.icon;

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
      {/* Desktop Sidebar (Liquid Glass functional layer) */}
      <aside
        className={`hidden lg:flex lg:flex-col lg:fixed lg:inset-y-0 border-r glass-bar py-5 transition-[width] duration-200 z-20 ${
          collapsed ? 'lg:w-[72px] px-2.5' : 'lg:w-60 px-3.5'
        }`}
      >
        {/* Header & Collapse Toggle */}
        <div className={`mb-7 flex ${collapsed ? 'flex-col items-center gap-3' : 'items-center justify-between px-1.5'}`}>
          <div className="flex items-center gap-3 min-w-0">
            <div
              className="h-9 w-9 shrink-0 rounded-xl bg-gradient-to-br from-teal-500 to-teal-900 flex items-center justify-center text-teal-100 shadow-sm"
              title={collapsed ? `DaePulse${daeVersion ? ` · dae ${daeVersion}` : ''}` : undefined}
            >
              <Activity className="h-5 w-5" />
            </div>
            {!collapsed && (
              <div className="min-w-0">
                <div className="font-bold tracking-tight text-base truncate">DaePulse</div>
                <div className="text-[11px] muted-text truncate">{daeVersion ? `dae ${daeVersion}` : '控制面'}</div>
              </div>
            )}
          </div>
          <button
            onClick={toggleSidebar}
            title={collapsed ? '展开侧边栏' : '折叠侧边栏'}
            aria-label={collapsed ? '展开侧边栏' : '折叠侧边栏'}
            className="rounded-lg p-1.5 muted-text hover:bg-[var(--surface-muted)] hover:text-[var(--text)] transition cursor-pointer shrink-0"
          >
            {collapsed ? <PanelLeftOpen className="h-4 w-4" /> : <PanelLeftClose className="h-4 w-4" />}
          </button>
        </div>

        {/* Nav Items (max 2 levels per macOS Sidebars HIG) */}
        <nav className="space-y-4 flex-1" aria-label="主导航">
          {NAV_GROUPS.map((group) => (
            <div key={group.section} className="space-y-1">
              {!collapsed && (
                <div className="px-3 pb-1 text-[11px] font-semibold tracking-wide muted-text">
                  {group.section}
                </div>
              )}
              {group.items.map(({ id, label, icon: Icon }) => {
                const active = page === id;
                return (
                  <button
                    key={id}
                    type="button"
                    onClick={() => onNavigate(id)}
                    title={collapsed ? label : undefined}
                    aria-label={label}
                    aria-current={active ? 'page' : undefined}
                    className={`w-full flex items-center rounded-xl py-2.5 text-sm font-medium transition cursor-pointer ${
                      collapsed ? 'justify-center px-0 min-h-[40px]' : 'gap-3 px-3'
                    } ${
                      active
                        ? 'bg-[var(--accent-soft)] text-[var(--accent)] font-semibold'
                        : 'muted-text hover:bg-[var(--segment-track)] hover:text-[var(--text)]'
                    }`}
                  >
                    <Icon className="h-4 w-4 shrink-0" />
                    {!collapsed && <span className="truncate">{label}</span>}
                  </button>
                );
              })}
            </div>
          ))}
        </nav>

        {/* Footer Controls */}
        <div className="space-y-2 pt-4 border-t border-[var(--border)]">
          <button
            onClick={onLockClick}
            title={collapsed ? lockLabel : undefined}
            aria-label={lockLabel}
            className={`w-full flex items-center rounded-xl py-2 text-xs font-medium pill-surface hover:border-[var(--accent)] transition cursor-pointer ${
              collapsed ? 'justify-center px-0' : 'justify-between px-3'
            }`}
          >
            <span className="inline-flex items-center gap-2">
              {admin.unlocked ? (
                <Unlock className="h-3.5 w-3.5 shrink-0 text-emerald-600 dark:text-emerald-400" />
              ) : (
                <Lock className="h-3.5 w-3.5 shrink-0 muted-text" />
              )}
              {!collapsed && <span>{lockLabel}</span>}
            </span>
            {!collapsed && <span className="text-[11px] muted-text">{admin.isLanOpen ? '设置' : admin.unlocked ? '退出' : '登录'}</span>}
          </button>

          {collapsed ? (
            <div className="flex flex-col items-center gap-2 pt-1">
              <span
                role="status"
                aria-label={connected ? (streamState === 'open' ? '实时在线' : '连接中') : '离线'}
                title={connected ? (streamState === 'open' ? '实时在线' : '连接中') : '离线'}
                className={`h-2.5 w-2.5 rounded-full ${connected ? (streamState === 'open' ? 'bg-emerald-500' : 'bg-amber-500') : 'bg-rose-500'}`}
              />
              <button
                type="button"
                onClick={onCycleTheme}
                title={themeInfo.title}
                aria-label={themeInfo.title}
                className="rounded-lg p-2 pill-surface muted-text hover:text-[var(--text)] cursor-pointer"
              >
                <ThemeIcon className="h-4 w-4" />
              </button>
            </div>
          ) : (
            <div className="flex items-center justify-between gap-2 px-1">
              <StatusBadge tone={connected ? (streamState === 'open' ? 'good' : 'warn') : 'bad'}>
                <span className={`h-1.5 w-1.5 rounded-full ${connected ? 'bg-emerald-500' : 'bg-rose-500'}`} />
                {connected ? (streamState === 'open' ? '实时在线' : '连接中') : '离线'}
              </StatusBadge>
              <button
                onClick={onCycleTheme}
                title={themeInfo.title}
                aria-label={themeInfo.title}
                className="inline-flex items-center gap-1 rounded-lg px-2 py-1 text-[11px] font-medium pill-surface muted-text hover:text-[var(--text)] cursor-pointer"
              >
                <ThemeIcon className="h-3.5 w-3.5" />
                <span>{themeInfo.label}</span>
              </button>
            </div>
          )}
        </div>
      </aside>

      {/* Mobile Top Bar (Liquid Glass functional layer) */}
      <header className="lg:hidden sticky top-0 z-20 flex items-center justify-between border-b glass-bar px-4 py-2.5">
        <div className="flex items-center gap-2.5">
          <div className="h-8 w-8 rounded-xl bg-gradient-to-br from-teal-500 to-teal-900 flex items-center justify-center text-teal-100">
            <Activity className="h-4 w-4" />
          </div>
          <span className="font-bold text-sm">DaePulse</span>
          <StatusBadge tone={connected ? 'good' : 'bad'}>{connected ? '在线' : '离线'}</StatusBadge>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={onLockClick}
            className="min-h-[44px] min-w-[44px] inline-flex items-center justify-center rounded-xl pill-surface cursor-pointer"
            aria-label={lockLabel}
          >
            {admin.unlocked ? <Unlock className="h-4 w-4 text-emerald-600 dark:text-emerald-400" /> : <Lock className="h-4 w-4 muted-text" />}
          </button>
          <button
            type="button"
            onClick={onCycleTheme}
            title={themeInfo.title}
            aria-label={themeInfo.title}
            className="min-h-[44px] min-w-[44px] inline-flex items-center justify-center rounded-xl pill-surface cursor-pointer"
          >
            <ThemeIcon className="h-4 w-4" />
          </button>
        </div>
      </header>

      {/* Main Content */}
      <main className={`flex-1 pb-24 lg:pb-8 transition-[padding] duration-200 ${collapsed ? 'lg:pl-[72px]' : 'lg:pl-60'}`}>
        <div className="mx-auto max-w-[1380px] px-4 py-5 sm:px-6 lg:px-8">{children}</div>
      </main>

      {/* Mobile Bottom Navigation (44x44pt minimum targets, Liquid Glass layer) */}
      <nav aria-label="底部导航" className="lg:hidden fixed bottom-0 inset-x-0 z-20 flex items-stretch border-t glass-bar pb-[env(safe-area-inset-bottom)] overflow-x-auto">
        {ALL_NAV_ITEMS.map(({ id, short, icon: Icon }) => {
          const active = page === id;
          return (
            <button
              key={id}
              type="button"
              aria-current={active ? 'page' : undefined}
              onClick={() => onNavigate(id)}
              className={`flex-1 min-w-[50px] min-h-[48px] flex flex-col items-center justify-center gap-1 py-1.5 text-[11px] font-medium cursor-pointer ${
                active ? 'text-[var(--accent)] font-semibold' : 'muted-text'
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
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/45 p-4 backdrop-blur-xs"
          onClick={() => setModalOpen(false)}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-labelledby="login-modal-title"
            className="card w-full max-w-md p-6"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between mb-4">
              <div id="login-modal-title" className="flex items-center gap-2 font-semibold">
                <KeyRound className="h-4 w-4 text-[var(--accent)]" />
                {useToken || !admin.passwordConfigured ? '使用 API Token 解锁' : '登录管理模式'}
              </div>
              <button
                type="button"
                aria-label="关闭登录窗口"
                onClick={() => setModalOpen(false)}
                className="rounded-lg p-1.5 muted-text hover:text-[var(--text)] hover:bg-[var(--surface-muted)] cursor-pointer"
              >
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
