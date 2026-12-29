import { useEffect, useRef, useState, type ReactNode } from 'react';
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
  Ellipsis,
  Route,
  Rss,
  Settings,
  SlidersHorizontal,
  Sun,
  Unlock,
  X,
} from 'lucide-react';
import type { ThemeMode } from '../hooks/useTheme';
import { StatusBadge } from './StatusBadge';

export type PageId = 'rules' | 'overview' | 'subscriptions' | 'groups' | 'studio' | 'live' | 'telemetry' | 'settings';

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
      { id: 'overview', label: '网络总览', short: '总览', icon: Activity },
      { id: 'groups', label: '分组节点', short: '节点', icon: Layers },
      { id: 'live', label: '实时诊断', short: '诊断', icon: Radio },
      { id: 'telemetry', label: '趋势巡检', short: '巡检', icon: BarChart3 },
    ],
  },
  {
    section: '管理',
    items: [
      { id: 'rules', label: '规则中心', short: '规则', icon: Route },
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
  canRead: boolean;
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
  daepulseVersion,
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
  daepulseVersion?: string;
  daeVersion?: string;
  streamState: 'connecting' | 'open' | 'error';
  admin: AdminControls;
  children: ReactNode;
}) {
  const more=useRef<HTMLDialogElement>(null)
  const primary=['overview','groups','live','rules']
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

  const dialog = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const el = dialog.current;
    if (!modalOpen || !el) return;
    el.showModal();
    el.querySelector('input')?.focus();
    return () => el.close();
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

  const lockLabel = admin.isLanOpen ? '内网免密' : admin.unlocked ? '管理已解锁' : admin.canRead ? '观察者' : '访客';
  const themeInfo = THEME_META[themeMode];
  const ThemeIcon = themeInfo.icon;
  const pulseRaw = (daepulseVersion || '').trim();
  const pulseUnknown = !pulseRaw || /^v?unknown$/i.test(pulseRaw);
  const pulseVersionLabel = pulseUnknown
    ? 'unknown'
    : pulseRaw.startsWith('v') || pulseRaw.startsWith('V')
      ? pulseRaw
      : `v${pulseRaw}`;
  const sidebarVersionTitle = `DaePulse ${pulseVersionLabel}${daeVersion ? ` · dae ${daeVersion}` : ''}`;

  const onLockClick = () => {
    if (admin.isLanOpen) {
      onNavigate('settings');
      return;
    }
    if (admin.canRead) {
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
        className={`hidden overflow-y-auto lg:flex lg:flex-col lg:fixed lg:inset-y-0 border-r glass-bar py-5 transition-[width] duration-200 z-20 ${
          collapsed ? 'lg:w-[72px] px-2.5' : 'lg:w-60 px-3.5'
        }`}
      >
        {/* Header & Collapse Toggle */}
        <div className={`mb-7 flex ${collapsed ? 'flex-col items-center gap-3' : 'items-center justify-between px-1.5'}`}>
          <div className="flex items-center gap-3 min-w-0">
            <div
              className="h-9 w-9 shrink-0 rounded-xl bg-gradient-to-br from-teal-500 to-teal-900 flex items-center justify-center text-teal-100 shadow-sm"
              title={collapsed ? sidebarVersionTitle : undefined}
            >
              <Activity className="h-5 w-5" />
            </div>
            {!collapsed && (
              <div className="min-w-0" title={sidebarVersionTitle}>
                <div className="font-bold tracking-tight text-base truncate">DaePulse</div>
                <div className="text-[11px] muted-text truncate">{pulseVersionLabel}</div>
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
                    onClick={() => admin.canRead ? onNavigate(id) : onLockClick()}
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
            aria-label={!admin.canRead ? '登录' : admin.isLanOpen ? '内网免密设置' : lockLabel + '，退出登录'}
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
            {!collapsed && <span className="text-[11px] muted-text">{admin.isLanOpen ? '设置' : admin.canRead ? '退出' : '登录'}</span>}
          </button>

          {collapsed ? (
            <div className="flex flex-col items-center gap-2 pt-1">
              <span
                role="status"
                aria-label={!admin.canRead ? '访客' : connected ? (streamState === 'open' ? '实时在线' : '连接中') : '离线'}
                title={!admin.canRead ? '访客' : connected ? (streamState === 'open' ? '实时在线' : '连接中') : '离线'}
                className={`h-2.5 w-2.5 rounded-full ${!admin.canRead ? 'bg-slate-400' : connected ? (streamState === 'open' ? 'bg-emerald-500' : 'bg-amber-500') : 'bg-rose-500'}`}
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
              <StatusBadge tone={!admin.canRead ? 'neutral' : connected ? (streamState === 'open' ? 'good' : 'warn') : 'bad'}>
                <span className={`h-1.5 w-1.5 rounded-full ${!admin.canRead ? 'bg-slate-400' : connected ? 'bg-emerald-500' : 'bg-rose-500'}`} />
                {!admin.canRead ? '访客' : connected ? (streamState === 'open' ? '实时在线' : '连接中') : '离线'}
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
          <span className="font-bold text-sm" title={sidebarVersionTitle}>DaePulse</span>
          <StatusBadge tone={!admin.canRead ? 'neutral' : !connected ? 'bad' : streamState === 'open' ? 'good' : 'warn'}>
            {!admin.canRead ? '访客' : !connected ? '离线' : streamState === 'open' ? '在线' : '连接中'}
          </StatusBadge>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={onLockClick}
            className="min-h-[44px] min-w-[44px] inline-flex items-center justify-center rounded-xl pill-surface cursor-pointer"
            aria-label={!admin.canRead ? '登录' : admin.isLanOpen ? '内网免密设置' : lockLabel + '，退出登录'}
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
        <div className="mx-auto max-w-[1380px] px-4 py-5 sm:px-6 lg:px-8">{admin.canRead ? children : (
          <section className="card max-w-md mx-auto mt-12 p-7">
            <Lock className="text-[var(--accent)] mb-5" />
            <h1>登录 DaePulse</h1>
            <p className="muted-text mt-2 mb-6 text-sm">登录后查看流量、策略组和设备活动。</p>
            <button className="rounded-xl bg-teal-700 text-white w-full p-3 font-semibold cursor-pointer" onClick={onLockClick}>登录</button>
          </section>
        )}</div>
      </main>

      {/* Mobile Bottom Navigation (44x44pt minimum targets, Liquid Glass layer) */}
      <nav aria-label="底部导航" className="lg:hidden fixed bottom-0 inset-x-0 z-20 flex items-stretch border-t glass-bar pb-[env(safe-area-inset-bottom)] overflow-x-auto">
        {ALL_NAV_ITEMS.filter(i=>primary.includes(i.id)).map(({ id, short, icon: Icon }) => {
          const active = page === id;
          return (
            <button
              key={id}
              type="button"
              aria-current={active ? 'page' : undefined}
              onClick={() => admin.canRead ? onNavigate(id) : onLockClick()}
              className={`flex-1 min-w-0 min-h-[48px] flex flex-col items-center justify-center gap-1 py-1.5 text-[11px] font-medium cursor-pointer ${
                active ? 'text-[var(--accent)] font-semibold' : 'muted-text'
              }`}
            >
              <Icon className="h-4 w-4" />
              {short}
            </button>
          );
        })}
        <button className={`flex-1 min-h-12 flex flex-col gap-1 items-center justify-center text-[11px] ${primary.includes(page)?'muted-text':'text-[var(--accent)]'}`} aria-haspopup="dialog" onClick={()=>more.current?.showModal()}><Ellipsis size={16}/>更多</button>
      </nav>
      <dialog ref={more} aria-label="更多功能" className="m-auto w-[90vw] max-w-sm rounded-2xl p-4 bg-[var(--surface)] text-[var(--text)] backdrop:bg-black/35">
        <div className="flex justify-between items-center font-semibold px-2">更多功能<button aria-label="关闭更多功能" className="grid size-11 place-items-center" onClick={()=>more.current?.close()}><X size={18}/></button></div>
        {ALL_NAV_ITEMS.filter(i=>!primary.includes(i.id)).map(({id,label,icon:Icon})=>
        <button key={id} className="w-full min-h-12 flex gap-3 items-center px-2 border-t border-[var(--border)] text-sm" aria-current={page===id?'page':undefined} onClick={()=>{more.current?.close();admin.canRead?onNavigate(id):onLockClick()}}><Icon size={18}/>{label}</button>)}
      </dialog>

      {/* Login Modal */}
      {modalOpen && (
        <dialog
          ref={dialog}
          aria-labelledby="login-modal-title"
          className="card m-auto w-[calc(100%-2rem)] max-w-md p-6 text-[var(--text)] backdrop:bg-black/45"
          onCancel={() => setModalOpen(false)}
          onClick={e => {
            if (e.target !== e.currentTarget) return;
            const rect = e.currentTarget.getBoundingClientRect();
            if (e.clientX < rect.left || e.clientX > rect.right || e.clientY < rect.top || e.clientY > rect.bottom) setModalOpen(false);
          }}
        >
            <div className="flex items-center justify-between mb-4">
              <div id="login-modal-title" className="flex items-center gap-2 font-semibold">
                <KeyRound className="h-4 w-4 text-[var(--accent)]" />
                {useToken || !admin.passwordConfigured ? '使用访问令牌登录' : '登录管理模式'}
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
                ? '输入观察者或管理员访问令牌。'
                : '输入初始化时设置的管理员密码（登录后 30 天免重输）。'}
            </p>
            <form onSubmit={handleSubmit} className="space-y-3">
              <input
                type="password"
                aria-label={useToken || !admin.passwordConfigured ? "访问令牌" : "管理员密码"}
                autoFocus
                value={inputVal}
                onChange={(e) => setInputVal(e.target.value)}
                placeholder={useToken || !admin.passwordConfigured ? '输入访问令牌' : '输入管理员密码'}
                className="w-full rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] px-3 py-2.5 text-sm outline-none focus:border-[var(--accent)]"
              />
              {authError && <div role="alert" className="text-xs text-rose-600 dark:text-rose-400">{authError}</div>}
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
        </dialog>
      )}
    </div>
  );
}
