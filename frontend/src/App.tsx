import { UpgradeStatusProvider } from './components/UpgradeStatusProvider';
import { lazy, Suspense, useCallback, useEffect, useState } from 'react';
import { apiFetch } from './api/client';
import { Layout, type PageId } from './components/Layout';
import { SetupWizard } from './components/SetupWizard';
import { useAdmin } from './hooks/useAdmin';
import { useLiveStream } from './hooks/useSSE';
import { useTheme } from './hooks/useTheme';
import { OverviewPage } from './pages/OverviewPage';
import type { OverviewResponse, TelemetrySummary } from './types/api';

import type { Draft, Service } from './pages/routing';
const RoutingReview = lazy(() => import('./pages/RoutingReview'));
const RulesPage = lazy(() => import('./pages/RulesPage'));

const GroupsPage = lazy(() => import('./pages/GroupsPage').then((m) => ({ default: m.GroupsPage })));

const LivePage = lazy(() => import('./pages/LivePage').then((m) => ({ default: m.LivePage })));

const TelemetryPage = lazy(() => import('./pages/TelemetryPage').then((m) => ({ default: m.TelemetryPage })));

const StudioPage = lazy(() => import('./pages/StudioPage').then((m) => ({ default: m.StudioPage })));

const SettingsPage = lazy(() => import('./pages/SettingsPage').then((m) => ({ default: m.SettingsPage })));

const SubscriptionsPage = lazy(() =>
  import('./pages/SubscriptionsPage').then((m) => ({ default: m.SubscriptionsPage })),
);

export function App() {
  const [entry, setEntry] = useState<{ group?: string; create?: boolean }>();
  const [customReview, setCustomReview] = useState(false);
  const [showCore, setShowCore] = useState(false);
  const [review, setReview] = useState(false);
  const [transfer, setTransfer] = useState<{ draft: Draft; services: Service[] }>();
  const [page, setPage] = useState<PageId>('overview');
  const { mode: themeMode, cycle: cycleTheme, setMode } = useTheme();
  const admin = useAdmin();
  const [visible, setVisible] = useState(!document.hidden);
  useEffect(() => {
    const change = () => setVisible(!document.hidden);
    document.addEventListener('visibilitychange', change);
    return () => document.removeEventListener('visibilitychange', change);
  }, []);
  const active = admin.canRead && visible && admin.setupCompleted;
  const { tick, streamState } = useLiveStream(active);
  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [daepulseVersion, setDaepulseVersion] = useState('');
  const [telemetryError, setTelemetryError] = useState(false);
  const [telemetry, setTelemetry] = useState<TelemetrySummary | null>(null);

  useEffect(() => {
    let cancelled = false;
    apiFetch<{ version?: string }>('/api/health')
      .then((health) => {
        if (!cancelled) setDaepulseVersion(typeof health?.version === 'string' ? health.version.trim() : '');
      })
      .catch(() => {
        if (!cancelled) setDaepulseVersion('');
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const loadOverview = useCallback(() => {
    apiFetch<OverviewResponse>('/api/overview')
      .then(setOverview)
      .catch(() => setOverview(null));
  }, []);

  const loadTelemetry = useCallback(() => {
    setTelemetryError(false);
    apiFetch<TelemetrySummary>('/api/telemetry/summary')
      .then(setTelemetry)
      .catch(() => setTelemetryError(true));
  }, []);

  useEffect(() => {
    if (!active || page !== 'overview') return;
    loadOverview();
    const timer = window.setInterval(loadOverview, 15000);
    return () => window.clearInterval(timer);
  }, [active, page, loadOverview]);

  useEffect(() => {
    window.scrollTo(0, 0);
  }, [page]);

  useEffect(() => {
    if (!admin.canRead) {
      setPage('overview');
      setTelemetry(null);
      setOverview(null);
    }
    if (active && page === 'telemetry') loadTelemetry();
  }, [page, loadTelemetry, active, admin.canRead]);

  const liveTick = streamState === 'error' ? { connected: false, error: 'stream' } : tick;
  const connected = liveTick?.connected ?? overview?.connected ?? false;

  return (
    <UpgradeStatusProvider authenticated={admin.unlocked}>
      {admin.loaded && !admin.setupCompleted && (
        <SetupWizard
          onComplete={async () => {
            await admin.refreshStatus();
          }}
        />
      )}
      {admin.setupCompleted && (
        <Layout
          page={page}
          onNavigate={(p) => {
            setEntry(undefined);
            setShowCore(false);
            setReview(false);
            setPage(p);
          }}
          themeMode={themeMode}
          onCycleTheme={cycleTheme}
          connected={connected}
          daepulseVersion={daepulseVersion}
          daeVersion={overview?.dae_version}
          streamState={streamState}
          admin={admin}
        >
          <Suspense fallback={<p role="status">正在加载…</p>}>
            {page === 'overview' && (
              <OverviewPage
                visible={visible}
                onGroups={() => setPage('groups')}
                overview={overview}
                tick={liveTick}
                onReload={loadOverview}
              />
            )}
            {page === 'subscriptions' && <SubscriptionsPage adminUnlocked={admin.unlocked} />}
            {page === 'rules' && !review && (
              <RulesPage
                admin={admin.unlocked}
                entry={entry}
                onReturn={() => setPage('groups')}
                onCustomReview={() => {
                  setCustomReview(true);
                  setReview(true);
                }}
                onHistory={() => {
                  setTransfer(undefined);
                  setCustomReview(false);
                  setReview(true);
                }}
                onReview={(draft, services) => {
                  setTransfer({ draft, services });
                  setCustomReview(false);
                  setReview(true);
                }}
                groups={liveTick?.groups ?? []}
              />
            )}
            {page === 'groups' && (
              <GroupsPage
                initialGroup={entry?.group}
                onCreate={(group) => {
                  setEntry({ group, create: !group });
                  setPage('rules');
                  window.scrollTo(0, 0);
                }}
                adminUnlocked={admin.unlocked}
              />
            )}
            {page === 'rules' && review && (
              <RoutingReview
                custom={customReview}
                transfer={customReview ? undefined : transfer}
                admin={admin.unlocked}

                onBack={() => {
                  if (customReview) setEntry({ group: entry?.group, create: false });
                  setReview(false);
                }}
              />
            )}
            {page === 'studio' && !review && (
              <StudioPage
                onRouting={() => {
                  setCustomReview(false);
                  setTransfer(undefined);
                  setReview(true);
                  setPage('rules');
                }}
                adminUnlocked={admin.unlocked}
                onCore={() => {
                  setShowCore(true);
                  setPage('settings');
                  window.scrollTo(0, 0);
                }}
              />
            )}
            {page === 'live' && <LivePage adminUnlocked={admin.unlocked} />}
            {page === 'telemetry' && telemetryError && (
              <button onClick={loadTelemetry}>巡检数据读取失败，点击重试</button>
            )}
            {page === 'telemetry' && !telemetryError && (
              <TelemetryPage adminUnlocked={admin.unlocked} summary={telemetry} onReload={loadTelemetry} />
            )}
            {page === 'settings' && (
              <SettingsPage
                initialCore={showCore}
                onSubscriptions={() => setPage('subscriptions')}
                theme={themeMode}
                setTheme={setMode}
                adminUnlocked={admin.unlocked}
                onAuthChanged={async () => {
                  await admin.refreshStatus();
                  loadOverview();
                }}
              />
            )}
          </Suspense>
        </Layout>
      )}
    </UpgradeStatusProvider>
  );
}

export default App;
