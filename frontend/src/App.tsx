import { useCallback, useEffect, useState } from 'react';
import { apiFetch } from './api/client';
import { Layout, type PageId } from './components/Layout';
import { SetupWizard } from './components/SetupWizard';
import { useAdmin } from './hooks/useAdmin';
import { useLiveStream } from './hooks/useSSE';
import { useTheme } from './hooks/useTheme';
import { GroupsPage } from './pages/GroupsPage';
import { InfraAuditPage } from './pages/InfraAuditPage';
import { LivePage } from './pages/LivePage';
import { OverviewPage } from './pages/OverviewPage';
import { QualityPage } from './pages/QualityPage';
import { SettingsPage } from './pages/SettingsPage';
import { StudioPage } from './pages/StudioPage';
import { SubscriptionsPage } from './pages/SubscriptionsPage';
import { TelemetryPage } from './pages/TelemetryPage';
import type { OverviewResponse, TelemetrySummary } from './types/api';

export function App() {
  const [page, setPage] = useState<PageId>('overview');
  const { mode: themeMode, cycle: cycleTheme } = useTheme();
  const admin = useAdmin();
  const { tick, streamState } = useLiveStream(true);
  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [telemetry, setTelemetry] = useState<TelemetrySummary | null>(null);

  const loadOverview = useCallback(() => {
    apiFetch<OverviewResponse>('/api/overview')
      .then(setOverview)
      .catch(() => {});
  }, []);

  const loadTelemetry = useCallback(() => {
    apiFetch<TelemetrySummary>('/api/telemetry/summary')
      .then(setTelemetry)
      .catch(() => {});
  }, []);

  useEffect(() => {
    loadOverview();
    loadTelemetry();
    const timer = window.setInterval(loadOverview, 15000);
    return () => window.clearInterval(timer);
  }, [loadOverview, loadTelemetry]);

  const connected = tick ? tick.connected : overview?.connected ?? false;

  return (
    <>
      {admin.loaded && !admin.setupCompleted && (
        <SetupWizard
          onComplete={async () => {
            await admin.refreshStatus();
            loadOverview();
          }}
        />
      )}
      <Layout
        page={page}
        onNavigate={setPage}
        themeMode={themeMode}
        onCycleTheme={cycleTheme}
        connected={connected}
        daeVersion={overview?.dae_version}
        streamState={streamState}
        admin={admin}
      >
        {page === 'overview' && <OverviewPage overview={overview} tick={tick} onReload={loadOverview} />}
        {page === 'subscriptions' && <SubscriptionsPage adminUnlocked={admin.unlocked} />}
        {page === 'groups' && <GroupsPage adminUnlocked={admin.unlocked} telemetry={telemetry} />}
        {page === 'quality' && (
          <QualityPage
            adminUnlocked={admin.unlocked}
            onNavigateSubscriptions={() => setPage('subscriptions')}
            onNavigateStudio={() => setPage('studio')}
          />
        )}
        {page === 'studio' && <StudioPage adminUnlocked={admin.unlocked} />}
        {page === 'live' && <LivePage adminUnlocked={admin.unlocked} />}
        {page === 'telemetry' && <TelemetryPage adminUnlocked={admin.unlocked} summary={telemetry} onReload={loadTelemetry} />}
        {page === 'infra' && <InfraAuditPage />}
        {page === 'settings' && (
          <SettingsPage
            adminUnlocked={admin.unlocked}
            onAuthChanged={async () => {
              await admin.refreshStatus();
              loadOverview();
            }}
          />
        )}
      </Layout>
    </>
  );
}

export default App;
