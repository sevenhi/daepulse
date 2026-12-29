import { useCallback, useEffect, useRef, useState } from 'react';
import { apiFetch } from '../api/client';
import { SystemUpdatesCard } from '../components/SystemUpdatesCard';
import { createRequestGate } from '../components/updatesRequestGate';
import { CoreAndRulesTab } from '../components/studio/CoreAndRulesTab';
import type { QualityCoreStatus, QualityStatus, QualityPolicy, SystemUpdatesResponse } from '../types/api';
export default function CoreSettings({ onSubscriptions }: { onSubscriptions: () => void }) {
  const [info, setInfo] = useState<[QualityStatus, QualityCoreStatus, QualityPolicy]>();
  const [msg, setMsg] = useState('');
  const [updates, setUpdates] = useState<SystemUpdatesResponse | null>(null);
  const [updatesLoading, setUpdatesLoading] = useState(false);
  const [updatesChecking, setUpdatesChecking] = useState(false);
  const [updatesError, setUpdatesError] = useState('');
  const updatesGate = useRef(createRequestGate());

  const load = useCallback(async () => {
    try {
      setInfo(
        await Promise.all([
          apiFetch<QualityStatus>('/api/quality/status'),
          apiFetch<QualityCoreStatus>('/api/quality/core/status'),
          apiFetch<QualityPolicy>('/api/quality/policy'),
        ]),
      );
    } catch {
      setMsg('读取内核与调度状态失败，请重试');
    }
  }, []);

  const loadLocalUpdates = useCallback(async () => {
    const sequence = updatesGate.current.next();
    setUpdatesLoading(true);
    try {
      // Local diagnostics only: never execute the explicit remote check on mount.
      const data = await apiFetch<SystemUpdatesResponse>('/api/system/updates');
      if (!updatesGate.current.isCurrent(sequence)) return;
      setUpdates(data);
      setUpdatesError('');
    } catch {
      if (updatesGate.current.isCurrent(sequence)) {
        setUpdatesError('读取本地版本信息失败，请重试');
      }
    } finally {
      if (updatesGate.current.isCurrent(sequence)) {
        setUpdatesLoading(false);
      }
    }
  }, []);

  const checkUpdates = useCallback(async () => {
    const sequence = updatesGate.current.next();
    setUpdatesLoading(false);
    setUpdatesChecking(true);
    setUpdatesError('');
    try {
      // Explicit user click only; metadata check against fixed official endpoints.
      const data = await apiFetch<SystemUpdatesResponse>('/api/system/updates?check=1');
      if (!updatesGate.current.isCurrent(sequence)) return;
      setUpdates(data);
    } catch {
      if (updatesGate.current.isCurrent(sequence)) {
        setUpdatesError('检查更新失败，请重试');
      }
    } finally {
      if (updatesGate.current.isCurrent(sequence)) {
        setUpdatesChecking(false);
      }
    }
  }, []);

  useEffect(() => {
    load();
    loadLocalUpdates();
  }, [load, loadLocalUpdates]);

  useEffect(() => {
    if (info?.[1].installing) {
      const id = window.setInterval(load, 2000);
      return () => window.clearInterval(id);
    }
  }, [info?.[1].installing, load]);

  return (
    <div className="space-y-5">
      <SystemUpdatesCard
        data={updates}
        loading={updatesLoading}
        checking={updatesChecking}
        error={updatesError}
        onCheck={checkUpdates}
      />
      {msg && (
        <p role="status" className="card p-3">
          {msg}
        </p>
      )}
      {info ? (
        <CoreAndRulesTab
          adminUnlocked
          status={info[0]}
          core={info[1]}
          policy={info[2]}
          onReloadAll={load}
          onReloadPolicy={load}
          onNotify={(_, text) => setMsg(text)}
          onNavigateSubscriptions={onSubscriptions}
        />
      ) : (
        <button onClick={load}>{msg ? '重试' : '正在读取…'}</button>
      )}
    </div>
  );
}
