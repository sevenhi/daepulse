import { useCallback, useEffect, useState } from 'react';
import { apiFetch } from '../api/client';
import { CoreAndRulesTab } from '../components/studio/CoreAndRulesTab';
import type { QualityCoreStatus, QualityStatus, QualityPolicy } from '../types/api';
export default function CoreSettings({ onSubscriptions }: { onSubscriptions: () => void }) {
  const [info, setInfo] = useState<[QualityStatus, QualityCoreStatus, QualityPolicy]>();
  const [msg, setMsg] = useState('');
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
  useEffect(() => {
    load();
  }, [load]);
  useEffect(() => {
    if (info?.[1].installing) {
      const id = window.setInterval(load, 2000);
      return () => window.clearInterval(id);
    }
  }, [info?.[1].installing, load]);
  return (
    <>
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
    </>
  );
}
