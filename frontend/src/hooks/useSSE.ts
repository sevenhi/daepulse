import { useEffect, useState } from 'react';
import type { GroupSummary, OutboundStat, RuntimeSnapshot } from '../types/api';

export interface LiveTick {
  connected: boolean;
  error?: string;
  runtime?: RuntimeSnapshot;
  groups?: GroupSummary[];
  outbounds?: OutboundStat[];
  memory?: { rss_bytes: number; kernel_ebpf_bytes: number };
}

export function useLiveStream(enabled = true) {
  const [tick, setTick] = useState<LiveTick | null>(null);
  const [streamState, setStreamState] = useState<'connecting' | 'open' | 'error'>('connecting');

  useEffect(() => {
    if (!enabled) {
      setTick(null);
      setStreamState('connecting');
      return;
    }
    let closed = false;
    const es = new EventSource('/api/stream');
    es.addEventListener('tick', (ev) => {
      if (closed) return;
      try {
        setTick(JSON.parse((ev as MessageEvent).data));
        setStreamState('open');
      } catch {
        // ignore malformed tick
      }
    });
    es.addEventListener('offline', (ev) => {
      if (closed) return;
      setStreamState('open');
      try {
        setTick(JSON.parse((ev as MessageEvent).data));
      } catch {
        setTick({ connected: false, error: 'DAE offline' });
      }
    });
    es.onerror = () => {
      if (!closed) {
        setTick(null);
        setStreamState('error');
      }
    };
    return () => {
      closed = true;
      es.close();
    };
  }, [enabled]);

  return { tick, streamState };
}
