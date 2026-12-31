import { createContext, useContext, useEffect, useState, useSyncExternalStore, type ReactNode } from 'react';
import { manual, type Status } from './upgradeFlow';
import { initial, UpgradeSession } from './upgradeSession';

const Context = createContext<UpgradeSession | null>(null);
const empty = () => initial;
const noop = () => () => {};

export function RecoveryAlert({state}: {state:Status}) {
  return <div role="alert" className="fixed inset-x-0 top-0 z-[100] bg-red-100 p-3 text-center font-semibold text-red-800">
    需要人工恢复。{state.manual_recovery_hint || '请联系管理员核验备份和面板健康。'}
  </div>;
}

export function useUpgrade() {
  const session = useContext(Context);
  const view = useSyncExternalStore(session?.subscribe ?? noop, session?.snapshot ?? empty, empty);
  return {session, ...view};
}

export function UpgradeStatusProvider({children, authenticated}: {children:ReactNode; authenticated:boolean}) {
  const [session] = useState(() => {
    try { return new UpgradeSession(window.sessionStorage); } catch { return null; }
  });
  const view = useSyncExternalStore(session?.subscribe ?? noop, session?.snapshot ?? empty, empty);
  useEffect(() => {
    if (!session) return;
    const channel = typeof BroadcastChannel === 'function' ? new BroadcastChannel('daepulse-upgrade') : null;
    const refresh = () => { void session.refresh(); };
    if (channel) channel.onmessage = refresh;
    session.notify = () => channel?.postMessage('refresh');
    window.addEventListener('online',refresh);
    window.addEventListener('focus',refresh);
    refresh();
    return () => {
      session.notify = () => {};
      channel?.close();
      window.removeEventListener('online',refresh);
      window.removeEventListener('focus',refresh);
    };
  },[session,authenticated]);
  useEffect(()=>{
    if (!session || !view.job || view.busy || view.state?.phase === manual) return;
    const abort = new AbortController();
    void session.follow(abort.signal);
    return () => abort.abort();
  },[session,view.job,view.busy,view.state?.phase === manual]);
  return <Context.Provider value={session}>
    {view.state?.phase === manual && <RecoveryAlert state={view.state}/>}
    {children}
  </Context.Provider>;
}
