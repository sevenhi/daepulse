import { useCallback, useEffect, useState } from 'react';
import { apiFetch } from '../api/client';

export interface AuthStatusResponse {
  setup_completed: boolean;
  auth_mode: 'password' | 'lan_open';
  is_lan_open: boolean;
  authenticated: boolean;
  can_read: boolean;
  viewer_token_configured: boolean;
  password_configured: boolean;
  admin_token_configured: boolean;
}

export function useAdmin() {
  const [status, setStatus] = useState<AuthStatusResponse | null>(null);

  const refreshStatus = useCallback(async () => {
    try {
      const res = await apiFetch<AuthStatusResponse>('/api/auth/status');
      setStatus(res);
      return res;
    } catch {
      return null;
    }
  }, []);

  useEffect(() => {
    try { localStorage.removeItem('daepulse_admin_token'); } catch { /* storage unavailable */ }
    refreshStatus();
    const sync = () => { if (!document.hidden) void refreshStatus(); };
    const timer = window.setInterval(sync, 60000);
    document.addEventListener('visibilitychange', sync);
    return () => {
      window.clearInterval(timer);
      document.removeEventListener('visibilitychange', sync);
    };
  }, [refreshStatus]);

  const login = useCallback(async (password: string) => {
    await apiFetch<{ ok: boolean }>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ password }),
    });
    await refreshStatus();
  }, [refreshStatus]);

  const loginWithToken = useCallback(async (token: string) => {
    const trimmed = token.trim();
    await apiFetch<{ ok: boolean }>('/api/auth/token', { method: 'POST', token: trimmed });
    await refreshStatus();
  }, [refreshStatus]);

  const logout = useCallback(async () => {
    await apiFetch('/api/auth/logout', { method: 'POST' }).catch(() => {});
    await refreshStatus();
  }, [refreshStatus]);



  return {
    loaded: status !== null,
    setupCompleted: status?.setup_completed ?? true,
    authMode: status?.auth_mode ?? 'password',
    isLanOpen: status?.is_lan_open ?? false,
    unlocked: status?.authenticated ?? false,
    passwordConfigured: status?.password_configured ?? false,
    tokenConfigured: Boolean(status?.admin_token_configured || status?.viewer_token_configured),
    canRead: status?.can_read ?? false,
    login,
    loginWithToken,
    logout,
    refreshStatus,
  };
}
