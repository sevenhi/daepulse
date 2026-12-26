import { useCallback, useEffect, useState } from 'react';
import { apiFetch, getStoredToken, setStoredToken } from '../api/client';

export interface AuthStatusResponse {
  setup_completed: boolean;
  auth_mode: 'password' | 'lan_open';
  is_lan_open: boolean;
  authenticated: boolean;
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
    refreshStatus();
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
    await apiFetch<{ ok: boolean }>('/api/auth/verify', { method: 'POST', token: trimmed });
    setStoredToken(trimmed);
    await refreshStatus();
  }, [refreshStatus]);

  const logout = useCallback(async () => {
    setStoredToken('');
    await apiFetch('/api/auth/logout', { method: 'POST' }).catch(() => {});
    await refreshStatus();
  }, [refreshStatus]);

  const hasStoredToken = Boolean(getStoredToken());

  return {
    loaded: status !== null,
    setupCompleted: status?.setup_completed ?? true,
    authMode: status?.auth_mode ?? 'password',
    isLanOpen: status?.is_lan_open ?? false,
    unlocked: status?.authenticated ?? false,
    passwordConfigured: status?.password_configured ?? false,
    tokenConfigured: status?.admin_token_configured ?? false,
    hasStoredToken,
    login,
    loginWithToken,
    logout,
    refreshStatus,
  };
}
