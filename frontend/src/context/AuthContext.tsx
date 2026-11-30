import React, { createContext, useCallback, useContext, useEffect, useState } from "react";
import { api, ApiError, setCsrfToken } from "../api/client";
import type { UserSummary } from "../api/types";

interface AuthState {
  user: UserSummary | null;
  sessionExpiresAt: string | null;
  sessionIdleTtlSeconds: number;
  rootCaFingerprint: string | null;
  loading: boolean;
}

interface AuthContextValue extends AuthState {
  login: (username: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  refreshMe: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [state, setState] = useState<AuthState>({
    user: null,
    sessionExpiresAt: null,
    sessionIdleTtlSeconds: 3600,
    rootCaFingerprint: null,
    loading: true,
  });

  const refreshMe = useCallback(async () => {
    try {
      const me = await api.me();
      setCsrfToken(me.csrf_token);
      setState({
        user: me.user,
        sessionExpiresAt: me.session_expires_at,
        sessionIdleTtlSeconds: me.session_idle_ttl_seconds,
        rootCaFingerprint: me.root_ca_fingerprint_sha256,
        loading: false,
      });
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setCsrfToken(null);
      }
      setState((prev) => ({
        ...prev,
        user: null,
        sessionExpiresAt: null,
        loading: false,
      }));
    }
  }, []);

  useEffect(() => {
    void refreshMe();
  }, [refreshMe]);

  const login = useCallback(async (username: string, password: string) => {
    const res = await api.login(username, password);
    setCsrfToken(res.csrf_token);
    setState({
      user: res.user,
      sessionExpiresAt: res.session_expires_at,
      sessionIdleTtlSeconds: res.session_idle_ttl_seconds,
      rootCaFingerprint: res.root_ca_fingerprint_sha256,
      loading: false,
    });
  }, []);

  const logout = useCallback(async () => {
    try {
      await api.logout();
    } finally {
      setCsrfToken(null);
      setState((prev) => ({ ...prev, user: null, sessionExpiresAt: null }));
    }
  }, []);

  return (
    <AuthContext.Provider value={{ ...state, login, logout, refreshMe }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used inside AuthProvider");
  }
  return ctx;
}
