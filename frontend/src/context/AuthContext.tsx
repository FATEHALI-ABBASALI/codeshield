import React, { createContext, useCallback, useContext, useEffect, useState } from "react";
import { ApiError, apiRequest, clearTokens, saveTokens } from "../lib/api";
import { keychainGetRefreshToken } from "../lib/desktop";
import type { AccessStatus, UserInfo } from "../types";

interface AuthContextValue {
  user: UserInfo | null;
  access: AccessStatus | null;
  loading: boolean;
  backendError: string | null;
  refreshMe: () => Promise<void>;
  setSessionTokens: (accessToken: string, refreshToken: string) => Promise<void>;
  logout: () => Promise<void>;
  logoutAll: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [user, setUser] = useState<UserInfo | null>(null);
  const [access, setAccess] = useState<AccessStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [backendError, setBackendError] = useState<string | null>(null);

  const refreshMe = useCallback(async () => {
    setBackendError(null);
    try {
      const data = await apiRequest<{ user: UserInfo; access: AccessStatus }>("/me");
      setUser(data.user);
      setAccess(data.access);
    } catch (err) {
      if (err instanceof ApiError && err.code === "backend_unreachable") {
        setBackendError(err.message);
      } else {
        setUser(null);
        setAccess(null);
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    (async () => {
      const rt = await keychainGetRefreshToken();
      if (!rt) {
        setLoading(false);
        return;
      }
      await refreshMe();
    })();
  }, [refreshMe]);

  const setSessionTokens = useCallback(
    async (accessToken: string, refreshToken: string) => {
      await saveTokens(accessToken, refreshToken);
      await refreshMe();
    },
    [refreshMe]
  );

  const logout = useCallback(async () => {
    try {
      await apiRequest("/auth/logout", { method: "POST" });
    } catch {
      // ignore
    }
    await clearTokens();
    setUser(null);
    setAccess(null);
  }, []);

  const logoutAll = useCallback(async () => {
    try {
      await apiRequest("/auth/logout-all", { method: "POST" });
    } catch {
      // ignore
    }
    await clearTokens();
    setUser(null);
    setAccess(null);
  }, []);

  return (
    <AuthContext.Provider
      value={{ user, access, loading, backendError, refreshMe, setSessionTokens, logout, logoutAll }}
    >
      {children}
    </AuthContext.Provider>
  );
};

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used within AuthProvider");
  return ctx;
}
