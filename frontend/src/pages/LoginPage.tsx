import React, { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Github, Lock, Moon, Shield, Sun } from "lucide-react";
import { useAuth } from "../context/AuthContext";
import { useTheme } from "../context/ThemeContext";
import { ApiError, apiRequest, getApiBaseUrl } from "../lib/api";
import { isDesktopApp } from "../lib/desktop";

interface DeviceStartResponse {
  device_code: string;
  user_code: string;
  verification_uri: string;
  expires_in: number;
  interval: number;
}

export const LoginPage: React.FC = () => {
  const { user, access, backendError, setSessionTokens } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const navigate = useNavigate();
  const [error, setError] = useState<string | null>(null);
  const [deviceInfo, setDeviceInfo] = useState<DeviceStartResponse | null>(null);
  const [polling, setPolling] = useState(false);

  useEffect(() => {
    if (user) navigate(access?.unlocked ? "/" : "/unlock", { replace: true });
  }, [user, access, navigate]);

  const handleWebLogin = () => {
    setError(null);
    window.location.href = `${getApiBaseUrl()}/auth/github/login`;
  };

  const handleDeviceStart = async () => {
    setError(null);
    try {
      const data = await apiRequest<DeviceStartResponse>("/auth/device/start", { method: "POST" });
      setDeviceInfo(data);
      setPolling(true);
      const timer = window.setInterval(async () => {
        try {
          const poll = await apiRequest<{ status: string; tokens?: { access_token: string; refresh_token: string } }>(
            "/auth/device/poll",
            { method: "POST", body: JSON.stringify({ device_code: data.device_code }) }
          );
          if (poll.status === "authorized" && poll.tokens) {
            window.clearInterval(timer);
            setPolling(false);
            await setSessionTokens(poll.tokens.access_token, poll.tokens.refresh_token);
            navigate("/", { replace: true });
          }
        } catch (err) {
          window.clearInterval(timer);
          setPolling(false);
          setError(err instanceof ApiError ? err.message : "Device sign-in failed.");
        }
      }, Math.max(3, data.interval || 5) * 1000);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not start GitHub Device Flow.");
    }
  };

  return (
    <div className="min-h-screen flex flex-col items-center justify-center p-6 bg-[var(--bg)]">
      <button
        type="button"
        onClick={toggleTheme}
        aria-label="Toggle theme"
        className="fixed top-4 right-4 p-2 rounded-lg cs-btn-secondary"
      >
        {theme === "dark" ? <Sun className="w-4 h-4 text-amber-400" /> : <Moon className="w-4 h-4" />}
      </button>

      <div className="cs-card w-full max-w-md p-8 space-y-6 text-center">
        <div className="mx-auto w-14 h-14 rounded-2xl bg-[var(--accent-soft)] text-[var(--accent)] flex items-center justify-center">
          <Shield className="w-8 h-8" aria-hidden="true" />
        </div>
        <div className="space-y-2">
          <h1 className="text-2xl font-bold tracking-tight">CodeShield</h1>
          <p className="text-sm text-[var(--muted)]">
            Find security bugs in your code before attackers do.{" "}
            <strong>Free, 100% AI-free</strong> — every scan stays right here on your computer.
          </p>
        </div>

        {backendError && (
          <div className="p-3 rounded-lg bg-rose-50 dark:bg-rose-950/40 border border-rose-200 dark:border-rose-800 text-rose-800 dark:text-rose-200 text-sm text-left">
            {backendError}
          </div>
        )}
        {error && (
          <div className="p-3 rounded-lg bg-rose-50 dark:bg-rose-950/40 border border-rose-200 dark:border-rose-800 text-rose-800 dark:text-rose-200 text-sm text-left">
            {error}
          </div>
        )}

        <div className="space-y-3">
          {!isDesktopApp() && (
            <button
              type="button"
              onClick={handleWebLogin}
              className="cs-btn-primary w-full py-3 px-4 flex items-center justify-center gap-2 text-base"
            >
              <Github className="w-5 h-5" aria-hidden="true" />
              Continue with GitHub
            </button>
          )}
          <button
            type="button"
            onClick={handleDeviceStart}
            disabled={polling}
            className={`${isDesktopApp() ? "cs-btn-primary py-3 text-base" : "cs-btn-secondary py-2.5 text-sm"} w-full px-4 flex items-center justify-center gap-2`}
          >
            <Github className="w-4 h-4" aria-hidden="true" />
            {polling ? "Waiting for GitHub..." : isDesktopApp() ? "Continue with GitHub" : "Use GitHub Device Code (Desktop)"}
          </button>
        </div>

        {deviceInfo && (
          <div className="p-4 rounded-xl border border-[var(--border)] bg-[var(--surface-muted)] text-left space-y-2">
            <div className="text-xs text-[var(--muted)]">
              Open <a href={deviceInfo.verification_uri} target="_blank" rel="noreferrer" className="text-[var(--accent)] underline">{deviceInfo.verification_uri}</a> and enter:
            </div>
            <div className="font-mono text-2xl font-bold text-center tracking-widest py-2 rounded-lg bg-[var(--surface)] border border-[var(--border)]">
              {deviceInfo.user_code}
            </div>
          </div>
        )}

        <div className="flex items-start gap-2 text-left text-xs text-[var(--muted)] pt-2 border-t border-[var(--border)]">
          <Lock className="w-4 h-4 shrink-0 mt-0.5 text-emerald-600" aria-hidden="true" />
          <span>
            Sign in with GitHub for your verified identity, then confirm the LinkedIn follow step to unlock CodeShield. Your GitHub
            token is used only once for identity (minimal read:user scope), revoked immediately, and never stored.
          </span>
        </div>
      </div>
    </div>
  );
};
