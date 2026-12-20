import React, { useEffect, useState } from "react";
import { LogOut, Moon, Sun, Trash2 } from "lucide-react";
import { useAuth } from "../context/AuthContext";
import { useTheme } from "../context/ThemeContext";
import { useToast } from "../context/ToastContext";
import { ApiError, apiRequest, getApiBaseUrl, setApiBaseUrl } from "../lib/api";

interface SettingsInfo {
  source_retention_hours: number;
  max_upload_mb: number;
  intel_cache_hours: number;
  privacy_summary: string;
}

export const SettingsPage: React.FC = () => {
  const { user, logout, logoutAll } = useAuth();
  const { theme, setTheme } = useTheme();
  const { showToast } = useToast();
  const [info, setInfo] = useState<SettingsInfo | null>(null);
  const [apiUrl, setApiUrlInput] = useState(getApiBaseUrl());
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    apiRequest<SettingsInfo>("/settings/info")
      .then(setInfo)
      .catch(() => {});
  }, []);

  const handleSaveUrl = () => {
    setApiBaseUrl(apiUrl);
    showToast("Backend API URL updated.", "success");
  };

  const handleDeleteAllData = async () => {
    if (!window.confirm("Permanently delete ALL your projects, scans, findings, reports, and backups?")) return;
    setError(null);
    try {
      const res = await apiRequest<{ deleted_scans: number }>("/me/data", { method: "DELETE" });
      showToast(`Deleted ${res.deleted_scans} scan(s) and all associated data.`, "success");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to delete user data.");
    }
  };

  return (
    <div className="max-w-3xl space-y-5">
      <h1 className="text-2xl font-bold tracking-tight">Settings &amp; Privacy</h1>

      {error && <div className="cs-card p-4 text-sm text-rose-700 dark:text-rose-200">{error}</div>}

      {/* Appearance */}
      <div className="cs-card p-6 space-y-3">
        <h2 className="font-semibold text-base">Appearance</h2>
        <div className="flex gap-2">
          <button
            type="button"
            onClick={() => setTheme("light")}
            className={`px-4 py-2 text-sm inline-flex items-center gap-2 rounded-lg border ${theme === "light" ? "border-[var(--accent)] bg-[var(--accent-soft)] font-semibold" : "border-[var(--border)]"}`}
          >
            <Sun className="w-4 h-4" /> Light
          </button>
          <button
            type="button"
            onClick={() => setTheme("dark")}
            className={`px-4 py-2 text-sm inline-flex items-center gap-2 rounded-lg border ${theme === "dark" ? "border-[var(--accent)] bg-[var(--accent-soft)] font-semibold" : "border-[var(--border)]"}`}
          >
            <Moon className="w-4 h-4" /> Dark
          </button>
        </div>
      </div>

      {/* Backend connection */}
      <div className="cs-card p-6 space-y-3">
        <h2 className="font-semibold text-base">Local Backend Connection</h2>
        <p className="text-xs text-[var(--muted)]">
          Used by both Web and Tauri Desktop apps to connect to your local Docker stack.
        </p>
        <div className="flex flex-wrap gap-2">
          <input
            type="url"
            value={apiUrl}
            onChange={(e) => setApiUrlInput(e.target.value)}
            aria-label="Backend API URL"
            className="cs-input flex-1 min-w-[240px] px-3 py-2 text-sm"
          />
          <button type="button" onClick={handleSaveUrl} className="cs-btn-primary px-4 py-2 text-sm">
            Save URL
          </button>
        </div>
      </div>

      {/* Privacy & Retention */}
      <div className="cs-card p-6 space-y-3">
        <h2 className="font-semibold text-base">Data Retention &amp; Privacy</h2>
        {info ? (
          <>
            <p className="text-sm text-[var(--muted)]">{info.privacy_summary}</p>
            <ul className="list-disc pl-5 text-sm space-y-1">
              <li>Source archive max retention: <strong>{info.source_retention_hours}h</strong> (deleted earlier on completion/failure)</li>
              <li>Upload limit: <strong>{info.max_upload_mb} MB</strong></li>
              <li>OSV/NVD cache TTL: <strong>{info.intel_cache_hours}h</strong></li>
              <li>AI enabled: <strong>No (100% AI-free)</strong></li>
              <li>Billing/plans: <strong>None (100% free)</strong></li>
            </ul>
          </>
        ) : (
          <p className="text-sm text-[var(--muted)]">Retention details load from the local backend.</p>
        )}
      </div>

      {/* Account */}
      <div className="cs-card p-6 space-y-3">
        <h2 className="font-semibold text-base">Account &amp; Sessions</h2>
        <p className="text-sm text-[var(--muted)]">Signed in as <strong>@{user?.github_login}</strong></p>
        <div className="flex flex-wrap gap-2.5">
          <button type="button" onClick={logout} className="cs-btn-secondary px-3.5 py-2 text-sm inline-flex items-center gap-1.5">
            <LogOut className="w-4 h-4" /> Sign out
          </button>
          <button type="button" onClick={logoutAll} className="cs-btn-secondary px-3.5 py-2 text-sm">
            Log out everywhere
          </button>
          <button type="button" onClick={handleDeleteAllData} className="px-3.5 py-2 rounded-lg bg-rose-600 hover:bg-rose-700 text-white text-sm font-semibold inline-flex items-center gap-1.5">
            <Trash2 className="w-4 h-4" /> Delete all my data
          </button>
        </div>
      </div>
    </div>
  );
};
