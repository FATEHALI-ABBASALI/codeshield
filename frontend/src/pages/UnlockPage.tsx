import React, { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  ArrowRight,
  CheckCircle2,
  ExternalLink,
  Moon,
  Shield,
  Sun,
  UserPlus,
} from "lucide-react";
import { useAuth } from "../context/AuthContext";
import { useTheme } from "../context/ThemeContext";
import { useToast } from "../context/ToastContext";
import { ApiError, apiRequest } from "../lib/api";
import type { AccessStatus } from "../types";

export const UnlockPage: React.FC = () => {
  const { user, access, refreshMe, logout } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const { showToast } = useToast();
  const navigate = useNavigate();
  const [linkedinChecked, setLinkedinChecked] = useState(Boolean(access?.linkedin_confirmed));
  const [busy, setBusy] = useState(false);
  const [justUnlocked, setJustUnlocked] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const redirectTimer = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (redirectTimer.current !== null) {
        window.clearTimeout(redirectTimer.current);
      }
    };
  }, []);

  if (!user || !access) {
    return (
      <div className="min-h-screen flex items-center justify-center p-6">
        <div className="cs-card p-6 text-sm text-[var(--muted)]">Checking access status...</div>
      </div>
    );
  }

  const handleConfirmLinkedIn = async () => {
    setError(null);
    setBusy(true);
    try {
      await apiRequest<AccessStatus>("/access/confirm-linkedin", {
        method: "POST",
        body: JSON.stringify({ confirmed: linkedinChecked }),
      });
      await refreshMe();
      setJustUnlocked(true);
      showToast("LinkedIn follow confirmation saved!", "success");
      redirectTimer.current = window.setTimeout(() => {
        navigate("/", { replace: true });
      }, 600);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not save confirmation.");
    } finally {
      setBusy(false);
    }
  };

  const isUnlocked = access.unlocked || justUnlocked;

  return (
    <div className="min-h-screen bg-[var(--bg)] py-10 px-4">
      <button
        type="button"
        onClick={toggleTheme}
        aria-label="Toggle theme"
        className="fixed top-4 right-4 p-2 rounded-lg cs-btn-secondary"
      >
        {theme === "dark" ? <Sun className="w-4 h-4 text-amber-400" /> : <Moon className="w-4 h-4" />}
      </button>

      <div className="max-w-xl mx-auto space-y-5">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-[var(--accent-soft)] text-[var(--accent)] flex items-center justify-center">
              <Shield className="w-5 h-5" />
            </div>
            <div>
              <h1 className="text-2xl font-bold tracking-tight">Unlock CodeShield</h1>
              <p className="text-sm text-[var(--muted)]">
                Signed in as <strong>@{user.github_login}</strong>
                {user.is_owner && (
                  <span className="ml-2 px-2 py-0.5 rounded-full text-xs font-semibold bg-emerald-100 text-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-200">
                    Owner
                  </span>
                )}
              </p>
            </div>
          </div>
          <button type="button" onClick={logout} className="cs-btn-secondary px-3 py-1.5 text-sm">
            Sign out
          </button>
        </div>

        {error && (
          <div className="p-3 rounded-lg bg-rose-50 dark:bg-rose-950/40 border border-rose-200 dark:border-rose-800 text-rose-800 dark:text-rose-200 text-sm">
            {error}
          </div>
        )}

        <div className={`cs-card p-6 space-y-5 ${isUnlocked ? "border-emerald-300 dark:border-emerald-800" : ""}`}>
          {isUnlocked ? (
            <div className="space-y-4">
              <div className="flex items-start gap-3">
                <div className="w-10 h-10 rounded-full flex items-center justify-center shrink-0 bg-emerald-100 text-emerald-700 dark:bg-emerald-950/60 dark:text-emerald-300">
                  <CheckCircle2 className="w-5 h-5" />
                </div>
                <div>
                  <h2 className="font-semibold text-base text-emerald-900 dark:text-emerald-200">
                    You&apos;re all set!
                  </h2>
                  <p className="text-sm text-emerald-800 dark:text-emerald-300 mt-0.5">
                    {justUnlocked ? "Thanks for supporting the author. Taking you to the dashboard..." : access.message}
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => navigate("/", { replace: true })}
                className="cs-btn-primary px-4 py-2 text-sm inline-flex items-center gap-1.5"
              >
                Open Dashboard <ArrowRight className="w-4 h-4" />
              </button>
            </div>
          ) : (
            <>
              <div className="flex items-start justify-between gap-3">
                <div className="flex items-start gap-3">
                  <div className="w-10 h-10 rounded-full flex items-center justify-center shrink-0 bg-sky-100 text-sky-700 dark:bg-sky-950/60 dark:text-sky-300">
                    <UserPlus className="w-5 h-5" />
                  </div>
                  <div>
                    <h2 className="font-semibold text-base">Follow the author on LinkedIn</h2>
                    <p className="text-sm text-[var(--muted)] mt-1">
                      CodeShield is free and 100% AI-free. Follow the author on LinkedIn to unlock local security scanning.
                    </p>
                  </div>
                </div>
                <span className="px-2.5 py-0.5 rounded-full text-xs font-semibold shrink-0 bg-sky-100 text-sky-800 dark:bg-sky-950/60 dark:text-sky-200">
                  Self-confirmed
                </span>
              </div>

              <div className="space-y-4 pl-13">
                <a
                  href={access.linkedin_profile_url}
                  target="_blank"
                  rel="noreferrer"
                  className="cs-btn-secondary px-3.5 py-2 text-sm inline-flex items-center gap-1.5"
                >
                  Open LinkedIn profile <ExternalLink className="w-3.5 h-3.5" />
                </a>

                <label className="flex items-center gap-2.5 text-sm cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={linkedinChecked}
                    onChange={(e) => setLinkedinChecked(e.target.checked)}
                    className="w-4 h-4 rounded accent-[var(--accent)]"
                  />
                  <span>I have followed on LinkedIn</span>
                </label>

                <button
                  type="button"
                  disabled={!linkedinChecked || busy}
                  onClick={handleConfirmLinkedIn}
                  className="cs-btn-primary px-4 py-2 text-sm disabled:opacity-50"
                >
                  {busy ? "Saving..." : "Continue"}
                </button>

                <p className="text-xs text-[var(--muted)] border-t border-[var(--border)] pt-3">
                  This step is self-confirmed (honor system). LinkedIn offers no public API to verify follows, so CodeShield never scrapes LinkedIn or asks for LinkedIn credentials.
                </p>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
};
