import React, { useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { AlertTriangle, CheckCircle2, Loader2, XCircle } from "lucide-react";
import { ApiError, apiRequest } from "../lib/api";
import type { ScanItem } from "../types";

const STEPS = [
  { key: "queued", label: "Uploading" },
  { key: "validating", label: "Validating" },
  { key: "scanning", label: "Scanning" },
  { key: "enriching", label: "Checking deps" },
  { key: "completed", label: "Building report" },
];

const STEP_INDEX: Record<string, number> = {
  queued: 0,
  validating: 1,
  scanning: 2,
  enriching: 3,
  completed: 4,
  partial: 4,
  failed: 4,
};

export const ScanProgressPage: React.FC = () => {
  const { scanId } = useParams();
  const navigate = useNavigate();
  const [scan, setScan] = useState<ScanItem | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!scanId) return;
    let active = true;
    const poll = async () => {
      try {
        const data = await apiRequest<ScanItem>(`/scans/${scanId}`);
        if (!active) return;
        setScan(data);
        if (data.status === "completed" || data.status === "partial") {
          window.setTimeout(() => navigate(`/scans/${scanId}`, { replace: true }), 600);
        }
      } catch (err) {
        if (active) setError(err instanceof ApiError ? err.message : "Failed to fetch scan status.");
      }
    };
    poll();
    const timer = window.setInterval(() => {
      if (scan?.status === "completed" || scan?.status === "partial" || scan?.status === "failed") return;
      poll();
    }, 2000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [scanId, navigate, scan?.status]);

  const handleCancel = async () => {
    if (!scanId) return;
    try {
      const updated = await apiRequest<ScanItem>(`/scans/${scanId}/cancel`, { method: "POST" });
      setScan(updated);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not cancel scan.");
    }
  };

  const activeIdx = scan ? STEP_INDEX[scan.status] ?? 0 : 0;

  return (
    <div className="max-w-3xl space-y-5">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold tracking-tight">Scan Progress</h1>
        <Link to="/history" className="cs-btn-secondary px-3 py-1.5 text-sm">Back to History</Link>
      </div>

      <div className="cs-card p-6 space-y-6">
        {error && (
          <div className="p-3 rounded-lg bg-rose-50 dark:bg-rose-950/40 border border-rose-200 dark:border-rose-800 text-rose-800 dark:text-rose-200 text-sm">
            {error}
          </div>
        )}

        <div>
          <h2 className="font-semibold text-lg">{scan?.project_name || "Loading project..."}</h2>
          <p className="text-sm text-[var(--muted)]">
            Running deterministic offline static analysis (no internet, no code execution).
          </p>
        </div>

        {/* Stepper */}
        <ol className="grid grid-cols-2 sm:grid-cols-5 gap-3" aria-label="Scan progress steps">
          {STEPS.map((st, idx) => {
            const done = scan && (idx < activeIdx || scan.status === "completed" || scan.status === "partial");
            const current = scan && idx === activeIdx && scan.status !== "failed" && scan.status !== "completed" && scan.status !== "partial";
            return (
              <li
                key={st.key}
                className={`p-3 rounded-xl border text-center text-xs font-medium space-y-1.5 ${
                  done
                    ? "border-emerald-300 bg-emerald-50 text-emerald-900 dark:bg-emerald-950/40 dark:text-emerald-200 dark:border-emerald-800"
                    : current
                    ? "border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--accent)]"
                    : "border-[var(--border)] text-[var(--muted)]"
                }`}
              >
                <div className="flex justify-center">
                  {done ? (
                    <CheckCircle2 className="w-4 h-4 text-emerald-600" />
                  ) : current ? (
                    <Loader2 className="w-4 h-4 animate-spin" />
                  ) : (
                    <span className="w-4 h-4 inline-flex items-center justify-center rounded-full border border-current text-[10px]">
                      {idx + 1}
                    </span>
                  )}
                </div>
                <div>{st.label}</div>
              </li>
            );
          })}
        </ol>

        {/* Per-tool status chips when available */}
        {scan?.tool_statuses && scan.tool_statuses.length > 0 && (
          <div className="space-y-2">
            <div className="text-xs font-semibold uppercase text-[var(--muted)]">Tool Status</div>
            <div className="flex flex-wrap gap-2">
              {scan.tool_statuses.map((ts) => (
                <span
                  key={ts.tool}
                  className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-semibold border ${
                    ts.status === "ran"
                      ? "border-emerald-300 bg-emerald-50 text-emerald-800 dark:bg-emerald-950/50 dark:text-emerald-200"
                      : ts.status === "skipped"
                      ? "border-slate-300 bg-slate-50 text-slate-600 dark:bg-slate-800 dark:text-slate-300"
                      : "border-rose-300 bg-rose-50 text-rose-800 dark:bg-rose-950/50 dark:text-rose-200"
                  }`}
                >
                  {ts.tool}: {ts.status}
                </span>
              ))}
            </div>
          </div>
        )}

        {scan?.status === "partial" && (
          <div className="p-3.5 rounded-lg border border-amber-300 bg-amber-50 dark:bg-amber-950/40 text-amber-900 dark:text-amber-200 text-sm flex items-start gap-2">
            <AlertTriangle className="w-5 h-5 shrink-0 mt-0.5" />
            <span>{scan.partial_reason || "Partial scan completed. Redirecting to results..."}</span>
          </div>
        )}

        {scan?.status === "failed" && (
          <div className="p-4 rounded-lg border border-rose-300 bg-rose-50 dark:bg-rose-950/40 text-rose-900 dark:text-rose-200 text-sm space-y-3">
            <div className="flex items-start gap-2">
              <XCircle className="w-5 h-5 shrink-0 mt-0.5" />
              <div>
                <strong>Scan failed:</strong> {scan.error_message || "An unexpected scanner error occurred."}
              </div>
            </div>
            <Link to="/scans/new" className="cs-btn-primary px-4 py-1.5 text-xs inline-block">
              Try another archive
            </Link>
          </div>
        )}

        {scan && !["completed", "partial", "failed"].includes(scan.status) && (
          <div className="pt-2">
            <button type="button" onClick={handleCancel} className="cs-btn-secondary px-3.5 py-1.5 text-xs">
              Cancel Scan
            </button>
          </div>
        )}
      </div>
    </div>
  );
};
