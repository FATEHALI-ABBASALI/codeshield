import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { GitCompare, Trash2, Upload } from "lucide-react";
import { Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { ScanStatusBadge } from "../components/SeverityBadge";
import { useToast } from "../context/ToastContext";
import { ApiError, apiRequest } from "../lib/api";
import type { ScanItem } from "../types";

export const HistoryPage: React.FC = () => {
  const { showToast } = useToast();
  const [scans, setScans] = useState<ScanItem[]>([]);
  const [compareA, setCompareA] = useState("");
  const [compareB, setCompareB] = useState("");
  const [comparison, setComparison] = useState<{
    no_longer_detected_count: number;
    still_present_count: number;
    new_findings_count: number;
    disclaimer: string;
  } | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = () => {
    apiRequest<{ items: ScanItem[] }>("/scans")
      .then((d) => setScans(d.items))
      .catch((err) => setError(err instanceof ApiError ? err.message : "Failed to load scan history."));
  };

  useEffect(() => {
    load();
  }, []);

  const handleDelete = async (scanId: string) => {
    if (!window.confirm("Delete this scan and all its findings, reports, and backups?")) return;
    try {
      await apiRequest(`/scans/${scanId}`, { method: "DELETE" });
      showToast("Scan deleted.", "success");
      load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Delete failed.");
    }
  };

  const handleCompare = async () => {
    if (!compareA || !compareB || compareA === compareB) return;
    try {
      const data = await apiRequest<typeof comparison>(`/scans/${compareA}/compare/${compareB}`);
      setComparison(data);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Comparison failed.");
    }
  };

  const completed = scans.filter((s) => s.status === "completed" || s.status === "partial");
  const trendData = [...completed]
    .reverse()
    .slice(-10)
    .map((s) => ({
      name: s.created_at.slice(5, 10),
      risk: s.risk_score ?? 0,
      quality: s.quality_score ?? 0,
    }));

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-2xl font-bold tracking-tight">Scan History</h1>
        <Link to="/scans/new" className="cs-btn-primary px-4 py-2 text-sm inline-flex items-center gap-1.5">
          <Upload className="w-4 h-4" /> New Scan
        </Link>
      </div>

      {error && <div className="cs-card p-4 text-sm text-rose-700 dark:text-rose-200">{error}</div>}

      {trendData.length >= 2 && (
        <div className="cs-card p-5">
          <h2 className="font-semibold text-base mb-3">Risk vs. Quality Trend</h2>
          <div className="h-48 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={trendData}>
                <XAxis dataKey="name" tick={{ fontSize: 11 }} />
                <YAxis domain={[0, 100]} tick={{ fontSize: 11 }} />
                <Tooltip />
                <Line type="monotone" dataKey="risk" stroke="#e11d48" strokeWidth={2} name="Risk Score" />
                <Line type="monotone" dataKey="quality" stroke="#0f4c81" strokeWidth={2} name="Quality Score" />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>
      )}

      {completed.length >= 2 && (
        <div className="cs-card p-5 space-y-3">
          <div className="flex items-center gap-2 font-semibold text-sm">
            <GitCompare className="w-4 h-4" /> Compare Two Scans
          </div>
          <div className="flex flex-wrap gap-2 items-center">
            <select value={compareA} onChange={(e) => setCompareA(e.target.value)} className="cs-input px-2.5 py-1.5 text-sm">
              <option value="">Baseline scan...</option>
              {completed.map((s) => <option key={s.id} value={s.id}>{s.project_name} ({s.created_at.slice(0, 10)})</option>)}
            </select>
            <select value={compareB} onChange={(e) => setCompareB(e.target.value)} className="cs-input px-2.5 py-1.5 text-sm">
              <option value="">Compare with...</option>
              {completed.map((s) => <option key={s.id} value={s.id}>{s.project_name} ({s.created_at.slice(0, 10)})</option>)}
            </select>
            <button type="button" onClick={handleCompare} disabled={!compareA || !compareB || compareA === compareB} className="cs-btn-secondary px-3.5 py-1.5 text-sm disabled:opacity-50">
              Compare
            </button>
          </div>
          {comparison && (
            <div className="p-3 rounded-lg bg-[var(--surface-muted)] text-xs space-y-1">
              <div>
                <strong>No longer detected:</strong> {comparison.no_longer_detected_count} &bull;{" "}
                <strong>Still open:</strong> {comparison.still_present_count} &bull;{" "}
                <strong>New:</strong> {comparison.new_findings_count}
              </div>
              <div className="text-[var(--muted)]">{comparison.disclaimer}</div>
            </div>
          )}
        </div>
      )}

      <div className="cs-card p-5">
        {scans.length === 0 ? (
          <p className="text-sm text-[var(--muted)] py-6 text-center">No scans recorded yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="text-left text-xs uppercase text-[var(--muted)] border-b border-[var(--border)]">
                  <th className="py-2 pr-3">Project</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2 pr-3">Date</th>
                  <th className="py-2 pr-3">Risk</th>
                  <th className="py-2 pr-3">Findings</th>
                  <th className="py-2 text-right">Actions</th>
                </tr>
              </thead>
              <tbody>
                {scans.map((s) => (
                  <tr key={s.id} className="border-b border-[var(--border)] last:border-0">
                    <td className="py-2.5 pr-3 font-medium">{s.project_name}</td>
                    <td className="py-2.5 pr-3"><ScanStatusBadge status={s.status} /></td>
                    <td className="py-2.5 pr-3 text-xs text-[var(--muted)]">{s.created_at.slice(0, 19).replace("T", " ")}</td>
                    <td className="py-2.5 pr-3">{s.risk_score != null ? `${s.risk_score}/100 (${s.risk_grade || "—"})` : "—"}</td>
                    <td className="py-2.5 pr-3">{s.summary?.total_findings ?? "—"}</td>
                    <td className="py-2.5 text-right">
                      <div className="inline-flex items-center gap-2">
                        <Link
                          to={s.status === "completed" || s.status === "partial" ? `/scans/${s.id}` : `/scans/${s.id}/progress`}
                          className="cs-btn-secondary px-2.5 py-1 text-xs"
                        >
                          {s.status === "completed" || s.status === "partial" ? "Results" : "Status"}
                        </Link>
                        <button
                          type="button"
                          onClick={() => handleDelete(s.id)}
                          aria-label={`Delete scan ${s.project_name}`}
                          className="p-1.5 rounded-lg text-rose-600 hover:bg-rose-50 dark:hover:bg-rose-950/50"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
