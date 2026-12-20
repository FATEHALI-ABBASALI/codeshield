import React, { useEffect, useState } from "react";
import { Download, FileBarChart2 } from "lucide-react";
import { ScanStatusBadge } from "../components/SeverityBadge";
import { ApiError, apiDownloadBlob, apiRequest } from "../lib/api";
import type { ScanItem } from "../types";

export const ReportsPage: React.FC = () => {
  const [scans, setScans] = useState<ScanItem[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    apiRequest<{ items: ScanItem[] }>("/scans")
      .then((d) => setScans(d.items.filter((s) => s.status === "completed" || s.status === "partial")))
      .catch((err) => setError(err instanceof ApiError ? err.message : "Failed to load reports."));
  }, []);

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Reports</h1>
        <p className="text-sm text-[var(--muted)]">
          Download executive-ready PDF or structured JSON security reports (includes tool status, Fix These First, and limitations).
        </p>
      </div>

      {error && <div className="cs-card p-4 text-sm text-rose-700 dark:text-rose-200">{error}</div>}

      <div className="cs-card p-5">
        {scans.length === 0 ? (
          <div className="py-8 text-center space-y-2">
            <FileBarChart2 className="w-8 h-8 mx-auto text-[var(--muted)]" />
            <p className="text-sm text-[var(--muted)]">Complete a scan to generate PDF and JSON reports.</p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="text-left text-xs uppercase text-[var(--muted)] border-b border-[var(--border)]">
                  <th className="py-2 pr-3">Project</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2 pr-3">Completed</th>
                  <th className="py-2 pr-3">Risk</th>
                  <th className="py-2 pr-3">Findings</th>
                  <th className="py-2 text-right">Download</th>
                </tr>
              </thead>
              <tbody>
                {scans.map((s) => (
                  <tr key={s.id} className="border-b border-[var(--border)] last:border-0">
                    <td className="py-2.5 pr-3 font-medium">{s.project_name}</td>
                    <td className="py-2.5 pr-3"><ScanStatusBadge status={s.status} /></td>
                    <td className="py-2.5 pr-3 text-xs text-[var(--muted)]">{(s.completed_at || s.created_at).slice(0, 19).replace("T", " ")}</td>
                    <td className="py-2.5 pr-3">{s.risk_score ?? 0}/100 ({s.risk_grade || "—"})</td>
                    <td className="py-2.5 pr-3">{s.summary?.total_findings ?? 0}</td>
                    <td className="py-2.5 text-right">
                      <div className="inline-flex gap-1.5">
                        <button
                          type="button"
                          onClick={() => apiDownloadBlob(`/scans/${s.id}/report?format=pdf`, `codeshield-${s.id}.pdf`)}
                          className="cs-btn-secondary px-2.5 py-1 text-xs inline-flex items-center gap-1"
                        >
                          <Download className="w-3.5 h-3.5" /> PDF
                        </button>
                        <button
                          type="button"
                          onClick={() => apiDownloadBlob(`/scans/${s.id}/report?format=json`, `codeshield-${s.id}.json`)}
                          className="cs-btn-secondary px-2.5 py-1 text-xs inline-flex items-center gap-1"
                        >
                          <Download className="w-3.5 h-3.5" /> JSON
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
