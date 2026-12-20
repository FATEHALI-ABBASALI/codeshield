import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { AlertTriangle, ArrowRight, CheckCircle2, Flame, ShieldCheck, Upload } from "lucide-react";
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { RiskGauge } from "../components/RiskGauge";
import { ScanStatusBadge, SeverityBadge } from "../components/SeverityBadge";
import { TermTooltip } from "../components/TermTooltip";
import { ApiError, apiRequest } from "../lib/api";
import type { DashboardData } from "../types";

export const DashboardPage: React.FC = () => {
  const [data, setData] = useState<DashboardData | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    apiRequest<DashboardData>("/dashboard")
      .then(setData)
      .catch((err) => setError(err instanceof ApiError ? err.message : "Failed to load dashboard."));
  }, []);

  if (error) {
    return (
      <div className="cs-card p-5 border-rose-300 dark:border-rose-800 text-rose-700 dark:text-rose-200 text-sm">
        {error}
      </div>
    );
  }
  if (!data) {
    return (
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4 animate-pulse">
        {[1, 2, 3].map((i) => (
          <div key={i} className="cs-card h-36 bg-[var(--surface-muted)]" />
        ))}
      </div>
    );
  }

  const latest = data.latest_scan;
  const sev = latest?.summary?.by_severity || {};
  const totalSev = Math.max(1, (sev.critical || 0) + (sev.high || 0) + (sev.medium || 0) + (sev.low || 0) + (sev.info || 0));
  const attackChart = Object.entries(latest?.summary?.by_attack_type || {})
    .slice(0, 6)
    .map(([name, count]) => ({ name: name.length > 18 ? name.slice(0, 17) + "…" : name, count }));
  const fixFirst = latest?.summary?.fix_these_first || [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">Security Dashboard</h1>
          <p className="text-sm text-[var(--muted)]">
            Deterministic static analysis &bull; Zero AI &bull; Local only
          </p>
        </div>
        <Link to="/scans/new" className="cs-btn-primary px-4 py-2 text-sm inline-flex items-center gap-2">
          <Upload className="w-4 h-4" /> New Scan
        </Link>
      </div>

      {/* First-run tip card */}
      {!latest && (
        <div className="cs-card p-6 space-y-5">
          <div className="flex items-center gap-3">
            <ShieldCheck className="w-7 h-7 text-[var(--accent)]" />
            <div>
              <h2 className="text-lg font-semibold">Welcome to CodeShield</h2>
              <p className="text-sm text-[var(--muted)]">Scan your first project in 3 simple steps:</p>
            </div>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-sm">
            {[
              { step: "1", title: "Upload ZIP or pick folder", desc: "Your code stays local inside an offline sandbox and is never executed." },
              { step: "2", title: "Review “Fix these first”", desc: "We prioritize proven high-impact bugs over noisy warnings." },
              { step: "3", title: "Approve fixes & re-scan", desc: "Automatic backup first, then syntax check and re-scan verification." },
            ].map((s) => (
              <div key={s.step} className="p-4 rounded-xl bg-[var(--surface-muted)] border border-[var(--border)]">
                <div className="w-6 h-6 rounded-full bg-[var(--accent)] text-white dark:text-slate-950 text-xs font-bold flex items-center justify-center mb-2">
                  {s.step}
                </div>
                <div className="font-semibold">{s.title}</div>
                <p className="text-xs text-[var(--muted)] mt-1">{s.desc}</p>
              </div>
            ))}
          </div>
          <Link to="/scans/new" className="cs-btn-primary px-5 py-2.5 text-sm inline-flex items-center gap-2">
            <Upload className="w-4 h-4" /> Start your first scan
          </Link>
        </div>
      )}

      {latest && (
        <>
          {latest.status === "partial" && (
            <div role="alert" className="p-4 rounded-xl border border-amber-300 dark:border-amber-700 bg-amber-50 dark:bg-amber-950/30 flex items-start gap-3 text-sm">
              <AlertTriangle className="w-5 h-5 text-amber-600 shrink-0 mt-0.5" />
              <div>
                <div className="font-semibold text-amber-900 dark:text-amber-200">Latest scan was partial</div>
                <p className="text-amber-800 dark:text-amber-300 mt-0.5">{latest.partial_reason || "One or more required tools did not finish."}</p>
              </div>
            </div>
          )}

          {/* Hero Risk Gauge + Severity Bar + Quality */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
            <div className="cs-card p-6 flex flex-col items-center justify-center">
              <div className="w-full flex items-center justify-between mb-1">
                <span className="text-xs font-semibold uppercase tracking-wide text-[var(--muted)]">Security Risk (lower is better)</span>
                <ScanStatusBadge status={latest.status} />
              </div>
              <RiskGauge
                score={latest.risk_score ?? 0}
                level={latest.risk_level || "Low"}
                grade={latest.risk_grade || "A"}
              />
              <p className="text-[11px] text-[var(--muted)] mt-2 text-center">
                {latest.project_name} &bull; {latest.summary?.total_findings ?? 0} active findings
              </p>
            </div>

            <div className="cs-card p-6 lg:col-span-2 flex flex-col justify-between gap-4">
              <div>
                <h2 className="font-semibold text-base mb-3">Severity Breakdown</h2>
                <div className="h-3.5 w-full rounded-full overflow-hidden flex bg-[var(--surface-muted)]" role="img" aria-label="Findings severity distribution bar">
                  {[
                    { key: "critical", color: "bg-purple-700" },
                    { key: "high", color: "bg-rose-600" },
                    { key: "medium", color: "bg-amber-500" },
                    { key: "low", color: "bg-sky-500" },
                    { key: "info", color: "bg-slate-400" },
                  ].map(({ key, color }) => {
                    const pct = ((sev[key] || 0) / totalSev) * 100;
                    return pct > 0 ? <div key={key} className={color} style={{ width: `${pct}%` }} /> : null;
                  })}
                </div>
                <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 mt-4">
                  {(["critical", "high", "medium", "low", "info"] as const).map((level) => (
                    <div key={level} className="p-2.5 rounded-lg bg-[var(--surface-muted)]">
                      <SeverityBadge severity={level} />
                      <div className="text-xl font-bold mt-1.5">{sev[level] ?? 0}</div>
                    </div>
                  ))}
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-3 pt-3 border-t border-[var(--border)]">
                <div className="text-sm">
                  <span className="font-semibold">Code Quality (higher is better): </span>
                  <span className="text-lg font-bold text-[var(--accent)]">{latest.quality_score ?? 0}/100</span>
                  <span className="ml-2 text-xs text-[var(--muted)]">
                    <TermTooltip
                      term="(separate from risk)"
                      customText="Quality measures maintainability ONLY (complexity, length, duplication, unused imports, unclosed resources, missing I/O error handling) — zero security findings are used."
                    />
                  </span>
                </div>
                <Link to={`/scans/${latest.id}`} className="text-sm font-semibold text-[var(--accent)] inline-flex items-center gap-1 hover:underline">
                  View full results <ArrowRight className="w-4 h-4" />
                </Link>
              </div>
            </div>
          </div>

          {/* Fix These First + Attack Categories Chart */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            <div className="cs-card p-6 space-y-3">
              <div className="flex items-center gap-2">
                <Flame className="w-5 h-5 text-rose-600" />
                <h2 className="font-semibold text-base">Fix These First</h2>
              </div>
              {fixFirst.length === 0 ? (
                <div className="flex items-center gap-2 text-sm text-emerald-700 dark:text-emerald-300 py-4">
                  <CheckCircle2 className="w-5 h-5" /> No active findings to prioritize.
                </div>
              ) : (
                <ul className="space-y-2.5">
                  {fixFirst.map((item, idx) => (
                    <li key={item.id || idx}>
                      <Link
                        to={item.id ? `/findings/${item.id}` : `/scans/${latest.id}`}
                        className="flex items-start justify-between gap-3 p-3 rounded-lg border border-[var(--border)] hover:bg-[var(--surface-muted)] transition-colors"
                      >
                        <div className="min-w-0">
                          <div className="flex items-center gap-2 mb-1">
                            <SeverityBadge severity={item.severity} />
                            <span className="font-medium text-sm truncate">{item.title}</span>
                          </div>
                          <div className="text-xs font-mono text-[var(--muted)] truncate">
                            {item.file_path}:{item.start_line}
                          </div>
                        </div>
                        <ArrowRight className="w-4 h-4 shrink-0 text-[var(--muted)] mt-1" />
                      </Link>
                    </li>
                  ))}
                </ul>
              )}
            </div>

            <div className="cs-card p-6 flex flex-col">
              <h2 className="font-semibold text-base mb-3">Top Attack Categories</h2>
              {attackChart.length === 0 ? (
                <p className="text-sm text-[var(--muted)] my-auto">No attack categories recorded in this scan.</p>
              ) : (
                <div className="h-56 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={attackChart} layout="vertical" margin={{ left: 10, right: 16 }}>
                      <XAxis type="number" allowDecimals={false} tick={{ fontSize: 11 }} />
                      <YAxis type="category" dataKey="name" width={125} tick={{ fontSize: 11 }} />
                      <Tooltip />
                      <Bar dataKey="count" fill="#0f4c81" radius={[0, 6, 6, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              )}
            </div>
          </div>

          {/* Quality Metrics Cards */}
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            {[
              { label: "Lines of Code", val: String(latest.quality_metrics?.lines_of_code ?? 0), tip: "Non-empty lines parsed across supported source files." },
              { label: "Avg Complexity", val: String(latest.quality_metrics?.avg_cyclomatic_complexity ?? 1), tip: "Average cyclomatic branches per function (lower is easier to audit)." },
              { label: "Long Functions", val: String(latest.quality_metrics?.long_functions_over_50_lines ?? 0), tip: "Functions longer than 50 lines." },
              { label: "Duplicate Code", val: `${Math.round(Number(latest.quality_metrics?.duplicate_code_ratio ?? 0) * 100)}%`, tip: "Share of repeated 6-line blocks detected deterministically." },
            ].map((m) => (
              <div key={m.label} className="cs-card p-4">
                <div className="text-xs text-[var(--muted)]">
                  <TermTooltip term={m.label} customText={m.tip} />
                </div>
                <div className="text-xl font-bold mt-1">{m.val}</div>
              </div>
            ))}
          </div>
        </>
      )}

      {/* Recent Scans */}
      {data.recent_scans.length > 0 && (
        <div className="cs-card p-6">
          <div className="flex items-center justify-between mb-3">
            <h2 className="font-semibold text-base">Recent Scans</h2>
            <Link to="/history" className="text-xs font-semibold text-[var(--accent)] hover:underline">
              View all
            </Link>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="text-left text-xs uppercase text-[var(--muted)] border-b border-[var(--border)]">
                  <th className="py-2 pr-3">Project</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2 pr-3">Risk</th>
                  <th className="py-2 pr-3">Findings</th>
                  <th className="py-2"></th>
                </tr>
              </thead>
              <tbody>
                {data.recent_scans.slice(0, 5).map((s) => (
                  <tr key={s.id} className="border-b border-[var(--border)] last:border-0">
                    <td className="py-2.5 pr-3 font-medium">{s.project_name}</td>
                    <td className="py-2.5 pr-3"><ScanStatusBadge status={s.status} /></td>
                    <td className="py-2.5 pr-3">
                      {s.risk_score != null ? `${s.risk_score}/100 (${s.risk_grade || "—"})` : "—"}
                    </td>
                    <td className="py-2.5 pr-3">{s.summary?.total_findings ?? "—"}</td>
                    <td className="py-2.5 text-right">
                      <Link
                        to={s.status === "completed" || s.status === "partial" ? `/scans/${s.id}` : `/scans/${s.id}/progress`}
                        className="text-xs font-semibold text-[var(--accent)] hover:underline"
                      >
                        Open
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
