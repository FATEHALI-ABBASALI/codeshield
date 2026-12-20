import React, { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import {
  AlertTriangle,
  ArrowRight,
  Download,
  RefreshCw,
  Search,
  ShieldAlert,
} from "lucide-react";
import { ConfidenceBadge, ScanStatusBadge, SeverityBadge } from "../components/SeverityBadge";
import { ApiError, apiDownloadBlob, apiRequest } from "../lib/api";
import type { FindingItem, ScanItem } from "../types";

export const ScanResultPage: React.FC = () => {
  const { scanId } = useParams();
  const navigate = useNavigate();
  const [scan, setScan] = useState<ScanItem | null>(null);
  const [findings, setFindings] = useState<FindingItem[]>([]);
  const [severity, setSeverity] = useState("");
  const [confidence, setConfidence] = useState("");
  const [tool, setTool] = useState("");
  const [statusFilter, setStatusFilter] = useState("open");
  const [search, setSearch] = useState("");
  const [sortBy, setSortBy] = useState<"severity" | "file" | "line">("severity");
  const [groupBy, setGroupBy] = useState<"none" | "severity" | "file" | "category">("none");
  const [visibleLimit, setVisibleLimit] = useState(40);
  const [rescanFile, setRescanFile] = useState<File | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    if (!scanId) return;
    try {
      const scanData = await apiRequest<ScanItem>(`/scans/${scanId}`);
      setScan(scanData);
      const params = new URLSearchParams();
      if (severity) params.set("severity", severity);
      if (confidence) params.set("confidence", confidence);
      if (tool) params.set("tool", tool);
      if (statusFilter && statusFilter !== "all") params.set("status", statusFilter);
      if (search.trim()) params.set("search", search.trim());
      const q = params.toString() ? `?${params.toString()}` : "";
      const fData = await apiRequest<{ items: FindingItem[] }>(`/scans/${scanId}/findings${q}`);
      setFindings(fData.items);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load scan results.");
    }
  }, [scanId, severity, confidence, tool, statusFilter, search]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const sortedFindings = useMemo(() => {
    const rank: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
    const copy = [...findings];
    if (sortBy === "file") {
      copy.sort((a, b) => a.file_path.localeCompare(b.file_path) || a.start_line - b.start_line);
    } else if (sortBy === "line") {
      copy.sort((a, b) => a.start_line - b.start_line);
    } else {
      copy.sort((a, b) => (rank[b.severity] || 0) - (rank[a.severity] || 0) || a.file_path.localeCompare(b.file_path));
    }
    return copy;
  }, [findings, sortBy]);

  const grouped = useMemo(() => {
    const slice = sortedFindings.slice(0, visibleLimit);
    if (groupBy === "none") return [["All findings", slice]] as Array<[string, FindingItem[]]>;
    const map = new Map<string, FindingItem[]>();
    for (const f of slice) {
      const key =
        groupBy === "severity" ? f.severity.toUpperCase() :
        groupBy === "file" ? f.file_path :
        f.attack_type;
      const list = map.get(key) || [];
      list.push(f);
      map.set(key, list);
    }
    return Array.from(map.entries());
  }, [sortedFindings, groupBy, visibleLimit]);

  const handleRescan = async () => {
    if (!scanId || !rescanFile) return;
    try {
      const form = new FormData();
      form.append("file", rescanFile);
      const newScan = await apiRequest<ScanItem>(`/scans/${scanId}/rescan`, { method: "POST", body: form });
      navigate(`/scans/${newScan.id}/progress`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Re-scan upload failed.");
    }
  };

  if (error) {
    return (
      <div className="cs-card p-5 border-rose-300 text-rose-700 dark:text-rose-200 text-sm">
        {error}
      </div>
    );
  }
  if (!scan) {
    return <div className="cs-card h-40 animate-pulse bg-[var(--surface-muted)]" />;
  }

  const sev = scan.summary?.by_severity || {};

  return (
    <div className="space-y-5">
      {/* Summary Header */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5 flex-wrap">
            <h1 className="text-2xl font-bold tracking-tight">{scan.project_name}</h1>
            <ScanStatusBadge status={scan.status} />
          </div>
          <p className="text-sm text-[var(--muted)] mt-0.5">
            Rule pack v{scan.rule_pack_version} &bull; Languages: {(scan.languages_detected || []).join(", ") || "None"}
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            className="cs-btn-secondary px-3 py-1.5 text-sm inline-flex items-center gap-1.5"
            onClick={() => apiDownloadBlob(`/scans/${scan.id}/report?format=pdf`, `codeshield-${scan.id}.pdf`)}
          >
            <Download className="w-4 h-4" /> PDF Report
          </button>
          <button
            type="button"
            className="cs-btn-secondary px-3 py-1.5 text-sm inline-flex items-center gap-1.5"
            onClick={() => apiDownloadBlob(`/scans/${scan.id}/report?format=json`, `codeshield-${scan.id}.json`)}
          >
            <Download className="w-4 h-4" /> JSON
          </button>
        </div>
      </div>

      {/* Prominent Partial Scan Banner */}
      {scan.status === "partial" && (
        <div role="alert" className="p-4 rounded-xl border border-amber-300 dark:border-amber-700 bg-amber-50 dark:bg-amber-950/30 flex items-start gap-3">
          <AlertTriangle className="w-5 h-5 text-amber-600 shrink-0 mt-0.5" />
          <div className="text-sm">
            <div className="font-semibold text-amber-900 dark:text-amber-200">Partial Scan — Missing Tool Coverage</div>
            <p className="text-amber-800 dark:text-amber-300 mt-0.5">
              {scan.partial_reason || "One or more required tools did not complete, so some vulnerability classes may be missing."}
            </p>
          </div>
        </div>
      )}

      {/* Re-scan comparison banner */}
      {scan.rescan_comparison && (
        <div className="p-4 rounded-xl border border-sky-300 dark:border-sky-800 bg-sky-50 dark:bg-sky-950/30 text-sm space-y-1">
          <div className="font-semibold">
            Re-scan Comparison: {scan.rescan_comparison.no_longer_detected_count} no longer detected &bull;{" "}
            {scan.rescan_comparison.still_present_count} still present &bull;{" "}
            {scan.rescan_comparison.new_findings_count} new
          </div>
          <p className="text-xs text-[var(--muted)]">{scan.rescan_comparison.disclaimer}</p>
        </div>
      )}

      {/* KPI Cards */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3.5">
        <div className="cs-card p-4">
          <div className="text-xs uppercase text-[var(--muted)]">Risk Score (lower better)</div>
          <div className="text-2xl font-bold mt-1">
            {scan.risk_score ?? 0}<span className="text-sm font-normal text-[var(--muted)]">/100</span>
          </div>
          <div className="text-xs font-semibold text-[var(--accent)]">
            {scan.risk_level || "Minimal"} &bull; Grade {scan.risk_grade || "A"}
          </div>
        </div>
        <div className="cs-card p-4">
          <div className="text-xs uppercase text-[var(--muted)]">Quality Score (higher better)</div>
          <div className="text-2xl font-bold mt-1">
            {scan.quality_score ?? 0}<span className="text-sm font-normal text-[var(--muted)]">/100</span>
          </div>
          <div className="text-xs text-[var(--muted)]">Non-security maintainability</div>
        </div>
        <div className="cs-card p-4">
          <div className="text-xs uppercase text-[var(--muted)]">Critical / High</div>
          <div className="text-2xl font-bold mt-1">{(sev.critical ?? 0) + (sev.high ?? 0)}</div>
          <div className="text-xs text-[var(--muted)]">{sev.critical ?? 0} Crit &bull; {sev.high ?? 0} High</div>
        </div>
        <div className="cs-card p-4">
          <div className="text-xs uppercase text-[var(--muted)]">Active Findings</div>
          <div className="text-2xl font-bold mt-1">{scan.summary?.total_findings ?? 0}</div>
          <div className="text-xs text-[var(--muted)]">{scan.summary?.suppressed_count ?? 0} suppressed</div>
        </div>
      </div>

      {/* Quality Score Breakdown */}
      {scan.score_breakdown?.quality_penalties && (
        <div className="cs-card p-4 flex flex-wrap items-center gap-2 text-xs">
          <span className="font-semibold uppercase text-[var(--muted)] mr-1">Quality penalties:</span>
          {Object.entries(scan.score_breakdown.quality_penalties).map(([k, v]) => (
            <span key={k} className="px-2 py-0.5 rounded-full bg-[var(--surface-muted)] border border-[var(--border)]">
              {k.replace(/_/g, " ").replace(" penalty", "")}: {v > 0 ? `-${v}` : "0"}
            </span>
          ))}
        </div>
      )}

      {/* Tool Status Transparency Chips (with raw -> final counts) */}
      {scan.tool_statuses && scan.tool_statuses.length > 0 && (
        <div className="cs-card p-4 flex flex-wrap items-center gap-2">
          <span className="text-xs font-semibold uppercase text-[var(--muted)] mr-1">Tools run:</span>
          {scan.tool_statuses.map((ts) => (
            <span
              key={ts.tool}
              title={ts.reason}
              className={`px-2.5 py-0.5 rounded-full text-xs font-semibold border ${
                ts.status === "ran"
                  ? "border-emerald-300 bg-emerald-50 text-emerald-800 dark:bg-emerald-950/50 dark:text-emerald-200 dark:border-emerald-800"
                  : ts.status === "skipped"
                  ? "border-slate-300 bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-300 dark:border-slate-700"
                  : "border-rose-300 bg-rose-50 text-rose-800 dark:bg-rose-950/50 dark:text-rose-200 dark:border-rose-800"
              }`}
            >
              {ts.tool}: {ts.status} ({ts.raw_count ?? ts.findings_count} raw, {ts.final_count ?? ts.findings_count} final)
            </span>
          ))}
        </div>
      )}

      {/* Checked, validation found */}
      {scan.checked_validations && scan.checked_validations.length > 0 && (
        <details className="cs-card p-4 text-xs">
          <summary className="font-semibold cursor-pointer text-emerald-700 dark:text-emerald-300">
            Checked, validation found ({scan.checked_validations.length}) — click to view suppressed guarded paths
          </summary>
          <ul className="mt-2 space-y-1 text-[var(--muted)]">
            {scan.checked_validations.map((cv, i) => (
              <li key={i}>
                <span className="font-mono">{cv.file_path}:{cv.line}</span>{" "}
                {cv.guard_line != null && <span className="text-[var(--text)]">(guard L{cv.guard_line})</span>}{" "}
                ({cv.cwe_ids.join(", ")}) — {cv.reason}
                {cv.guard_code && <code className="ml-1.5 px-1 rounded bg-[var(--surface-muted)]">{cv.guard_code}</code>}
              </li>
            ))}
          </ul>
        </details>
      )}

      {/* Filter Bar & Controls */}
      <div className="cs-card p-4 space-y-3">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs font-semibold text-[var(--muted)] mr-1">Severity:</span>
          {["", "critical", "high", "medium", "low", "info"].map((s) => (
            <button
              key={s || "all"}
              type="button"
              onClick={() => setSeverity(s)}
              className={`px-2.5 py-1 rounded-full text-xs font-semibold border transition-colors ${
                severity === s
                  ? "bg-[var(--accent)] text-white dark:text-slate-950 border-transparent"
                  : "border-[var(--border)] hover:bg-[var(--surface-muted)]"
              }`}
            >
              {s ? s.charAt(0).toUpperCase() + s.slice(1) : "All"}
            </button>
          ))}
        </div>

        <div className="flex flex-wrap gap-2.5 items-center">
          <div className="relative flex-1 min-w-[200px]">
            <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-[var(--muted)]" />
            <input
              type="text"
              placeholder="Search title, file, rule..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="cs-input w-full pl-9 pr-3 py-1.5 text-sm"
            />
          </div>
          <select aria-label="Filter by confidence" value={confidence} onChange={(e) => setConfidence(e.target.value)} className="cs-input px-2.5 py-1.5 text-sm">
            <option value="">All confidence</option>
            <option value="confirmed">Confirmed</option>
            <option value="likely">Likely</option>
            <option value="possible">Possible</option>
          </select>
          <select aria-label="Filter by tool" value={tool} onChange={(e) => setTool(e.target.value)} className="cs-input px-2.5 py-1.5 text-sm">
            <option value="">All tools</option>
            <option value="semgrep">Semgrep</option>
            <option value="bandit">Bandit</option>
            <option value="gitleaks">Gitleaks</option>
            <option value="eslint-security">ESLint</option>
          </select>
          <select aria-label="Filter by status" value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)} className="cs-input px-2.5 py-1.5 text-sm">
            <option value="open">Open</option>
            <option value="fixed">Fixed</option>
            <option value="false_positive">False positive</option>
            <option value="all">All statuses</option>
          </select>
          <button
            type="button"
            onClick={() => setStatusFilter((cur) => (cur === "all" ? "open" : "all"))}
            className="cs-btn-secondary px-2.5 py-1.5 text-xs"
          >
            {statusFilter === "all" ? "Hide suppressed" : "Show suppressed findings"}
          </button>
          <select aria-label="Sort findings" value={sortBy} onChange={(e) => setSortBy(e.target.value as "severity" | "file" | "line")} className="cs-input px-2.5 py-1.5 text-sm">
            <option value="severity">Sort: Severity</option>
            <option value="file">Sort: File</option>
            <option value="line">Sort: Line</option>
          </select>
          <select aria-label="Group findings" value={groupBy} onChange={(e) => setGroupBy(e.target.value as "none" | "severity" | "file" | "category")} className="cs-input px-2.5 py-1.5 text-sm">
            <option value="none">Group: None</option>
            <option value="severity">Group: Severity</option>
            <option value="file">Group: File</option>
            <option value="category">Group: Category</option>
          </select>
        </div>
      </div>

      {/* Findings Card List (progressive virtualization for large scans) */}
      {sortedFindings.length === 0 ? (
        <div className="cs-card p-8 text-center space-y-2">
          <ShieldAlert className="w-8 h-8 mx-auto text-[var(--muted)]" />
          <div className="font-semibold">No findings match your filters</div>
          <p className="text-sm text-[var(--muted)]">Try clearing filters or switching status to &ldquo;All statuses&rdquo;.</p>
        </div>
      ) : (
        <div className="space-y-4">
          {grouped.map(([groupName, items]) => (
            <section key={groupName} className="space-y-2.5">
              {groupBy !== "none" && (
                <h2 className="text-xs font-bold uppercase tracking-wider text-[var(--muted)] px-1">
                  {groupName} ({items.length})
                </h2>
              )}
              {items.map((f) => (
                <Link
                  key={f.id}
                  to={`/findings/${f.id}`}
                  className="cs-card p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3 hover:border-[var(--accent)] transition-colors block"
                >
                  <div className="space-y-1.5 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge severity={f.severity} />
                      <ConfidenceBadge confidence={f.confidence} />
                      {f.status === "false_positive" && (
                        <span className="px-2 py-0.5 rounded-full text-xs font-semibold bg-slate-200 text-slate-700 dark:bg-slate-700 dark:text-slate-200">
                          Suppressed
                        </span>
                      )}
                      {f.dataflow_trace && f.dataflow_trace.length > 0 && (
                        <span className="px-2 py-0.5 rounded-full text-[11px] font-medium bg-indigo-100 text-indigo-800 dark:bg-indigo-950/60 dark:text-indigo-200">
                          Taint proof
                        </span>
                      )}
                    </div>
                    <div className="font-semibold text-base">{f.title}</div>
                    <div className="text-xs text-[var(--muted)] flex flex-wrap gap-x-3 gap-y-1">
                      <span className="font-mono">{f.file_path}:{f.start_line}</span>
                      <span>Tools: {(f.detecting_tools || [f.tool]).join(", ")}</span>
                      {f.cwe_ids.length > 0 && <span>{f.cwe_ids.join(", ")}</span>}
                    </div>
                    {f.related_notes && f.related_notes.length > 0 && (
                      <div className="text-xs text-amber-700 dark:text-amber-300">
                        + Related note: {f.related_notes.map((n) => n.title).join(", ")}
                      </div>
                    )}
                  </div>
                  <ArrowRight className="w-4 h-4 shrink-0 text-[var(--muted)]" />
                </Link>
              ))}
            </section>
          ))}
          {sortedFindings.length > visibleLimit && (
            <button
              type="button"
              onClick={() => setVisibleLimit((n) => n + 40)}
              className="cs-btn-secondary w-full py-2 text-sm"
            >
              Show more ({sortedFindings.length - visibleLimit} remaining)
            </button>
          )}
        </div>
      )}

      {/* Dependencies & CVEs */}
      <div className="cs-card p-5 space-y-2">
        <h3 className="font-semibold text-base">Dependencies &amp; CVE Intelligence (OSV / NVD)</h3>
        {!scan.dependencies || scan.dependencies.length === 0 ? (
          <p className="text-sm text-[var(--muted)]">
            {scan.summary?.dependencies_status_message || "No dependency manifest found, CVE check was not performed."}
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="text-left text-xs uppercase text-[var(--muted)] border-b border-[var(--border)]">
                  <th className="py-2 pr-3">Location</th>
                  <th className="py-2 pr-3">Package</th>
                  <th className="py-2 pr-3">Ecosystem</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2">Advisory</th>
                </tr>
              </thead>
              <tbody>
                {scan.dependencies.map((d, idx) => (
                  <tr key={d.id || idx} className="border-b border-[var(--border)] last:border-0">
                    <td className="py-2 pr-3 font-mono text-xs text-[var(--muted)]">{d.manifest_file}:{d.line_number ?? 1}</td>
                    <td className="py-2 pr-3 font-mono text-xs">
                      {d.package_name}{d.package_version ? `==${d.package_version}` : ""}
                      {d.is_direct === false && <span className="ml-1 text-[10px] text-[var(--muted)]">(transitive)</span>}
                    </td>
                    <td className="py-2 pr-3 text-xs">{d.ecosystem}</td>
                    <td className="py-2 pr-3 text-xs">
                      {d.intel_status === "unavailable"
                        ? "intelligence unavailable"
                        : d.intel_status === "unpinned"
                        ? `unresolved (${d.unresolved_reason || "unpinned_range"})`
                        : d.vulnerabilities.length > 0
                        ? `${d.vulnerabilities.length} advisory`
                        : "clean"}
                    </td>
                    <td className="py-2 text-xs">
                      {d.vulnerabilities.map((v, i) => (
                        <div key={i}>
                          <strong>{v.cve_ids.join(", ") || v.osv_id}</strong>
                          {v.cvss_score != null ? ` (CVSS ${v.cvss_score})` : ""}
                          {v.fixed_version ? ` — upgrade to ${v.fixed_version}` : ""}
                        </div>
                      ))}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Unsupported, Manual Verification & Re-scan */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="cs-card p-5 space-y-2">
          <h3 className="font-semibold text-base">Unsupported &amp; Needs Manual Verification</h3>
          <p className="text-xs text-[var(--muted)]">
            <strong>Skipped unsupported languages:</strong>{" "}
            {scan.unsupported_languages.length > 0 ? scan.unsupported_languages.join(", ") : "None"}
          </p>
          {scan.not_checked_classes && Object.keys(scan.not_checked_classes).length > 0 && (
            <div className="text-xs text-[var(--muted)] space-y-1 pt-1">
              {Object.entries(scan.not_checked_classes).map(([lang, classes]) => (
                <div key={lang}>
                  <strong className="capitalize">Not checked for {lang}:</strong> {classes.join(", ")}
                </div>
              ))}
            </div>
          )}
          <ul className="list-disc pl-5 text-xs text-[var(--muted)] space-y-1">
            {(scan.summary?.needs_manual_verification || []).map((item, i) => (
              <li key={i}>{item}</li>
            ))}
          </ul>
        </div>
        <div className="cs-card p-5 space-y-3">
          <h3 className="font-semibold text-base inline-flex items-center gap-1.5">
            <RefreshCw className="w-4 h-4" /> Re-scan Updated Project
          </h3>
          <p className="text-xs text-[var(--muted)]">
            Upload a modified ZIP to compare resolved (&ldquo;no longer detected&rdquo;), still open, and new findings.
          </p>
          <div className="flex flex-wrap items-center gap-2">
            <input
              type="file"
              accept=".zip,application/zip"
              onChange={(e) => setRescanFile(e.target.files?.[0] || null)}
              className="text-xs"
            />
            <button type="button" disabled={!rescanFile} onClick={handleRescan} className="cs-btn-primary px-3.5 py-1.5 text-xs disabled:opacity-50">
              Re-scan
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
