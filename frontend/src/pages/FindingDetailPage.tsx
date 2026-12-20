import React, { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import {
  ArrowLeft,
  ArrowRight,
  CheckCircle2,
  Copy,
  Download,
  Flag,
  Wrench,
} from "lucide-react";
import { ConfidenceBadge, SeverityBadge } from "../components/SeverityBadge";
import { TermTooltip } from "../components/TermTooltip";
import { useToast } from "../context/ToastContext";
import { ApiError, apiDownloadBlob, apiRequest } from "../lib/api";
import { desktopApplyFixWithBackup, isDesktopApp } from "../lib/desktop";
import type { FindingItem, RemediationProposal } from "../types";

type TabId = "overview" | "evidence" | "fix" | "references";

const TABS: Array<{ id: TabId; label: string }> = [
  { id: "overview", label: "Overview" },
  { id: "evidence", label: "Evidence" },
  { id: "fix", label: "Fix" },
  { id: "references", label: "References" },
];

export const FindingDetailPage: React.FC = () => {
  const { findingId } = useParams();
  const { showToast } = useToast();
  const [finding, setFinding] = useState<FindingItem | null>(null);
  const [proposal, setProposal] = useState<RemediationProposal | null>(null);
  const [activeTab, setActiveTab] = useState<TabId>("overview");
  const [viewMode, setViewMode] = useState<"beginner" | "technical">("beginner");
  const [confirmApproveOpen, setConfirmApproveOpen] = useState(false);
  const [fpOpen, setFpOpen] = useState(false);
  const [fpReason, setFpReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!findingId) return;
    apiRequest<FindingItem>(`/findings/${findingId}`)
      .then(setFinding)
      .catch((err) => setError(err instanceof ApiError ? err.message : "Failed to load finding."));
  }, [findingId]);

  const handleLoadProposal = async () => {
    if (!findingId) return;
    setBusy(true);
    setError(null);
    try {
      const data = await apiRequest<RemediationProposal>(`/findings/${findingId}/proposal`, { method: "POST" });
      setProposal(data);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not load remediation proposal.");
    } finally {
      setBusy(false);
    }
  };

  const handleApproveConfirmed = async () => {
    if (!finding || !proposal) return;
    setConfirmApproveOpen(false);
    setBusy(true);
    setError(null);
    try {
      const updated = await apiRequest<RemediationProposal>(`/findings/${finding.id}/approve`, {
        method: "POST",
        body: JSON.stringify({ confirm: true }),
      });
      setProposal(updated);

      if (isDesktopApp() && !proposal.manual_fix_required) {
        const folderPath = localStorage.getItem("cs_last_folder_path") || "";
        if (folderPath) {
          const res = await desktopApplyFixWithBackup(
            finding.file_path,
            proposal.original_code,
            proposal.proposed_code,
            folderPath
          );
          showToast(`Backup created (${res.backup_path}) and fix applied locally.`, "success");
          return;
        }
      }
      showToast("Approved! Backup created and patched copy generated.", "success");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Approval failed.");
    } finally {
      setBusy(false);
    }
  };

  const handleStatusUpdate = async (newStatus: "open" | "fixed" | "false_positive", reason = "") => {
    if (!finding) return;
    if (newStatus === "false_positive" && reason.trim().length < 3) {
      setError("Please enter a short reason (at least 3 characters) before marking as false positive.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const updated = await apiRequest<FindingItem>(`/findings/${finding.id}/status`, {
        method: "PATCH",
        body: JSON.stringify({ status: newStatus, reason: reason.trim() }),
      });
      setFinding(updated);
      setFpOpen(false);
      setFpReason("");
      showToast(`Finding marked as ${newStatus.replace("_", " ")}.`, "success");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Status update failed.");
    } finally {
      setBusy(false);
    }
  };

  const handleTabKeyDown = (e: React.KeyboardEvent, idx: number) => {
    if (e.key === "ArrowRight") {
      e.preventDefault();
      setActiveTab(TABS[(idx + 1) % TABS.length].id);
    } else if (e.key === "ArrowLeft") {
      e.preventDefault();
      setActiveTab(TABS[(idx - 1 + TABS.length) % TABS.length].id);
    }
  };

  const copyCode = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      showToast("Copied to clipboard.", "info");
    } catch {
      showToast("Copy blocked by browser.", "error");
    }
  };

  if (error && !finding) {
    return <div className="cs-card p-5 border-rose-300 text-rose-700 dark:text-rose-200 text-sm">{error}</div>;
  }
  if (!finding) return <div className="cs-card h-48 animate-pulse bg-[var(--surface-muted)]" />;

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-2">
          <Link to={`/scans/${finding.scan_id}`} className="inline-flex items-center gap-1 text-xs font-semibold text-[var(--accent)] hover:underline">
            <ArrowLeft className="w-3.5 h-3.5" /> Back to Scan Results
          </Link>
          <h1 className="text-2xl font-bold tracking-tight">{finding.title}</h1>
          <div className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={finding.severity} />
            <ConfidenceBadge confidence={finding.confidence} />
            <span className="font-mono text-xs text-[var(--muted)]">{finding.file_path}:{finding.start_line}</span>
            <span className="text-xs text-[var(--muted)]">&bull; Tools: {(finding.detecting_tools || [finding.tool]).join(", ")}</span>
          </div>
        </div>

        {/* Beginner / Technical toggle + status actions */}
        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex rounded-lg border border-[var(--border)] p-0.5 bg-[var(--surface-muted)]" role="group" aria-label="Explanation mode">
            {(["beginner", "technical"] as const).map((m) => (
              <button
                key={m}
                type="button"
                onClick={() => setViewMode(m)}
                className={`px-2.5 py-1 rounded-md text-xs font-semibold capitalize ${
                  viewMode === m ? "bg-[var(--surface)] shadow-sm text-[var(--text)]" : "text-[var(--muted)]"
                }`}
              >
                {m}
              </button>
            ))}
          </div>
          <button type="button" onClick={() => handleStatusUpdate("fixed")} className="cs-btn-secondary px-3 py-1.5 text-xs">
            Mark Fixed
          </button>
          <button type="button" onClick={() => setFpOpen(true)} className="cs-btn-secondary px-3 py-1.5 text-xs inline-flex items-center gap-1">
            <Flag className="w-3.5 h-3.5" /> False Positive
          </button>
        </div>
      </div>

      {error && (
        <div role="alert" className="p-3 rounded-lg bg-rose-50 dark:bg-rose-950/40 border border-rose-200 dark:border-rose-800 text-rose-800 dark:text-rose-200 text-sm">
          {error}
        </div>
      )}

      {finding.status === "false_positive" && (
        <div className="p-3 rounded-lg bg-slate-100 dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-sm">
          <strong>Suppressed as false positive:</strong> {finding.suppression_reason}
          <button type="button" onClick={() => handleStatusUpdate("open")} className="ml-3 text-xs font-semibold text-[var(--accent)] underline">
            Re-open
          </button>
        </div>
      )}

      {/* Keyboard-accessible Tablist */}
      <div className="flex border-b border-[var(--border)] gap-1 overflow-x-auto" role="tablist" aria-label="Finding details">
        {TABS.map((t, idx) => (
          <button
            key={t.id}
            role="tab"
            id={`tab-${t.id}`}
            aria-selected={activeTab === t.id}
            aria-controls={`panel-${t.id}`}
            tabIndex={activeTab === t.id ? 0 : -1}
            onKeyDown={(e) => handleTabKeyDown(e, idx)}
            onClick={() => {
              setActiveTab(t.id);
              if (t.id === "fix" && !proposal) handleLoadProposal();
            }}
            className={`px-4 py-2.5 text-sm font-semibold border-b-2 transition-colors whitespace-nowrap ${
              activeTab === t.id
                ? "border-[var(--accent)] text-[var(--accent)]"
                : "border-transparent text-[var(--muted)] hover:text-[var(--text)]"
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {/* Tab Panels */}
      <div className="cs-card p-6">
        {activeTab === "overview" && (
          <div role="tabpanel" id="panel-overview" aria-labelledby="tab-overview" className="space-y-4 text-sm">
            {finding.severity_reason && (
              <div className="p-3.5 rounded-lg bg-[var(--accent-soft)] border border-sky-200 dark:border-sky-800">
                <strong>Why this severity:</strong> {finding.severity_reason}
              </div>
            )}
            <p className="text-[var(--muted)]">
              <strong>Confidence basis (<TermTooltip term="Taint" />):</strong> {finding.confidence_reason}
            </p>
            {viewMode === "beginner" ? (
              <div className="p-4 rounded-xl bg-[var(--surface-muted)] border border-[var(--border)] space-y-2">
                <h3 className="font-semibold text-base">In plain English</h3>
                <p>{finding.beginner_explanation || finding.why_it_exists}</p>
                <h4 className="font-semibold pt-2">How to fix it</h4>
                <p>{finding.how_to_prevent}</p>
              </div>
            ) : (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
                <div className="space-y-3">
                  <div><h3 className="font-semibold">Why it exists</h3><p className="text-[var(--muted)]">{finding.why_it_exists}</p></div>
                  <div><h3 className="font-semibold">How an attacker could abuse it</h3><p className="text-[var(--muted)]">{finding.how_to_abuse}</p></div>
                  <div><h3 className="font-semibold">Possible damage</h3><p className="text-[var(--muted)]">{finding.possible_damage}</p></div>
                </div>
                <div className="space-y-3">
                  <div><h3 className="font-semibold">Specific fix steps</h3><p className="text-[var(--muted)]">{finding.how_to_prevent}</p></div>
                  <div><h3 className="font-semibold">Secure coding approach</h3><p className="text-[var(--muted)]">{finding.secure_coding_approach}</p></div>
                </div>
              </div>
            )}
            {finding.related_notes && finding.related_notes.length > 0 && (
              <div className="p-3.5 rounded-lg bg-amber-50 dark:bg-amber-950/30 border border-amber-200 dark:border-amber-800 space-y-1">
                <div className="font-semibold text-xs uppercase text-amber-800 dark:text-amber-300">Related Notes</div>
                {finding.related_notes.map((rn, i) => (
                  <div key={i} className="text-xs">
                    <strong>{rn.title}</strong> ({rn.severity}): {rn.note}
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {activeTab === "evidence" && (
          <div role="tabpanel" id="panel-evidence" aria-labelledby="tab-evidence" className="space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="font-semibold text-sm">
                Code Evidence {finding.is_secret && "(Secret redacted — first 4 chars only)"}
              </h3>
              <button
                type="button"
                onClick={() => copyCode(finding.evidence_context || finding.evidence)}
                className="cs-btn-secondary px-2.5 py-1 text-xs inline-flex items-center gap-1"
              >
                <Copy className="w-3.5 h-3.5" /> Copy
              </button>
            </div>
            <pre className="p-4 rounded-xl bg-slate-950 text-slate-100 text-xs overflow-x-auto leading-relaxed border border-slate-800">
              {finding.evidence_context || finding.evidence}
            </pre>

            {finding.dataflow_trace && finding.dataflow_trace.length > 0 && (
              <div className="space-y-2.5 pt-2">
                <h3 className="font-semibold text-sm">Data-Flow Trace (Source → Sink)</h3>
                <ol className="space-y-2">
                  {finding.dataflow_trace.map((step, i) => (
                    <li key={i} className="flex items-start gap-2.5 p-2.5 rounded-lg bg-[var(--surface-muted)] border border-[var(--border)] text-xs">
                      <span className="px-2 py-0.5 rounded-full font-semibold uppercase bg-[var(--accent-soft)] text-[var(--accent)]">
                        {step.role}
                      </span>
                      <div className="min-w-0">
                        <div className="font-mono text-[var(--muted)]">{step.file_path}:{step.line}</div>
                        <pre className="font-mono mt-0.5 whitespace-pre-wrap">{step.content}</pre>
                      </div>
                      {i < finding.dataflow_trace!.length - 1 && <ArrowRight className="w-3.5 h-3.5 ml-auto mt-1 text-[var(--muted)]" />}
                    </li>
                  ))}
                </ol>
              </div>
            )}
          </div>
        )}

        {activeTab === "fix" && (
          <div role="tabpanel" id="panel-fix" aria-labelledby="tab-fix" className="space-y-4">
            {!proposal ? (
              <button type="button" onClick={handleLoadProposal} disabled={busy} className="cs-btn-primary px-4 py-2 text-sm inline-flex items-center gap-2">
                <Wrench className="w-4 h-4" /> {busy ? "Loading..." : "Show Proposed Fix"}
              </button>
            ) : (
              <>
                <div className="p-3.5 rounded-lg bg-[var(--surface-muted)] border border-[var(--border)] text-sm space-y-1">
                  <div>
                    <strong>Template:</strong> <code>{proposal.template_id}</code> &bull;{" "}
                    <strong>Strategy:</strong> {proposal.manual_fix_required ? "Guidance only (manual fix required)" : "Deterministic safe transform"}
                  </div>
                  <p className="text-[var(--muted)] text-xs">{proposal.explanation}</p>
                  <div className="text-xs">
                    <strong>Syntax check:</strong> {proposal.validation_status.toUpperCase()} — {proposal.validation_details}
                  </div>
                </div>

                <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
                  <div>
                    <div className="text-xs font-semibold text-rose-700 dark:text-rose-300 mb-1">Original Code</div>
                    <pre className="p-3.5 rounded-xl bg-rose-50 dark:bg-rose-950/30 border border-rose-200 dark:border-rose-800 text-xs overflow-x-auto whitespace-pre-wrap">
                      {proposal.original_code}
                    </pre>
                  </div>
                  <div>
                    <div className="text-xs font-semibold text-emerald-700 dark:text-emerald-300 mb-1">Proposed Safer Code</div>
                    <pre className="p-3.5 rounded-xl bg-emerald-50 dark:bg-emerald-950/30 border border-emerald-200 dark:border-emerald-800 text-xs overflow-x-auto whitespace-pre-wrap">
                      {proposal.proposed_code}
                    </pre>
                  </div>
                </div>

                <div className="flex flex-wrap gap-2.5">
                  <button
                    type="button"
                    disabled={busy || proposal.status === "approved"}
                    onClick={() => setConfirmApproveOpen(true)}
                    className="cs-btn-primary px-4 py-2 text-sm disabled:opacity-50 inline-flex items-center gap-1.5"
                  >
                    <CheckCircle2 className="w-4 h-4" />
                    {proposal.status === "approved" ? "Approved (Backup Created)" : "Approve Fix"}
                  </button>
                  {proposal.has_patched_copy && (
                    <button
                      type="button"
                      onClick={() => apiDownloadBlob(`/findings/${finding.id}/patch`, `codeshield-${finding.id}.patch`)}
                      className="cs-btn-secondary px-4 py-2 text-sm inline-flex items-center gap-1.5"
                    >
                      <Download className="w-4 h-4" /> Download Patch
                    </button>
                  )}
                </div>
              </>
            )}

            {finding.language_remediation ? (
              <div className="pt-3 border-t border-[var(--border)] space-y-3 text-xs">
                <h4 className="font-semibold uppercase text-[var(--muted)]">
                  Language-Specific Fix Guidance ({finding.language_remediation.language})
                </h4>
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
                  {finding.language_remediation.vulnerable_example && (
                    <div>
                      <div className="font-semibold text-rose-700 dark:text-rose-300 mb-1">Vulnerable pattern</div>
                      <pre className="p-3 rounded-lg bg-rose-50 dark:bg-rose-950/30 border border-rose-200 dark:border-rose-800 overflow-x-auto">{finding.language_remediation.vulnerable_example}</pre>
                    </div>
                  )}
                  {finding.language_remediation.secure_example && (
                    <div>
                      <div className="font-semibold text-emerald-700 dark:text-emerald-300 mb-1">Secure pattern</div>
                      <pre className="p-3 rounded-lg bg-emerald-50 dark:bg-emerald-950/30 border border-emerald-200 dark:border-emerald-800 overflow-x-auto">{finding.language_remediation.secure_example}</pre>
                    </div>
                  )}
                </div>
                {finding.language_remediation.why_safe && <p><strong>Why it is safe:</strong> {finding.language_remediation.why_safe}</p>}
                {finding.language_remediation.common_mistakes && <p><strong>Common mistakes to avoid:</strong> {finding.language_remediation.common_mistakes}</p>}
                {finding.language_remediation.how_to_verify && <p><strong>How to verify:</strong> {finding.language_remediation.how_to_verify}</p>}
              </div>
            ) : (
              finding.code_examples && Object.keys(finding.code_examples).length > 0 && (
                <div className="pt-3 border-t border-[var(--border)] space-y-2">
                  <h4 className="font-semibold text-xs uppercase text-[var(--muted)]">Secure Coding Examples</h4>
                  {Object.entries(finding.code_examples).map(([lang, code]) => (
                    <div key={lang}>
                      <div className="text-xs font-medium capitalize text-[var(--muted)] mb-1">{lang}</div>
                      <pre className="p-3 rounded-lg bg-slate-950 text-slate-100 text-xs overflow-x-auto">{code}</pre>
                    </div>
                  ))}
                </div>
              )
            )}
          </div>
        )}

        {activeTab === "references" && (
          <div role="tabpanel" id="panel-references" aria-labelledby="tab-references" className="space-y-4 text-sm">
            <div>
              <h3 className="font-semibold mb-1"><TermTooltip term="CWE" /></h3>
              <p className="text-[var(--muted)]">{finding.cwe_ids.join(", ") || "None reported"}</p>
            </div>
            <div>
              <h3 className="font-semibold mb-1"><TermTooltip term="OWASP" /> Top 10:2021</h3>
              {finding.mapping_provenance && finding.mapping_provenance.length > 0 ? (
                <ul className="space-y-1.5 text-xs">
                  {finding.mapping_provenance.map((pr, idx) => (
                    <li key={idx} className="p-2.5 rounded-lg bg-[var(--surface-muted)] border border-[var(--border)]">
                      <strong>{pr.owasp}</strong>{" "}
                      <span className="ml-1 px-1.5 py-0.5 rounded bg-[var(--accent-soft)] text-[var(--accent)] font-semibold">
                        {pr.provenance_label}
                      </span>
                      <div className="text-[var(--muted)] mt-0.5">{pr.cwe_id}: {pr.rationale}</div>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="text-[var(--muted)]">{finding.owasp_categories.join(", ") || `Unmapped — ${finding.mapping_note}`}</p>
              )}
            </div>
            {finding.dependency_meta && (
              <div className="p-3.5 rounded-lg bg-[var(--surface-muted)] border border-[var(--border)] text-xs space-y-1">
                <div className="font-semibold">
                  Package Advisories: {finding.dependency_meta.package_name}=={finding.dependency_meta.package_version} ({finding.dependency_meta.is_direct ? "direct" : "transitive"})
                </div>
                <div><strong>All IDs:</strong> {finding.dependency_meta.all_advisory_ids.join(", ")}</div>
                <div><strong>Upgrade:</strong> {finding.dependency_meta.upgrade_recommendation || finding.dependency_meta.combined_fixed_version || "Check individual advisories"}</div>
                {finding.dependency_meta.nvd_status && <div><strong>NVD Status:</strong> {finding.dependency_meta.nvd_status}</div>}
                <div className="text-[var(--muted)]">{finding.dependency_meta.reachability_note}</div>
              </div>
            )}
            {finding.cve_ids.length > 0 && (
              <div>
                <h3 className="font-semibold mb-1">CVE / <TermTooltip term="CVSS" /></h3>
                <p className="text-[var(--muted)]">
                  {finding.cve_ids.join(", ")}
                  {finding.cvss_score != null ? ` — Score ${finding.cvss_score}` : ""}
                  {finding.cvss_vector ? ` (${finding.cvss_vector})` : ""}
                </p>
              </div>
            )}
            <div>
              <h3 className="font-semibold mb-1"><TermTooltip term="MITRE ATT&CK" /></h3>
              {finding.attack_techniques.length > 0 ? (
                <ul className="space-y-2">
                  {finding.attack_techniques.map((t) => (
                    <li key={t.id} className="p-3 rounded-lg bg-[var(--surface-muted)] border border-[var(--border)] text-xs">
                      <strong>{t.id} — {t.name}</strong>
                      {t.tactic && <span className="ml-2 text-[var(--muted)]">({t.tactic})</span>}
                      <div className="text-[var(--muted)] mt-0.5">{t.reason}</div>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="text-[var(--muted)] text-xs">Unmapped — {finding.mapping_note}</p>
              )}
            </div>
          </div>
        )}
      </div>

      {/* Approve Confirmation Dialog */}
      {confirmApproveOpen && (
        <div role="dialog" aria-modal="true" aria-labelledby="approve-title" className="fixed inset-0 z-50 bg-black/50 flex items-center justify-center p-4">
          <div className="cs-card p-6 max-w-md w-full space-y-4">
            <h2 id="approve-title" className="text-lg font-bold">Confirm Fix Approval</h2>
            <p className="text-sm text-[var(--muted)]">
              CodeShield will create an automatic backup first, generate the patched copy, validate syntax (without executing your project&apos;s code), and let you re-scan to confirm the rule no longer triggers.
            </p>
            <div className="flex justify-end gap-2">
              <button type="button" onClick={() => setConfirmApproveOpen(false)} className="cs-btn-secondary px-3.5 py-2 text-sm">
                Cancel
              </button>
              <button type="button" onClick={handleApproveConfirmed} className="cs-btn-primary px-4 py-2 text-sm">
                Confirm &amp; Backup
              </button>
            </div>
          </div>
        </div>
      )}

      {/* False Positive Dialog (Reason required!) */}
      {fpOpen && (
        <div role="dialog" aria-modal="true" aria-labelledby="fp-title" className="fixed inset-0 z-50 bg-black/50 flex items-center justify-center p-4">
          <div className="cs-card p-6 max-w-md w-full space-y-4">
            <h2 id="fp-title" className="text-lg font-bold">Mark as False Positive</h2>
            <p className="text-sm text-[var(--muted)]">
              This suppresses the finding in future scans of this project while keeping it visible under &ldquo;Suppressed by user&rdquo; in reports.
            </p>
            <div>
              <label htmlFor="fp-reason" className="block text-sm font-medium mb-1">Reason (required)</label>
              <textarea
                id="fp-reason"
                value={fpReason}
                onChange={(e) => setFpReason(e.target.value)}
                rows={3}
                placeholder="Explain why this finding is safe or not applicable..."
                className="cs-input w-full p-2.5 text-sm"
              />
            </div>
            <div className="flex justify-end gap-2">
              <button type="button" onClick={() => { setFpOpen(false); setFpReason(""); }} className="cs-btn-secondary px-3.5 py-2 text-sm">
                Cancel
              </button>
              <button
                type="button"
                disabled={fpReason.trim().length < 3 || busy}
                onClick={() => handleStatusUpdate("false_positive", fpReason)}
                className="cs-btn-primary px-4 py-2 text-sm disabled:opacity-50"
              >
                Suppress Finding
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
