"""Enhanced JSON and PDF report generators (v4.0.0 parity across PDF, UI, and JSON).

Includes: executive summary with score direction labels, Fix These First, tool status table with
raw->final counts, quality score breakdown, Checked-validation-found count & list, Not-checked
classes per language, data-flow trace, mapping provenance labels, language-specific remediation,
related-findings links, per-package CVE details & unresolved dependencies, suppressed findings,
needs manual verification, and limitations/disclaimer.
"""

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

DISCLAIMER_TEXT = (
    "CodeShield performs 100% deterministic, AI-free static analysis and dependency advisory lookups. "
    "No static scan can prove an application is completely secure or unhackable, nor guarantee that a "
    "vulnerability is fully eliminated. Race conditions, business logic flaws, and complex authorization "
    "issues require manual security review and dynamic testing."
)


def build_report_payload(
    scan: dict[str, Any],
    project_name: str,
    findings: list[dict[str, Any]],
    dependencies: list[dict[str, Any]],
) -> dict[str, Any]:
    active = [f for f in findings if f.get("status", "open") != "false_positive"]
    suppressed = [f for f in findings if f.get("status") == "false_positive"]
    summary = scan.get("summary") or {}
    deps_msg = summary.get("dependencies_status_message") or (
        "No dependency manifest found, CVE check was not performed."
        if not dependencies
        else f"Checked {len(dependencies)} dependencies."
    )

    return {
        "report_generated_at": datetime.now(timezone.utc).isoformat(),
        "generator": "CodeShield Deterministic Security Platform (AI-Free)",
        "project_name": project_name,
        "scan_id": scan["id"],
        "scan_date": scan.get("completed_at") or scan.get("created_at"),
        "scan_status": scan["status"],
        "partial_reason": scan.get("partial_reason"),
        "executive_summary": {
            "risk_score": scan.get("risk_score"),
            "risk_direction": "Risk: lower is better (0-100)",
            "risk_level": scan.get("risk_level") or (scan.get("score_breakdown") or {}).get("risk_level"),
            "risk_grade": scan.get("risk_grade") or (scan.get("score_breakdown") or {}).get("risk_grade"),
            "quality_score": scan.get("quality_score"),
            "quality_direction": "Quality: higher is better (0-100)",
            "total_active_findings": len(active),
            "suppressed_count": len(suppressed),
            "checked_validations_count": len(scan.get("checked_validations") or []),
            "by_severity": summary.get("by_severity", {}),
            "fix_these_first": summary.get("fix_these_first", []),
        },
        "tool_statuses": scan.get("tool_statuses", []),
        "tools_versions": scan.get("tools_versions", {}),
        "rule_pack_version": scan.get("rule_pack_version", "6.0.0"),
        "languages_detected": scan.get("languages_detected", []),
        "unsupported_languages": scan.get("unsupported_languages", []),
        "not_checked_classes": scan.get("not_checked_classes", {}),
        "checked_validations": scan.get("checked_validations", []),
        "skipped_files": scan.get("skipped_files", []),
        "quality_metrics": scan.get("quality_metrics", {}),
        "score_breakdown": scan.get("score_breakdown", {}),
        "dependencies_status_message": deps_msg,
        "dependencies_unresolved": summary.get("unresolved_items", []),
        "dependencies": dependencies,
        "rescan_comparison": scan.get("rescan_comparison"),
        "findings": active,
        "suppressed_by_user": suppressed,
        "needs_manual_verification": summary.get("needs_manual_verification", []),
        "limitations": [
            "Analysis is strictly static and offline; uploaded source code is never executed.",
            "Validation guards inside cross-file helper functions cannot be resolved statically.",
            "Race conditions (beyond narrow file TOCTOU checks) and business logic bugs require manual review.",
            "CVE/CVSS intelligence relies on OSV/NVD availability; Confirmed means version matches advisory range (reachability not assessed).",
            "Findings labeled 'no longer detected by the current rules' after re-scan are not proof of complete remediation.",
        ],
        "disclaimer": DISCLAIMER_TEXT,
    }


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def generate_json_report(reports_dir: Path, scan_id: str, payload: dict[str, Any]) -> tuple[str, str]:
    out_dir = reports_dir / scan_id
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / "report.json"
    out_path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    return str(out_path), _sha256_file(out_path)


def generate_pdf_report(reports_dir: Path, scan_id: str, payload: dict[str, Any]) -> tuple[str, str]:
    out_dir = reports_dir / scan_id
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / "report.pdf"

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("CSTitle", parent=styles["Heading1"], fontSize=18, textColor=colors.HexColor("#0f172a"), spaceAfter=4)
    h2_style = ParagraphStyle("CSH2", parent=styles["Heading2"], fontSize=11.5, textColor=colors.HexColor("#1e293b"), spaceBefore=10, spaceAfter=4)
    body_style = ParagraphStyle("CSBody", parent=styles["BodyText"], fontSize=8.5, leading=11.5)
    small_style = ParagraphStyle("CSSmall", parent=styles["BodyText"], fontSize=7.2, leading=9.8, textColor=colors.HexColor("#334155"))

    doc = SimpleDocTemplate(
        str(out_path), pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm, topMargin=15 * mm, bottomMargin=15 * mm,
        title=f"CodeShield Report - {payload['project_name']}",
    )
    el: list[Any] = []
    exec_sum = payload.get("executive_summary", {})
    sev = exec_sum.get("by_severity", {})
    breakdown = payload.get("score_breakdown") or {}

    el.append(Paragraph("CodeShield Security Scan Report", title_style))
    el.append(Paragraph(
        f"<b>Project:</b> {escape(str(payload['project_name']))} &nbsp;|&nbsp; "
        f"<b>Scan Status:</b> {escape(str(payload['scan_status']).upper())} &nbsp;|&nbsp; "
        f"<b>Rule Pack:</b> v{escape(str(payload['rule_pack_version']))} &nbsp;|&nbsp; "
        f"<b>Date:</b> {escape(str(payload['report_generated_at'])[:19])} UTC",
        body_style,
    ))
    el.append(Paragraph(
        "<i>Directions — Risk: lower is better (0 = minimal risk, 100 = critical). "
        "Quality: higher is better (100 = cleanest maintainability). Scores share no inputs.</i>",
        small_style,
    ))
    if payload.get("partial_reason"):
        el.append(Spacer(1, 4))
        el.append(Paragraph(f"<font color='#b45309'><b>PARTIAL SCAN WARNING:</b> {escape(str(payload['partial_reason']))}</font>", body_style))
    el.append(Spacer(1, 7))

    # Executive Summary KPI table
    kpi_data = [
        ["Risk Level", "Grade", "Risk (lower better)", "Quality (higher better)", "Crit", "High", "Med", "Low"],
        [
            str(exec_sum.get("risk_level") or "—"),
            str(exec_sum.get("risk_grade") or "—"),
            f"{exec_sum.get('risk_score', 0)}/100",
            f"{exec_sum.get('quality_score', 0)}/100",
            str(sev.get("critical", 0)),
            str(sev.get("high", 0)),
            str(sev.get("medium", 0)),
            str(sev.get("low", 0)),
        ],
    ]
    kpi_table = Table(kpi_data, colWidths=[22 * mm, 14 * mm, 29 * mm, 33 * mm, 19 * mm, 19 * mm, 19 * mm, 21 * mm])
    kpi_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 7.8),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("BACKGROUND", (0, 1), (-1, 1), colors.HexColor("#f8fafc")),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    el.append(kpi_table)

    # Quality Score Breakdown
    q_pen = breakdown.get("quality_penalties") or {}
    if q_pen:
        meas_note = f" ({escape(str(breakdown.get('quality_measurement_note', '')))})" if breakdown.get("quality_measurement_note") else ""
        el.append(Paragraph(f"Quality Score Breakdown (higher is better; non-security metrics only){meas_note}", h2_style))
        q_rows = [["Metric Penalty", "Points Deducted"]]
        for k, v in q_pen.items():
            q_rows.append([str(k).replace("_", " ").capitalize(), f"-{v}"])
        qt = Table(q_rows, colWidths=[110 * mm, 66 * mm])
        qt.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#334155")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 7.5),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
        ]))
        el.append(qt)

    # Fix These First
    fix_first = exec_sum.get("fix_these_first") or []
    if fix_first:
        el.append(Paragraph("Fix These First (Top Priority)", h2_style))
        for i, item in enumerate(fix_first[:5], 1):
            el.append(Paragraph(
                f"{i}. <b>[{escape(str(item.get('severity', '')).upper())}] {escape(str(item.get('title', '')))}</b> "
                f"— <font face='Courier'>{escape(str(item.get('file_path', '')))}:{item.get('start_line', 1)}</font>",
                small_style,
            ))

    # Tool Status Table (with raw -> final counts)
    el.append(Paragraph("Scanner Tool Status (raw vs final after merge)", h2_style))
    t_statuses = payload.get("tool_statuses") or []
    if t_statuses:
        t_rows = [["Tool", "Status", "Version", "Raw / Final", "Details"]]
        for ts in t_statuses:
            raw_c = ts.get("raw_count", ts.get("findings_count", 0))
            fin_c = ts.get("final_count", ts.get("findings_count", 0))
            t_rows.append([
                str(ts.get("tool", "")),
                str(ts.get("status", "")).upper(),
                str(ts.get("version", "") or "—"),
                f"{raw_c} raw, {fin_c} after merge",
                str(ts.get("reason", ""))[:58],
            ])
        tt = Table(t_rows, colWidths=[28 * mm, 20 * mm, 24 * mm, 32 * mm, 72 * mm])
        tt.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#334155")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 7.2),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        el.append(tt)
    else:
        el.append(Paragraph("No per-tool status metadata recorded.", small_style))

    # Checked, validation found (Guard-aware suppression transparency)
    checked_vals = payload.get("checked_validations") or []
    el.append(Paragraph(f"Checked, Validation Found ({len(checked_vals)})", h2_style))
    if checked_vals:
        for cv in checked_vals[:40]:
            gl = cv.get("guard_line") or cv.get("line", 1)
            gc = f" — <font face='Courier'>{escape(str(cv.get('guard_code', '')))}</font>" if cv.get("guard_code") else ""
            el.append(Paragraph(
                f"- <font face='Courier'>{escape(str(cv.get('file_path', '')))}:{cv.get('line', 1)}</font> "
                f"(guard L{gl}) ({escape(', '.join(cv.get('cwe_ids') or []))}) — {escape(str(cv.get('reason', '')))}{gc}",
                small_style,
            ))
    else:
        el.append(Paragraph("No dominating validation guards were triggered on potential taint paths.", small_style))

    # Not checked for <language>
    not_checked = payload.get("not_checked_classes") or {}
    if not_checked:
        el.append(Paragraph("Coverage Limits by Detected Language", h2_style))
        for lang, classes in not_checked.items():
            el.append(Paragraph(
                f"<b>Not checked for {escape(str(lang))}:</b> {escape(', '.join(classes))}",
                small_style,
            ))

    # Dependencies & Unresolved list
    el.append(Paragraph("Dependencies &amp; CVE Check", h2_style))
    el.append(Paragraph(escape(str(payload.get("dependencies_status_message", ""))), body_style))
    unresolved = payload.get("dependencies_unresolved") or []
    if unresolved:
        el.append(Paragraph(f"<b>Unresolved dependencies ({len(unresolved)}):</b>", small_style))
        for u in unresolved[:40]:
            el.append(Paragraph(
                f"- <font face='Courier'>{escape(str(u.get('manifest_file', '')))}:{u.get('line_number', 1)}</font> "
                f"<b>{escape(str(u.get('package_name', '')))}</b> ({escape(str(u.get('package_version', '')))}) — {escape(str(u.get('reason', '')))}",
                small_style,
            ))

    # Findings
    el.append(Paragraph(f"Security Findings ({len(payload['findings'])})", h2_style))
    if not payload["findings"]:
        el.append(Paragraph("No active security findings were detected by the current rule set.", body_style))
    else:
        for idx, f in enumerate(payload["findings"][:150], start=1):
            cwe = ", ".join(f.get("cwe_ids") or []) or "Unmapped"
            prov_recs = f.get("mapping_provenance") or []
            if prov_recs:
                owasp_parts = [
                    f"{escape(str(pr.get('owasp', '')).split(' - ')[0])} ({escape(str(pr.get('provenance_label', '')))}"
                    + (f": {escape(str(pr.get('rationale', '')))}" if pr.get("provenance") == "reviewer_judgment" else "")
                    + ")"
                    for pr in prov_recs
                ]
                owasp_html = "; ".join(owasp_parts)
            else:
                owasp_html = escape(", ".join(f.get("owasp_categories") or []) or "Unmapped")

            tools = ", ".join(f.get("detecting_tools") or [f.get("tool", "")])
            trace_html = ""
            if f.get("dataflow_trace"):
                steps_txt = " &rarr; ".join(
                    f"<b>{escape(str(s.get('role', '')))} L{s.get('line', 1)}</b> (<font face='Courier'>{escape(str(s.get('content', '')))}</font>)"
                    for s in f["dataflow_trace"]
                )
                trace_html = f"<br/><b>Data-flow trace:</b> {steps_txt}"

            related_html = ""
            rel_notes = f.get("related_notes") or []
            if rel_notes:
                rel_items = "; ".join(
                    f"{escape(str(rn.get('title', '')))} (L{rn.get('line', 1)})" for rn in rel_notes[:5]
                )
                related_html = f"<br/><b>Related:</b> {rel_items}"

            lang_rem = f.get("language_remediation")
            if isinstance(lang_rem, dict) and lang_rem.get("secure_example"):
                fix_html = (
                    f"<br/><b>Fix ({escape(str(lang_rem.get('language', '')))}):</b> {escape(str(lang_rem.get('why_safe', '')))} "
                    f"Secure example:<br/><font face='Courier'>{escape(str(lang_rem.get('secure_example', ''))).replace(chr(10), '<br/>')}</font><br/>"
                    f"<b>Common mistake:</b> {escape(str(lang_rem.get('common_mistakes', '')))} &nbsp;|&nbsp; "
                    f"<b>Verify:</b> {escape(str(lang_rem.get('how_to_verify', '')))}"
                )
            else:
                fix_html = f"<br/><b>Fix:</b> {escape(str(f.get('how_to_prevent', '')))}"

            dep_meta = f.get("dependency_meta")
            cve_html = ""
            if isinstance(dep_meta, dict):
                adv_ids = ", ".join((dep_meta.get("all_advisory_ids") or [])[:8])
                more = max(0, len(dep_meta.get("all_advisory_ids") or []) - 8)
                if more:
                    adv_ids += f" (+{more} more)"
                cve_html = (
                    f"<br/><b>Advisories:</b> {escape(adv_ids)} &nbsp;|&nbsp; "
                    f"<b>Upgrade:</b> {escape(str(dep_meta.get('upgrade_recommendation') or dep_meta.get('combined_fixed_version') or 'check advisories'))} &nbsp;|&nbsp; "
                    f"<b>Direct:</b> {'yes' if dep_meta.get('is_direct') else 'transitive'} &nbsp;|&nbsp; "
                    f"<b>{escape(str(dep_meta.get('nvd_status') or ''))}</b>"
                )

            block = [
                [Paragraph(
                    f"<b>#{idx} [{escape(str(f['severity']).upper())} | {escape(str(f['confidence']).upper())}] "
                    f"{escape(str(f['title']))}</b>", body_style,
                )],
                [Paragraph(
                    f"<b>Location:</b> {escape(str(f['file_path']))}:{f['start_line']} &nbsp;|&nbsp; "
                    f"<b>Tools:</b> {escape(tools)} &nbsp;|&nbsp; <b>CWE:</b> {escape(cwe)}<br/>"
                    f"<b>OWASP &amp; Provenance:</b> {owasp_html}<br/>"
                    f"<b>Why this severity:</b> {escape(str(f.get('severity_reason', '')))}"
                    f"{trace_html}{cve_html}{related_html}<br/>"
                    f"<b>Evidence:</b> <font face='Courier'>{escape(str(f['evidence'])[:280])}</font>"
                    f"{fix_html}",
                    small_style,
                )],
            ]
            ft = Table(block, colWidths=[176 * mm])
            ft.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0")),
                ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#94a3b8")),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ]))
            el.append(ft)
            el.append(Spacer(1, 5))

    # Suppressed by user
    suppressed = payload.get("suppressed_by_user") or []
    if suppressed:
        el.append(Paragraph(f"Suppressed by User ({len(suppressed)})", h2_style))
        for sf in suppressed:
            el.append(Paragraph(
                f"- <b>{escape(str(sf.get('title', '')))}</b> ({escape(str(sf.get('file_path', '')))}:{sf.get('start_line', 1)}) "
                f"— Reason: {escape(str(sf.get('suppression_reason', '')))}",
                small_style,
            ))

    el.append(Paragraph("Needs Manual Verification", h2_style))
    for item in payload.get("needs_manual_verification", []):
        el.append(Paragraph(f"- {escape(str(item))}", small_style))

    el.append(Paragraph("Limitations &amp; Disclaimer", h2_style))
    el.append(Paragraph(escape(DISCLAIMER_TEXT), small_style))

    doc.build(el)
    return str(out_path), _sha256_file(out_path)
