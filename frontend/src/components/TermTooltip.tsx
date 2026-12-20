import React, { useState } from "react";
import { HelpCircle } from "lucide-react";

const GLOSSARY: Record<string, string> = {
  CWE: "Common Weakness Enumeration — a standard ID naming a specific type of software security flaw (e.g., CWE-89 is SQL Injection).",
  OWASP: "Open Worldwide Application Security Project — the Top 10:2021 list groups the most common web app security risks.",
  SSRF: "Server-Side Request Forgery — when an attacker tricks your server into fetching internal or private URLs.",
  SSTI: "Server-Side Template Injection — when user input is run as template code, risking remote code execution.",
  XSS: "Cross-Site Scripting — when untrusted text runs as JavaScript inside another user's browser.",
  Taint: "Data-flow tracking that proves untrusted user input travels from a source (like request.args) straight into a dangerous sink.",
  CVSS: "Common Vulnerability Scoring System (0–10) measuring the severity of a known CVE from NVD.",
  "MITRE ATT&CK": "Catalog of real-world attacker tactics and techniques mapped to CWE weaknesses.",
};

export const TermTooltip: React.FC<{ term: string; customText?: string }> = ({ term, customText }) => {
  const [open, setOpen] = useState(false);
  const text = customText || GLOSSARY[term] || "";
  if (!text) return <span>{term}</span>;
  return (
    <span className="relative inline-flex items-center gap-1">
      <span>{term}</span>
      <button
        type="button"
        aria-label={`Explain ${term}`}
        onClick={() => setOpen((o) => !o)}
        onMouseEnter={() => setOpen(true)}
        onMouseLeave={() => setOpen(false)}
        onFocus={() => setOpen(true)}
        onBlur={() => setOpen(false)}
        className="text-slate-400 hover:text-sky-600 dark:hover:text-sky-400 focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-500 rounded-full"
      >
        <HelpCircle className="w-3.5 h-3.5" aria-hidden="true" />
      </button>
      {open && (
        <span
          role="tooltip"
          className="absolute z-40 bottom-full left-1/2 -translate-x-1/2 mb-1.5 w-64 px-2.5 py-2 text-xs leading-relaxed rounded-lg shadow-lg bg-slate-900 text-slate-50 border border-slate-700 pointer-events-none"
        >
          {text}
        </span>
      )}
    </span>
  );
};
