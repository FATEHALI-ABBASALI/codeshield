import React from "react";
import {
  AlertOctagon,
  AlertTriangle,
  CheckCircle2,
  CircleDot,
  HelpCircle,
  Info,
  ShieldAlert,
} from "lucide-react";

/** Colorblind-safe severity badge — always combines color + icon + text label. */
export const SeverityBadge: React.FC<{ severity: string; className?: string }> = ({ severity, className = "" }) => {
  const sev = (severity || "info").toLowerCase();
  const styles: Record<string, { cls: string; icon: React.ReactNode; label: string }> = {
    critical: {
      cls: "bg-purple-100 text-purple-900 border-purple-300 dark:bg-purple-950/60 dark:text-purple-200 dark:border-purple-700",
      icon: <AlertOctagon className="w-3.5 h-3.5" aria-hidden="true" />,
      label: "Critical",
    },
    high: {
      cls: "bg-rose-100 text-rose-900 border-rose-300 dark:bg-rose-950/60 dark:text-rose-200 dark:border-rose-700",
      icon: <ShieldAlert className="w-3.5 h-3.5" aria-hidden="true" />,
      label: "High",
    },
    medium: {
      cls: "bg-amber-100 text-amber-900 border-amber-300 dark:bg-amber-950/60 dark:text-amber-200 dark:border-amber-700",
      icon: <AlertTriangle className="w-3.5 h-3.5" aria-hidden="true" />,
      label: "Medium",
    },
    low: {
      cls: "bg-sky-100 text-sky-900 border-sky-300 dark:bg-sky-950/60 dark:text-sky-200 dark:border-sky-700",
      icon: <CircleDot className="w-3.5 h-3.5" aria-hidden="true" />,
      label: "Low",
    },
    info: {
      cls: "bg-slate-100 text-slate-700 border-slate-300 dark:bg-slate-800 dark:text-slate-300 dark:border-slate-600",
      icon: <Info className="w-3.5 h-3.5" aria-hidden="true" />,
      label: "Info",
    },
  };
  const cfg = styles[sev] || styles.info;
  return (
    <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-semibold border ${cfg.cls} ${className}`}>
      {cfg.icon}
      <span>{cfg.label}</span>
    </span>
  );
};

export const ConfidenceBadge: React.FC<{ confidence: string }> = ({ confidence }) => {
  const c = (confidence || "possible").toLowerCase();
  if (c === "confirmed") {
    return (
      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-semibold border border-emerald-300 bg-emerald-50 text-emerald-800 dark:bg-emerald-950/50 dark:text-emerald-200 dark:border-emerald-700">
        <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
        Confirmed
      </span>
    );
  }
  if (c === "likely") {
    return (
      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-semibold border border-amber-300 bg-amber-50 text-amber-800 dark:bg-amber-950/50 dark:text-amber-200 dark:border-amber-700">
        <AlertTriangle className="w-3.5 h-3.5" aria-hidden="true" />
        Likely
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-semibold border border-slate-300 bg-slate-50 text-slate-700 dark:bg-slate-800 dark:text-slate-300 dark:border-slate-600">
      <HelpCircle className="w-3.5 h-3.5" aria-hidden="true" />
      Possible
    </span>
  );
};

export const ScanStatusBadge: React.FC<{ status: string }> = ({ status }) => {
  const st = (status || "").toLowerCase();
  if (st === "completed") {
    return (
      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-semibold bg-emerald-100 text-emerald-900 dark:bg-emerald-950/60 dark:text-emerald-200">
        <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
        Complete
      </span>
    );
  }
  if (st === "partial") {
    return (
      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-semibold bg-amber-100 text-amber-900 dark:bg-amber-950/60 dark:text-amber-200">
        <AlertTriangle className="w-3.5 h-3.5" aria-hidden="true" />
        Partial
      </span>
    );
  }
  if (st === "failed") {
    return (
      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-semibold bg-rose-100 text-rose-900 dark:bg-rose-950/60 dark:text-rose-200">
        <AlertOctagon className="w-3.5 h-3.5" aria-hidden="true" />
        Failed
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-semibold bg-sky-100 text-sky-900 dark:bg-sky-950/60 dark:text-sky-200">
      <Info className="w-3.5 h-3.5" aria-hidden="true" />
      {status}
    </span>
  );
};
