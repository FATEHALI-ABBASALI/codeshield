import React from "react";

interface RiskGaugeProps {
  score: number;
  level: string;
  grade: string;
}

export const RiskGauge: React.FC<RiskGaugeProps> = ({ score, level, grade }) => {
  const clamped = Math.max(0, Math.min(100, score));
  const r = 64;
  const circ = Math.PI * r;
  const dashOffset = circ - (clamped / 100) * circ;

  const colorMap: Record<string, string> = {
    Critical: "#7e22ce",
    High: "#e11d48",
    Moderate: "#d97706",
    Low: "#059669",
  };
  const stroke = colorMap[level] || "#0284c7";

  return (
    <div className="flex flex-col items-center justify-center" aria-label={`Risk score ${clamped} out of 100, level ${level}, grade ${grade}`}>
      <svg viewBox="0 0 160 100" className="w-48 h-28 overflow-visible">
        <path
          d="M 16 86 A 64 64 0 0 1 144 86"
          fill="none"
          stroke="currentColor"
          className="text-slate-200 dark:text-slate-800"
          strokeWidth="14"
          strokeLinecap="round"
        />
        <path
          d="M 16 86 A 64 64 0 0 1 144 86"
          fill="none"
          stroke={stroke}
          strokeWidth="14"
          strokeLinecap="round"
          strokeDasharray={circ}
          strokeDashoffset={dashOffset}
          style={{ transition: "stroke-dashoffset 500ms ease" }}
        />
        <text x="80" y="70" textAnchor="middle" className="fill-slate-900 dark:fill-slate-50 font-bold" fontSize="28">
          {clamped}
        </text>
        <text x="80" y="88" textAnchor="middle" className="fill-slate-500 dark:fill-slate-400" fontSize="11">
          out of 100
        </text>
      </svg>
      <div className="flex items-center gap-2 mt-1">
        <span
          className="px-2.5 py-0.5 rounded-full text-xs font-bold text-white"
          style={{ backgroundColor: stroke }}
        >
          {level} Risk
        </span>
        <span className="px-2.5 py-0.5 rounded-full text-xs font-bold border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-800">
          Grade {grade}
        </span>
      </div>
    </div>
  );
};
