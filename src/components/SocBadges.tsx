import React from 'react';

export function RiskLevelLabel({ level }: { level: string }) {
  const norm = level.toLowerCase();
  let colorCls = 'text-slate-300 border-slate-700 bg-slate-900/80';
  if (norm === 'critical') {
    colorCls = 'text-red-300 border-red-500/40 bg-red-950/50';
  } else if (norm === 'high') {
    colorCls = 'text-amber-300 border-amber-500/40 bg-amber-950/40';
  } else if (norm === 'medium') {
    colorCls = 'text-cyan-300 border-cyan-500/40 bg-cyan-950/40';
  } else if (norm === 'low') {
    colorCls = 'text-emerald-300 border-emerald-500/40 bg-emerald-950/40';
  }

  return (
    <span className={`inline-block px-2 py-0.5 text-xs font-medium rounded border whitespace-nowrap ${colorCls}`}>
      {level}
    </span>
  );
}

export function DataOriginText({ isSynthetic }: { isSynthetic: boolean }) {
  return (
    <span className={`text-xs font-medium whitespace-nowrap ${isSynthetic ? 'text-amber-400' : 'text-cyan-400'}`}>
      {isSynthetic ? 'Synthetic Demo' : 'Uploaded Log'}
    </span>
  );
}

export function ThreatClassLabel({ label }: { label: string | null | undefined }) {
  if (!label) {
    return <span className="text-xs text-slate-500">Unclassified</span>;
  }
  const upper = String(label).toUpperCase();
  const isBenign = upper === 'BENIGN' || upper === 'NORMAL';
  return (
    <span
      className={`inline-block px-2 py-0.5 text-xs font-mono font-medium rounded border whitespace-nowrap ${
        isBenign
          ? 'text-emerald-300 border-emerald-500/35 bg-emerald-950/35'
          : 'text-red-300 border-red-500/35 bg-red-950/35'
      }`}
    >
      {label}
    </span>
  );
}
