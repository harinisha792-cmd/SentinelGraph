import React, { useEffect, useState } from 'react';
import { Download, FileCheck2 } from 'lucide-react';
import { apiFetch } from '../utils/api';
import { downloadIncidentPdf } from '../utils/pdfReport';
import type { IncidentReport, SocRole } from '../types/soc';
import { DataOriginText, RiskLevelLabel, ThreatClassLabel } from './SocBadges';

interface IncidentReportsViewProps {
  incidents: IncidentReport[];
  selectedIncidentId: string | null;
  onSelectIncidentId: (id: string | null) => void;
  role: SocRole;
  onRefresh: () => Promise<void>;
}

export const IncidentReportsView: React.FC<IncidentReportsViewProps> = ({
  incidents,
  selectedIncidentId,
  onSelectIncidentId,
  role,
  onRefresh,
}) => {
  const [riskFilter, setRiskFilter] = useState<'ALL' | 'Critical' | 'High' | 'Medium' | 'Low'>('ALL');
  const [notes, setNotes] = useState('');
  const [saving, setSaving] = useState(false);

  const filtered = incidents.filter((inc) => (riskFilter === 'ALL' ? true : inc.riskLevel === riskFilter));
  const activeIncident =
    incidents.find((i) => i.id === selectedIncidentId) || filtered[0] || incidents[0] || null;

  useEffect(() => {
    if (activeIncident) {
      setNotes(activeIncident.analystNotes || '');
    }
  }, [activeIncident?.id]);

  const handleUpdateReview = async (status: IncidentReport['analystStatus']) => {
    if (!activeIncident) return;
    setSaving(true);
    try {
      await apiFetch(`/api/incidents/${activeIncident.id}/review`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          analystStatus: status,
          analystNotes: notes,
          approvedRecommendationIds: activeIncident.defensiveRecommendations
            .filter((r) => r.approved)
            .map((r) => r.id),
        }),
      });
      await onRefresh();
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-white tracking-tight">Incident History &amp; Reports</h2>
          <p className="text-sm text-slate-400 mt-0.5">
            SQLite-persisted AI investigation reports with human review status and downloadable PDF export
          </p>
        </div>

        <div className="flex items-center gap-1 p-1 bg-[#0C1526] border border-[#1D2F4F] rounded-md self-start sm:self-auto">
          {(['ALL', 'Critical', 'High', 'Medium', 'Low'] as const).map((lvl) => (
            <button
              key={lvl}
              onClick={() => setRiskFilter(lvl)}
              className={`px-2.5 py-1 text-xs font-medium rounded transition-colors ${
                riskFilter === lvl ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {lvl}
            </button>
          ))}
        </div>
      </div>

      {incidents.length === 0 ? (
        <div className="p-8 rounded-lg bg-[#0C1526] border border-[#1D2F4F] text-center text-xs text-slate-400">
          No incident reports have been generated yet. Run a multi-agent workflow in AI Investigation to create the first report.
        </div>
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
          {/* Incident List */}
          <div className="xl:col-span-5 rounded-lg bg-[#0C1526] border border-[#1D2F4F] overflow-hidden">
            <div className="px-4 py-3 border-b border-[#1D2F4F] text-xs font-semibold text-white">
              Recorded Incidents ({filtered.length})
            </div>
            <div className="divide-y divide-[#16243E] max-h-[680px] overflow-y-auto">
              {filtered.map((inc) => {
                const isSelected = activeIncident?.id === inc.id;
                return (
                  <button
                    key={inc.id}
                    onClick={() => onSelectIncidentId(inc.id)}
                    className={`w-full text-left p-4 transition-colors ${
                      isSelected ? 'bg-[#13223D]' : 'hover:bg-[#101C33]'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs font-semibold text-cyan-300">{inc.incidentCode}</span>
                      <RiskLevelLabel level={inc.riskLevel} />
                    </div>
                    <p className="text-xs text-slate-300 mt-1.5 line-clamp-2">{inc.eventDescription}</p>
                    <div className="flex flex-wrap items-center gap-2 mt-2 text-[11px] text-slate-400">
                      <ThreatClassLabel label={inc.predictedThreatCategory} />
                      <span>·</span>
                      <span className="font-mono tabular-nums">Score {inc.riskScore}/100</span>
                      <span>·</span>
                      <DataOriginText isSynthetic={inc.isSynthetic} />
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Selected Incident Detail */}
          {activeIncident && (
            <div className="xl:col-span-7 p-6 rounded-lg bg-[#0C1526] border border-[#1D2F4F] space-y-5">
              <div className="flex flex-col sm:flex-row sm:items-start sm:justify-between gap-3 pb-4 border-b border-[#16243E]">
                <div>
                  <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
                    <span className="font-mono text-cyan-300 font-semibold">{activeIncident.incidentCode}</span>
                    <span>·</span>
                    <span className="font-mono tabular-nums">{new Date(activeIncident.createdAt).toLocaleString()}</span>
                    <span>·</span>
                    <DataOriginText isSynthetic={activeIncident.isSynthetic} />
                  </div>
                  <h3 className="text-base font-semibold text-white mt-1">
                    {activeIncident.predictedThreatCategory} Investigation Report
                  </h3>
                </div>
                <button
                  onClick={() => downloadIncidentPdf(activeIncident)}
                  className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium rounded-md bg-blue-600 hover:bg-blue-500 text-white whitespace-nowrap shrink-0"
                >
                  <Download className="w-3.5 h-3.5" />
                  Download PDF
                </button>
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
                <div className="p-3 rounded bg-[#09111F] border border-[#16243E]">
                  <p className="text-slate-400 text-[11px]">Risk Score</p>
                  <p className="font-mono tabular-nums text-lg font-semibold text-white mt-0.5">
                    {activeIncident.riskScore}/100
                  </p>
                </div>
                <div className="p-3 rounded bg-[#09111F] border border-[#16243E]">
                  <p className="text-slate-400 text-[11px]">Risk Level</p>
                  <div className="mt-1">
                    <RiskLevelLabel level={activeIncident.riskLevel} />
                  </div>
                </div>
                <div className="p-3 rounded bg-[#09111F] border border-[#16243E]">
                  <p className="text-slate-400 text-[11px]">ML Model</p>
                  <p className="font-mono text-[11px] text-cyan-300 mt-1 truncate">{activeIncident.mlModelVersion}</p>
                </div>
                <div className="p-3 rounded bg-[#09111F] border border-[#16243E]">
                  <p className="text-slate-400 text-[11px]">Analyst Status</p>
                  <p className="text-xs font-medium text-slate-200 capitalize mt-1">
                    {activeIncident.analystStatus.replace('_', ' ')}
                  </p>
                </div>
              </div>

              <div className="space-y-2 text-xs">
                <h4 className="font-semibold text-white">Investigation Explanation</h4>
                <p className="text-slate-300 leading-relaxed">{activeIncident.investigationExplanation}</p>
                <p className="text-slate-400">
                  <strong className="text-slate-200">Possible Impact:</strong> {activeIncident.possibleImpact}
                </p>
              </div>

              <div className="space-y-2 text-xs">
                <h4 className="font-semibold text-white">Log Evidence</h4>
                <ul className="space-y-1 font-mono text-[11px] text-slate-300">
                  {activeIncident.logEvidence.map((ev, i) => (
                    <li key={i} className="p-2 rounded bg-[#09111F] border border-[#16243E]">
                      {ev}
                    </li>
                  ))}
                </ul>
              </div>

              <div className="space-y-2 text-xs">
                <h4 className="font-semibold text-white">RAG Citations ({activeIncident.ragCitations.length})</h4>
                {activeIncident.ragCitations.length === 0 ? (
                  <p className="text-slate-500">No citations recorded.</p>
                ) : (
                  <div className="space-y-2">
                    {activeIncident.ragCitations.map((c) => (
                      <div key={c.chunkId} className="p-2.5 rounded bg-[#09111F] border border-[#16243E]">
                        <div className="flex justify-between text-[11px] text-cyan-300">
                          <span>{c.documentName} (p. {c.pageNumber})</span>
                          <span className="font-mono tabular-nums">{(c.similarityScore * 100).toFixed(1)}%</span>
                        </div>
                        <p className="text-slate-400 mt-1">{c.excerpt}</p>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="space-y-2 text-xs pt-2 border-t border-[#16243E]">
                <h4 className="font-semibold text-white flex items-center gap-1.5">
                  <FileCheck2 className="w-4 h-4 text-emerald-400" />
                  Analyst Review Notes &amp; Status Update
                </h4>
                <textarea
                  rows={2}
                  disabled={role === 'viewer'}
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                  placeholder="Record analyst verification notes..."
                  className="w-full rounded-md bg-[#09111F] border border-[#1D2F4F] px-3 py-2 text-xs text-slate-200"
                />
                <div className="flex flex-wrap gap-2">
                  {(['approved', 'escalated', 'dismissed'] as const).map((st) => (
                    <button
                      key={st}
                      disabled={saving || role === 'viewer'}
                      onClick={() => handleUpdateReview(st)}
                      className="px-3 py-1.5 text-xs font-medium rounded border border-[#253B63] bg-[#101C33] hover:bg-[#172847] disabled:opacity-50 text-slate-200 capitalize"
                    >
                      Mark {st}
                    </button>
                  ))}
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
