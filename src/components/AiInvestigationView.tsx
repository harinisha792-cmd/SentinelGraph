import React, { useState } from 'react';
import { Play, CheckCircle2, AlertTriangle, XCircle, ShieldCheck, Download } from 'lucide-react';
import { apiFetch } from '../utils/api';
import { downloadIncidentPdf } from '../utils/pdfReport';
import type {
  AgentStepTrace,
  IncidentReport,
  NavPage,
  SecurityEvent,
  SocRole,
  TrainedModelSummary,
} from '../types/soc';
import { DataOriginText, RiskLevelLabel, ThreatClassLabel } from './SocBadges';

interface AiInvestigationViewProps {
  events: SecurityEvent[];
  selectedEventId: string | null;
  onSelectEventId: (id: string) => void;
  activeModel: TrainedModelSummary | null;
  role: SocRole;
  onRefresh: () => Promise<void>;
  onNavigate: (page: NavPage) => void;
}

export const AiInvestigationView: React.FC<AiInvestigationViewProps> = ({
  events,
  selectedEventId,
  onSelectEventId,
  activeModel,
  role,
  onRefresh,
  onNavigate,
}) => {
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [failedTrace, setFailedTrace] = useState<AgentStepTrace[] | null>(null);
  const [incident, setIncident] = useState<IncidentReport | null>(null);
  const [approvedRecIds, setApprovedRecIds] = useState<Set<string>>(new Set());
  const [analystNotes, setAnalystNotes] = useState('');
  const [reviewSaving, setReviewSaving] = useState(false);
  const [reviewMsg, setReviewMsg] = useState<string | null>(null);

  const currentEventId = selectedEventId || events[0]?.id || '';
  const selectedEvent = events.find((e) => e.id === currentEventId) || null;

  const handleRunInvestigation = async () => {
    if (!currentEventId) return;
    setRunning(true);
    setError(null);
    setFailedTrace(null);
    setReviewMsg(null);
    try {
      const res = await apiFetch<{ incident: IncidentReport }>('/api/investigate/run', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ eventId: currentEventId }),
      });
      setIncident(res.incident);
      setApprovedRecIds(new Set());
      setAnalystNotes('');
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Investigation failed.');
    } finally {
      setRunning(false);
    }
  };

  const toggleRecApproval = (recId: string) => {
    setApprovedRecIds((prev) => {
      const next = new Set(prev);
      if (next.has(recId)) next.delete(recId);
      else next.add(recId);
      return next;
    });
  };

  const handleSubmitReview = async (status: 'approved' | 'escalated' | 'dismissed') => {
    if (!incident) return;
    setReviewSaving(true);
    setReviewMsg(null);
    try {
      const res = await apiFetch<{
        analystStatus: IncidentReport['analystStatus'];
        reviewedBy: string;
        reviewedAt: string;
        defensiveRecommendations: IncidentReport['defensiveRecommendations'];
      }>(`/api/incidents/${incident.id}/review`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          analystStatus: status,
          analystNotes,
          approvedRecommendationIds: Array.from(approvedRecIds),
        }),
      });
      setIncident({
        ...incident,
        analystStatus: res.analystStatus,
        analystNotes,
        reviewedBy: res.reviewedBy,
        reviewedAt: res.reviewedAt,
        defensiveRecommendations: res.defensiveRecommendations,
      });
      setReviewMsg(`Human review checkpoint recorded as "${status.toUpperCase()}" by ${res.reviewedBy}.`);
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save human review.');
    } finally {
      setReviewSaving(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-white tracking-tight">LangGraph Multi-Agent Investigation</h2>
          <p className="text-sm text-slate-400 mt-0.5">
            5-agent orchestrator coordinating Log Analysis, ML Detection, RAG Intelligence, Investigation, and Human-Gated Response
          </p>
        </div>
        {incident && (
          <button
            onClick={() => downloadIncidentPdf(incident)}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-md bg-[#101C33] hover:bg-[#172847] border border-[#253B63] text-cyan-300 whitespace-nowrap self-start sm:self-auto"
          >
            <Download className="w-3.5 h-3.5" />
            Download PDF Report
          </button>
        )}
      </div>

      {/* Prerequisite warnings */}
      {!activeModel && (
        <div className="p-4 rounded-md bg-amber-950/40 border border-amber-500/40 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 text-xs text-amber-200">
          <span>
            <strong className="text-amber-300">ML Model not trained:</strong> Agent 2 (ML Threat Detection) requires a trained Random Forest model before investigations can complete.
          </span>
          <button
            onClick={() => onNavigate('performance')}
            className="px-3 py-1.5 rounded bg-amber-600 hover:bg-amber-500 text-white whitespace-nowrap self-start sm:self-auto"
          >
            Train Model First
          </button>
        </div>
      )}

      {/* Event Selector & Launch Bar */}
      <div className="p-5 rounded-lg bg-[#0C1526] border border-[#1D2F4F] space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-end gap-4">
          <div className="flex-1">
            <label className="block text-xs font-medium text-slate-300 mb-1.5">
              Select Ingested Security Event to Investigate
            </label>
            {events.length === 0 ? (
              <div className="p-3 rounded bg-[#09111F] border border-[#1D2F4F] text-xs text-slate-400">
                No ingested events available. Go to Upload Security Logs first.
              </div>
            ) : (
              <select
                value={currentEventId}
                onChange={(e) => onSelectEventId(e.target.value)}
                className="w-full rounded-md bg-[#09111F] border border-[#1D2F4F] px-3 py-2 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500"
              >
                {events.map((ev) => (
                  <option key={ev.id} value={ev.id}>
                    [{ev.isSynthetic ? 'SYNTHETIC DEMO' : 'UPLOADED'}] {ev.sourceIp} → {ev.destinationIp}:{ev.destinationPort} ({ev.protocol} · {ev.eventType}) {ev.mlPredictedClass ? `— ML: ${ev.mlPredictedClass}` : ''}
                  </option>
                ))}
              </select>
            )}
          </div>
          <button
            disabled={running || !currentEventId || role === 'viewer'}
            onClick={handleRunInvestigation}
            className="inline-flex items-center justify-center gap-2 px-5 py-2 text-xs font-medium rounded-md bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white whitespace-nowrap"
          >
            <Play className="w-3.5 h-3.5" />
            {running ? 'Running 5-Agent LangGraph Workflow...' : 'Start Multi-Agent Investigation'}
          </button>
        </div>

        {selectedEvent && (
          <div className="pt-3 border-t border-[#16243E] flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-400">
            <DataOriginText isSynthetic={selectedEvent.isSynthetic} />
            <span className="text-slate-600">·</span>
            <span className="font-mono tabular-nums">Failed Logins: {selectedEvent.failedLoginCount}</span>
            <span className="text-slate-600">·</span>
            <span className="font-mono tabular-nums">Packets/s: {selectedEvent.packetsPerSec}</span>
            <span className="text-slate-600">·</span>
            <span className="font-mono tabular-nums">SYN/ACK: {selectedEvent.synFlagCount}/{selectedEvent.ackFlagCount}</span>
            <span className="text-slate-600">·</span>
            <span className="font-mono tabular-nums">Duration: {selectedEvent.connectionDuration}s</span>
          </div>
        )}
      </div>

      {error && (
        <div className="p-4 rounded-md bg-red-950/40 border border-red-500/40 text-xs text-red-200 flex items-start gap-2.5">
          <AlertTriangle className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
          <div>
            <p className="font-medium text-red-300">Investigation Workflow Halted</p>
            <p className="mt-1">{error}</p>
          </div>
        </div>
      )}

      {/* LangGraph 5-Agent Trace */}
      {(incident?.agentTrace || failedTrace) && (
        <div className="p-5 rounded-lg bg-[#0C1526] border border-[#1D2F4F] space-y-3">
          <h3 className="text-sm font-semibold text-white">LangGraph StateGraph Execution Trace</h3>
          <div className="grid grid-cols-1 md:grid-cols-5 gap-3">
            {(incident?.agentTrace || failedTrace || []).map((step) => (
              <div key={step.agentName} className="p-3.5 rounded-md bg-[#09111F] border border-[#1D2F4F] space-y-2">
                <div className="flex items-center justify-between gap-2">
                  {step.status === 'completed' ? (
                    <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                  ) : step.status === 'failed' ? (
                    <XCircle className="w-4 h-4 text-red-400 shrink-0" />
                  ) : (
                    <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
                  )}
                  <span className="font-mono tabular-nums text-[11px] text-slate-400">
                    {step.durationMs}ms · retries {step.retries}
                  </span>
                </div>
                <p className="text-xs font-semibold text-slate-200">{step.agentName}</p>
                <p className="text-[11px] text-slate-400 leading-relaxed">{step.summary}</p>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Complete Investigation Report Output */}
      {incident && (
        <div className="space-y-6">
          {/* Header & Score Separation */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <div className="lg:col-span-2 p-5 rounded-lg bg-[#0C1526] border border-[#1D2F4F] space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <div className="flex items-center gap-3 text-xs text-slate-400">
                    <span className="font-mono text-cyan-300">{incident.incidentCode}</span>
                    <span className="text-slate-600">·</span>
                    <DataOriginText isSynthetic={incident.isSynthetic} />
                    <span className="text-slate-600">·</span>
                    <span className="font-mono tabular-nums">{new Date(incident.createdAt).toLocaleString()}</span>
                  </div>
                  <h3 className="text-base font-semibold text-white mt-1">Investigation Synthesis &amp; Correlation</h3>
                </div>
                <div className="flex items-center gap-2">
                  <ThreatClassLabel label={incident.predictedThreatCategory} />
                  <RiskLevelLabel level={incident.riskLevel} />
                </div>
              </div>

              <div className="space-y-3 text-xs text-slate-300 leading-relaxed">
                <p>{incident.investigationExplanation}</p>
                <div className="pt-2 border-t border-[#16243E]">
                  <span className="font-semibold text-slate-200">Possible Operational Impact: </span>
                  {incident.possibleImpact}
                </div>
              </div>
            </div>

            {/* Transparent Risk Score vs ML Probability */}
            <div className="p-5 rounded-lg bg-[#0C1526] border border-[#1D2F4F] space-y-4">
              <div>
                <p className="text-xs text-slate-400">Composite Incident Risk Score</p>
                <div className="flex items-baseline gap-3 mt-1">
                  <span className="text-3xl font-semibold font-mono tabular-nums text-white">
                    {incident.riskScore}/100
                  </span>
                  <RiskLevelLabel level={incident.riskLevel} />
                </div>
                <p className="text-[11px] text-slate-500 mt-2">
                  Risk score is calculated independently of raw ML confidence using documented weighted rules:
                </p>
              </div>

              <div className="space-y-2 text-xs font-mono tabular-nums">
                <div className="flex justify-between text-slate-300">
                  <span>ML Threat Weight</span>
                  <span>{incident.riskBreakdown.mlThreatComponent} / 45</span>
                </div>
                <div className="flex justify-between text-slate-300">
                  <span>Behavioral Log Anomalies</span>
                  <span>{incident.riskBreakdown.behavioralAnomalyComponent} / 35</span>
                </div>
                <div className="flex justify-between text-slate-300">
                  <span>Service Exposure Context</span>
                  <span>{incident.riskBreakdown.serviceExposureComponent} / 20</span>
                </div>
              </div>

              <div className="pt-3 border-t border-[#16243E] space-y-1.5">
                <p className="text-xs font-medium text-slate-300">ML Class Probabilities ({incident.mlModelVersion})</p>
                {Object.entries(incident.mlProbabilities)
                  .sort((a, b) => b[1] - a[1])
                  .map(([cls, prob]) => (
                    <div key={cls} className="space-y-1">
                      <div className="flex justify-between text-[11px] font-mono tabular-nums text-slate-400">
                        <span>{cls}</span>
                        <span>{(prob * 100).toFixed(1)}%</span>
                      </div>
                      <div className="h-1.5 rounded bg-[#09111F] overflow-hidden">
                        <div className="h-full bg-cyan-500" style={{ width: `${Math.round(prob * 100)}%` }} />
                      </div>
                    </div>
                  ))}
              </div>
            </div>
          </div>

          {/* Evidence & Grounded RAG Citations */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="p-5 rounded-lg bg-[#0C1526] border border-[#1D2F4F] space-y-3">
              <h3 className="text-sm font-semibold text-white">Security Log Evidence</h3>
              <ul className="space-y-2 text-xs font-mono text-slate-300">
                {incident.logEvidence.map((item, idx) => (
                  <li key={idx} className="p-2.5 rounded bg-[#09111F] border border-[#16243E]">
                    {item}
                  </li>
                ))}
              </ul>
            </div>

            <div className="p-5 rounded-lg bg-[#0C1526] border border-[#1D2F4F] space-y-3">
              <h3 className="text-sm font-semibold text-white">Retrieved Knowledge Base Citations (RAG)</h3>
              {incident.ragCitations.length === 0 ? (
                <p className="text-xs text-slate-400">
                  No relevant documents found in Knowledge Base above similarity threshold. Upload NIST, MITRE ATT&amp;CK, or OWASP documentation to enable grounded citations.
                </p>
              ) : (
                <div className="space-y-2.5">
                  {incident.ragCitations.map((cit) => (
                    <div key={cit.chunkId} className="p-3 rounded bg-[#09111F] border border-[#16243E] space-y-1">
                      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                        <span className="font-medium text-cyan-300">{cit.documentName}</span>
                        <span className="font-mono tabular-nums text-slate-400">
                          Page {cit.pageNumber} · Similarity {(cit.similarityScore * 100).toFixed(1)}%
                        </span>
                      </div>
                      <p className="text-xs text-slate-300 leading-relaxed">{cit.excerpt}</p>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>

          {/* Human-in-the-Loop Incident Response Approval Checkpoint */}
          <div className="p-5 rounded-lg bg-[#0C1526] border border-[#1D2F4F] space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
              <div className="flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-emerald-400" />
                <h3 className="text-sm font-semibold text-white">Defensive Recommendations &amp; Human Review Checkpoint</h3>
              </div>
              <span className="text-xs font-mono text-slate-400">
                Status: <strong className="text-cyan-300 uppercase">{incident.analystStatus.replace('_', ' ')}</strong>
              </span>
            </div>

            <p className="text-xs text-slate-400">
              AI agents do not execute firewall changes, shell commands, or user lockouts automatically. Review and explicitly approve defensive recommendations below.
            </p>

            <div className="space-y-2.5">
              {incident.defensiveRecommendations.map((rec) => {
                const checked = approvedRecIds.has(rec.id) || rec.approved;
                return (
                  <label
                    key={rec.id}
                    className="flex items-start gap-3 p-3 rounded-md bg-[#09111F] border border-[#16243E] hover:border-[#253B63] cursor-pointer"
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      disabled={role === 'viewer'}
                      onChange={() => toggleRecApproval(rec.id)}
                      className="mt-0.5"
                    />
                    <div className="space-y-1 text-xs">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-medium text-slate-200">{rec.title}</span>
                        <span className="text-slate-600">·</span>
                        <span className="text-[11px] text-amber-300">
                          {rec.requiresHumanApproval ? 'Requires Human Approval' : 'Advisory'}
                        </span>
                      </div>
                      <p className="text-slate-400">{rec.description}</p>
                      <p className="text-[11px] text-cyan-400">Citation: {rec.citation}</p>
                    </div>
                  </label>
                );
              })}
            </div>

            {reviewMsg && (
              <div className="p-3 rounded bg-emerald-950/35 border border-emerald-500/40 text-xs text-emerald-200">
                {reviewMsg}
              </div>
            )}

            <div className="flex flex-col md:flex-row gap-3 pt-2">
              <input
                type="text"
                disabled={role === 'viewer'}
                value={analystNotes}
                onChange={(e) => setAnalystNotes(e.target.value)}
                placeholder="Analyst review notes (e.g., Verified against firewall NAT logs)..."
                className="flex-1 rounded-md bg-[#09111F] border border-[#1D2F4F] px-3 py-2 text-xs text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500"
              />
              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <button
                  disabled={reviewSaving || role === 'viewer'}
                  onClick={() => handleSubmitReview('approved')}
                  className="px-3.5 py-2 text-xs font-medium rounded-md bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white whitespace-nowrap"
                >
                  Approve Mitigations
                </button>
                <button
                  disabled={reviewSaving || role === 'viewer'}
                  onClick={() => handleSubmitReview('escalated')}
                  className="px-3.5 py-2 text-xs font-medium rounded-md bg-amber-600 hover:bg-amber-500 disabled:opacity-50 text-white whitespace-nowrap"
                >
                  Escalate Incident
                </button>
                <button
                  disabled={reviewSaving || role === 'viewer'}
                  onClick={() => handleSubmitReview('dismissed')}
                  className="px-3.5 py-2 text-xs font-medium rounded-md bg-[#101C33] hover:bg-[#172847] border border-[#253B63] disabled:opacity-50 text-slate-300 whitespace-nowrap"
                >
                  Dismiss False Positive
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
