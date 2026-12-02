import React, { useMemo, useState } from 'react';
import { Cpu, Play, Search, AlertTriangle } from 'lucide-react';
import { apiFetch } from '../utils/api';
import type { NavPage, SecurityEvent, SocRole, TrainedModelSummary } from '../types/soc';
import { DataOriginText, ThreatClassLabel } from './SocBadges';

interface ThreatDetectionViewProps {
  events: SecurityEvent[];
  activeModel: TrainedModelSummary | null;
  role: SocRole;
  onRefresh: () => Promise<void>;
  onNavigate: (page: NavPage) => void;
  onSelectEventForInvestigation: (eventId: string) => void;
}

export const ThreatDetectionView: React.FC<ThreatDetectionViewProps> = ({
  events,
  activeModel,
  role,
  onRefresh,
  onNavigate,
  onSelectEventForInvestigation,
}) => {
  const [filter, setFilter] = useState<'all' | 'unclassified' | 'suspicious' | 'uploaded' | 'synthetic'>('all');
  const [search, setSearch] = useState('');
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  const filteredEvents = useMemo(() => {
    return events.filter((ev) => {
      if (filter === 'unclassified' && ev.mlPredictedClass) return false;
      if (
        filter === 'suspicious' &&
        (!ev.mlPredictedClass || ev.mlPredictedClass.toUpperCase() === 'BENIGN' || ev.mlPredictedClass.toUpperCase() === 'NORMAL')
      ) {
        return false;
      }
      if (filter === 'uploaded' && ev.isSynthetic) return false;
      if (filter === 'synthetic' && !ev.isSynthetic) return false;

      if (search.trim()) {
        const q = search.toLowerCase();
        return (
          ev.sourceIp.toLowerCase().includes(q) ||
          ev.destinationIp.toLowerCase().includes(q) ||
          ev.eventType.toLowerCase().includes(q) ||
          (ev.mlPredictedClass || '').toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [events, filter, search]);

  const toggleSelect = (id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const toggleSelectAllVisible = () => {
    if (selectedIds.size === filteredEvents.length && filteredEvents.length > 0) {
      setSelectedIds(new Set());
    } else {
      setSelectedIds(new Set(filteredEvents.map((e) => e.id)));
    }
  };

  const runPredictions = async (ids: string[]) => {
    if (ids.length === 0) return;
    setBusy(true);
    setError(null);
    setStatusMsg(null);
    try {
      const res = await apiFetch<{ predictions: Array<{ eventId: string; predictedClass: string }> }>('/api/ml/predict', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ eventIds: ids }),
      });
      setStatusMsg(`ML inference completed for ${res.predictions.length} event(s) using ${activeModel?.modelVersion}.`);
      setSelectedIds(new Set());
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'ML prediction failed.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-white tracking-tight">ML Threat Detection</h2>
          <p className="text-sm text-slate-400 mt-0.5">
            Classify ingested network flows and logs with the trained Random Forest model
          </p>
        </div>
        <div className="flex items-center gap-3 shrink-0">
          {selectedIds.size > 0 && (
            <button
              disabled={busy || role === 'viewer' || !activeModel}
              onClick={() => runPredictions(Array.from(selectedIds))}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-md bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white whitespace-nowrap"
            >
              <Play className="w-3.5 h-3.5" />
              Run ML Prediction ({selectedIds.size})
            </button>
          )}
          <button
            disabled={busy || role === 'viewer' || !activeModel || filteredEvents.length === 0}
            onClick={() => runPredictions(filteredEvents.slice(0, 50).map((e) => e.id))}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-md bg-[#101C33] hover:bg-[#172847] disabled:opacity-50 border border-[#253B63] text-cyan-300 whitespace-nowrap"
          >
            <Cpu className="w-3.5 h-3.5" />
            Classify Visible ({Math.min(50, filteredEvents.length)})
          </button>
        </div>
      </div>

      {!activeModel && (
        <div className="p-4 rounded-md bg-amber-950/40 border border-amber-500/40 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <div className="flex items-start gap-2.5 text-xs text-amber-200">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
            <div>
              <strong className="text-amber-300">Model not trained:</strong> No trained Random Forest artifact is available.
              Predictions cannot run until you train the ML model on CICIDS2017 or an uploaded labeled dataset.
            </div>
          </div>
          <button
            onClick={() => onNavigate('performance')}
            className="px-3.5 py-1.5 text-xs font-medium rounded-md bg-amber-600 hover:bg-amber-500 text-white whitespace-nowrap self-start sm:self-auto"
          >
            Go to Model Training
          </button>
        </div>
      )}

      {error && (
        <div className="p-4 rounded-md bg-red-950/40 border border-red-500/40 text-xs text-red-200">{error}</div>
      )}
      {statusMsg && (
        <div className="p-4 rounded-md bg-emerald-950/35 border border-emerald-500/40 text-xs text-emerald-200">{statusMsg}</div>
      )}

      {/* Filter & Search Bar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1 p-1 bg-[#0C1526] border border-[#1D2F4F] rounded-md">
          {[
            { id: 'all', label: 'All Events' },
            { id: 'unclassified', label: 'Unclassified' },
            { id: 'suspicious', label: 'Suspicious' },
            { id: 'uploaded', label: 'Uploaded Only' },
            { id: 'synthetic', label: 'Synthetic Demo' },
          ].map((tab) => (
            <button
              key={tab.id}
              onClick={() => setFilter(tab.id as typeof filter)}
              className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                filter === tab.id ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="relative w-full md:w-72">
          <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter IP, event type, or class..."
            className="w-full pl-8 pr-3 py-1.5 text-xs rounded-md bg-[#0C1526] border border-[#1D2F4F] text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500"
          />
        </div>
      </div>

      {/* Events & ML Prediction Table */}
      <div className="rounded-lg bg-[#0C1526] border border-[#1D2F4F] overflow-hidden">
        {filteredEvents.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-400">
            No matching security events found. Upload logs or adjust filters.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#09111F] text-slate-400 border-b border-[#1D2F4F]">
                <tr>
                  <th className="py-2.5 px-3">
                    <input
                      type="checkbox"
                      checked={selectedIds.size === filteredEvents.length && filteredEvents.length > 0}
                      onChange={toggleSelectAllVisible}
                      aria-label="Select all visible events"
                    />
                  </th>
                  <th className="py-2.5 px-3 font-medium">Flow</th>
                  <th className="py-2.5 px-3 font-medium">Event Type</th>
                  <th className="py-2.5 px-3 font-medium">Origin</th>
                  <th className="py-2.5 px-3 font-medium">ML Prediction</th>
                  <th className="py-2.5 px-3 font-medium">Class Probabilities</th>
                  <th className="py-2.5 px-3 font-medium">Model Version</th>
                  <th className="py-2.5 px-3 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#16243E]">
                {filteredEvents.map((ev) => {
                  const sortedProbs = ev.mlProbabilities
                    ? Object.entries(ev.mlProbabilities)
                        .sort((a, b) => b[1] - a[1])
                        .slice(0, 3)
                    : [];
                  return (
                    <tr key={ev.id} className="hover:bg-[#101C33]">
                      <td className="py-2.5 px-3">
                        <input
                          type="checkbox"
                          checked={selectedIds.has(ev.id)}
                          onChange={() => toggleSelect(ev.id)}
                          aria-label={`Select event ${ev.id}`}
                        />
                      </td>
                      <td className="py-2.5 px-3 font-mono tabular-nums text-slate-200 whitespace-nowrap">
                        {ev.sourceIp} → {ev.destinationIp}:{ev.destinationPort}
                        <span className="text-slate-500 ml-1.5">({ev.protocol})</span>
                      </td>
                      <td className="py-2.5 px-3 text-slate-300">{ev.eventType}</td>
                      <td className="py-2.5 px-3">
                        <DataOriginText isSynthetic={ev.isSynthetic} />
                      </td>
                      <td className="py-2.5 px-3">
                        <ThreatClassLabel label={ev.mlPredictedClass} />
                      </td>
                      <td className="py-2.5 px-3 font-mono tabular-nums text-slate-300">
                        {sortedProbs.length > 0 ? (
                          <div className="flex flex-wrap items-center gap-2">
                            {sortedProbs.map(([cls, p]) => (
                              <span key={cls} className="text-[11px]">
                                {cls}: {(p * 100).toFixed(1)}%
                              </span>
                            ))}
                          </div>
                        ) : (
                          <span className="text-slate-500">—</span>
                        )}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-[11px] text-slate-400">
                        {ev.mlModelVersion || '—'}
                      </td>
                      <td className="py-2.5 px-3 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-2">
                          <button
                            disabled={busy || role === 'viewer' || !activeModel}
                            onClick={() => runPredictions([ev.id])}
                            className="px-2.5 py-1 text-[11px] rounded border border-[#253B63] bg-[#0F1B30] hover:bg-[#172847] disabled:opacity-50 text-slate-200"
                          >
                            Predict
                          </button>
                          <button
                            onClick={() => onSelectEventForInvestigation(ev.id)}
                            className="px-2.5 py-1 text-[11px] rounded bg-cyan-600/20 hover:bg-cyan-600/35 border border-cyan-500/40 text-cyan-300"
                          >
                            Investigate
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
