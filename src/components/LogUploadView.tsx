import React, { useState } from 'react';
import { UploadCloud, FileText, AlertTriangle, CheckCircle2, Trash2 } from 'lucide-react';
import { apiFetch } from '../utils/api';
import type { LogBatch, NavPage, SecurityEvent, SocRole } from '../types/soc';
import { DataOriginText } from './SocBadges';

interface LogUploadViewProps {
  batches: LogBatch[];
  events: SecurityEvent[];
  role: SocRole;
  onRefresh: () => Promise<void>;
  onNavigate: (page: NavPage) => void;
}

interface UploadSummary {
  batchId: string;
  filename: string;
  format: string;
  totalRows: number;
  validRows: number;
  duplicateRows: number;
  missingFilled: number;
  warnings: string[];
}

export const LogUploadView: React.FC<LogUploadViewProps> = ({
  batches,
  events,
  role,
  onRefresh,
  onNavigate,
}) => {
  const [rawText, setRawText] = useState('');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [summary, setSummary] = useState<UploadSummary | null>(null);
  const [sampleMessage, setSampleMessage] = useState<string | null>(null);

  const isReadOnly = role === 'viewer';

  const handleUploadSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSummary(null);
    setSampleMessage(null);

    if (!selectedFile && !rawText.trim()) {
      setError('Select a log file (CSV, JSON, TXT, LOG) or paste raw log lines.');
      return;
    }

    setBusy(true);
    try {
      let result: UploadSummary;
      if (selectedFile) {
        const formData = new FormData();
        formData.append('file', selectedFile);
        result = await apiFetch<UploadSummary>('/api/logs/upload', {
          method: 'POST',
          body: formData,
        });
      } else {
        result = await apiFetch<UploadSummary>('/api/logs/upload', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ filename: 'pasted_telemetry.log', content: rawText }),
        });
      }
      setSummary(result);
      setSelectedFile(null);
      setRawText('');
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Upload failed.');
    } finally {
      setBusy(false);
    }
  };

  const handleLoadSample = async (scenario: string) => {
    setError(null);
    setSummary(null);
    setSampleMessage(null);
    setBusy(true);
    try {
      const res = await apiFetch<{ filename: string; validRows: number }>('/api/logs/load-sample', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scenario }),
      });
      setSampleMessage(`Loaded ${res.validRows} synthetic demo event(s) from ${res.filename}. These rows are clearly tagged as Synthetic Demo Data.`);
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load synthetic sample.');
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteBatch = async (batchId: string) => {
    setError(null);
    try {
      await apiFetch(`/api/logs/batch/${batchId}`, { method: 'DELETE' });
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Delete failed.');
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-white tracking-tight">Upload &amp; Parse Security Logs</h2>
          <p className="text-sm text-slate-400 mt-0.5">
            Flexible ingestion for CSV, JSON, NDJSON, Syslog, and firewall TXT logs with duplicate detection and feature extraction
          </p>
        </div>
        <button
          onClick={() => onNavigate('detection')}
          className="px-4 py-2 text-xs font-medium rounded-md bg-[#101C33] hover:bg-[#172847] border border-[#253B63] text-cyan-300 whitespace-nowrap self-start sm:self-auto"
        >
          Proceed to Threat Detection
        </button>
      </div>

      {error && (
        <div className="p-4 rounded-md bg-red-950/40 border border-red-500/40 text-xs text-red-200 flex items-start gap-2.5">
          <AlertTriangle className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
          <span>{error}</span>
        </div>
      )}

      {summary && (
        <div className="p-4 rounded-md bg-emerald-950/35 border border-emerald-500/40 text-xs text-emerald-200 space-y-1.5">
          <div className="flex items-center gap-2 font-medium text-emerald-300">
            <CheckCircle2 className="w-4 h-4" />
            Ingested {summary.validRows ?? 0} new event(s) from {summary.filename || 'uploaded log'} ({(summary.format || 'log').toUpperCase()})
          </div>
          <p className="text-slate-300 font-mono tabular-nums">
            Total parsed: {summary.totalRows ?? 0} · Duplicates skipped: {summary.duplicateRows ?? 0} · Missing fields imputed: {summary.missingFilled ?? 0}
          </p>
          {(summary.warnings?.length ?? 0) > 0 && (
            <p className="text-amber-300">Warnings: {summary.warnings.join(' | ')}</p>
          )}
        </div>
      )}

      {sampleMessage && (
        <div className="p-4 rounded-md bg-amber-950/35 border border-amber-500/40 text-xs text-amber-200">
          {sampleMessage}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Upload Form */}
        <form onSubmit={handleUploadSubmit} className="lg:col-span-2 p-5 rounded-lg bg-[#0C1526] border border-[#1D2F4F] space-y-4">
          <h3 className="text-sm font-semibold text-white">Ingest Production or Test Log File</h3>
          <div className="border border-dashed border-[#2A426D] rounded-md p-6 bg-[#09111F] text-center">
            <UploadCloud className="w-8 h-8 text-cyan-400 mx-auto mb-2" />
            <p className="text-xs text-slate-300 mb-3">
              Supported formats: CSV, JSON, NDJSON, TXT, LOG (max 10 MB, up to 2,000 rows per batch)
            </p>
            <input
              type="file"
              accept=".csv,.json,.ndjson,.txt,.log"
              disabled={isReadOnly || busy}
              onChange={(e) => setSelectedFile(e.target.files?.[0] || null)}
              className="text-xs text-slate-300 file:mr-3 file:py-1.5 file:px-3 file:rounded file:border-0 file:text-xs file:font-medium file:bg-blue-600 file:text-white hover:file:bg-blue-500 cursor-pointer"
            />
            {selectedFile && (
              <p className="text-xs text-cyan-300 font-mono mt-2">
                Selected: {selectedFile.name} ({(selectedFile.size / 1024).toFixed(1)} KB)
              </p>
            )}
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">
              Or paste raw log lines (Syslog, SSH auth, Key-Value, CSV, or JSON)
            </label>
            <textarea
              rows={5}
              disabled={isReadOnly || busy}
              value={rawText}
              onChange={(e) => setRawText(e.target.value)}
              placeholder={`Example:\nNov 26 14:22:09 bastion sshd[4412]: Failed password for invalid user admin from 203.0.113.45 port 52412 ssh2\nSRC=198.51.100.12 DST=10.24.1.80 PROTO=TCP SPT=44110 DPT=80 SYN=320 ACK=2 PKTS=340 BYTES=20400`}
              className="w-full rounded-md bg-[#09111F] border border-[#1D2F4F] px-3 py-2 text-xs font-mono text-slate-200 placeholder:text-slate-600 focus:outline-none focus:border-cyan-500"
            />
          </div>

          <div className="flex items-center justify-between gap-4">
            <span className="text-xs text-slate-500">
              {isReadOnly ? 'Viewer role is read-only. Switch to Analyst in Settings to upload.' : 'All uploaded logs are sanitized and treated as untrusted telemetry.'}
            </span>
            <button
              type="submit"
              disabled={isReadOnly || busy}
              className="px-4 py-2 text-xs font-medium rounded-md bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white whitespace-nowrap"
            >
              {busy ? 'Parsing & Validating...' : 'Parse & Ingest Logs'}
            </button>
          </div>
        </form>

        {/* Synthetic Demo Mode Panel */}
        <div className="p-5 rounded-lg bg-[#0C1526] border border-[#1D2F4F] space-y-3">
          <div>
            <h3 className="text-sm font-semibold text-white">Synthetic Demo Scenarios</h3>
            <p className="text-xs text-amber-300/90 mt-1">
              Clearly labeled synthetic telemetry for pipeline testing. Does not represent real-world security incidents.
            </p>
          </div>

          <div className="space-y-2 pt-1">
            {[
              { id: 'mixed_demo', label: 'Load Full Mixed Demo Suite (6 events)' },
              { id: 'normal', label: 'Normal HTTPS & DNS Activity' },
              { id: 'brute_force', label: 'Repeated SSH Failed Logins' },
              { id: 'port_scan', label: 'Rapid TCP SYN Port Scan' },
              { id: 'ddos_syn_flood', label: 'High-Rate SYN Flood Pattern' },
              { id: 'web_sqli_probe', label: 'Web SQLi Probe Traffic' },
            ].map((item) => (
              <button
                key={item.id}
                type="button"
                disabled={isReadOnly || busy}
                onClick={() => handleLoadSample(item.id)}
                className="w-full text-left px-3 py-2 text-xs rounded-md bg-[#101C33] hover:bg-[#172847] disabled:opacity-50 border border-[#1D2F4F] text-slate-200 transition-colors"
              >
                {item.label}
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Ingested Batches */}
      <div className="rounded-lg bg-[#0C1526] border border-[#1D2F4F] overflow-hidden">
        <div className="px-5 py-3.5 border-b border-[#1D2F4F] flex items-center gap-2">
          <FileText className="w-4 h-4 text-cyan-400" />
          <h3 className="text-sm font-semibold text-white">Ingestion Batch History</h3>
        </div>
        {batches.length === 0 ? (
          <div className="p-6 text-xs text-slate-500">No batches ingested yet.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#09111F] text-slate-400 border-b border-[#1D2F4F]">
                <tr>
                  <th className="py-2.5 px-4 font-medium">Filename</th>
                  <th className="py-2.5 px-4 font-medium">Origin</th>
                  <th className="py-2.5 px-4 font-medium text-right">Valid / Total</th>
                  <th className="py-2.5 px-4 font-medium text-right">Duplicates</th>
                  <th className="py-2.5 px-4 font-medium text-right">Imputed Fields</th>
                  <th className="py-2.5 px-4 font-medium">Ingested At</th>
                  {role === 'admin' && <th className="py-2.5 px-4 font-medium text-right">Action</th>}
                </tr>
              </thead>
              <tbody className="divide-y divide-[#16243E]">
                {batches.map((b) => (
                  <tr key={b.id} className="hover:bg-[#101C33]">
                    <td className="py-2.5 px-4 font-mono text-slate-200">{b.filename}</td>
                    <td className="py-2.5 px-4">
                      <DataOriginText isSynthetic={b.source_type === 'synthetic'} />
                    </td>
                    <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-200">
                      {b.valid_rows} / {b.total_rows}
                    </td>
                    <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-400">{b.duplicate_rows}</td>
                    <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-400">{b.missing_filled}</td>
                    <td className="py-2.5 px-4 font-mono tabular-nums text-slate-400">
                      {new Date(b.created_at).toLocaleString()}
                    </td>
                    {role === 'admin' && (
                      <td className="py-2.5 px-4 text-right">
                        <button
                          onClick={() => handleDeleteBatch(b.id)}
                          className="inline-flex items-center gap-1 text-red-400 hover:text-red-300"
                          title="Delete batch"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                          Delete
                        </button>
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Extracted Feature Preview Table */}
      <div className="rounded-lg bg-[#0C1526] border border-[#1D2F4F] overflow-hidden">
        <div className="px-5 py-3.5 border-b border-[#1D2F4F]">
          <h3 className="text-sm font-semibold text-white">Normalized Event Features Preview (Latest 25)</h3>
        </div>
        {events.length === 0 ? (
          <div className="p-6 text-xs text-slate-500">No extracted events to display yet.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#09111F] text-slate-400 border-b border-[#1D2F4F]">
                <tr>
                  <th className="py-2.5 px-3 font-medium">Timestamp</th>
                  <th className="py-2.5 px-3 font-medium">Source IP</th>
                  <th className="py-2.5 px-3 font-medium">Dest IP : Port</th>
                  <th className="py-2.5 px-3 font-medium">Proto</th>
                  <th className="py-2.5 px-3 font-medium">Event Type</th>
                  <th className="py-2.5 px-3 font-medium text-right">Failed Auth</th>
                  <th className="py-2.5 px-3 font-medium text-right">Pkt/s</th>
                  <th className="py-2.5 px-3 font-medium text-right">SYN/ACK</th>
                  <th className="py-2.5 px-3 font-medium">Origin</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#16243E]">
                {events.slice(0, 25).map((ev) => (
                  <tr key={ev.id} className="hover:bg-[#101C33]">
                    <td className="py-2 px-3 font-mono tabular-nums text-slate-400 whitespace-nowrap">
                      {new Date(ev.timestamp).toISOString().replace('T', ' ').slice(0, 19)}
                    </td>
                    <td className="py-2 px-3 font-mono tabular-nums text-slate-200">{ev.sourceIp}</td>
                    <td className="py-2 px-3 font-mono tabular-nums text-slate-300">
                      {ev.destinationIp}:{ev.destinationPort}
                    </td>
                    <td className="py-2 px-3 font-mono text-cyan-300">{ev.protocol}</td>
                    <td className="py-2 px-3 text-slate-300">{ev.eventType}</td>
                    <td className="py-2 px-3 text-right font-mono tabular-nums text-slate-200">{ev.failedLoginCount}</td>
                    <td className="py-2 px-3 text-right font-mono tabular-nums text-slate-200">{ev.packetsPerSec}</td>
                    <td className="py-2 px-3 text-right font-mono tabular-nums text-slate-400">
                      {ev.synFlagCount}/{ev.ackFlagCount}
                    </td>
                    <td className="py-2 px-3">
                      <DataOriginText isSynthetic={ev.isSynthetic} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
