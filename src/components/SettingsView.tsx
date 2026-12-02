import React, { useEffect, useState } from 'react';
import { Shield, Lock, Activity } from 'lucide-react';
import { apiFetch, setAuthToken } from '../utils/api';
import type { AuditLogEntry, SocRole } from '../types/soc';

interface SettingsViewProps {
  role: SocRole;
  roleLabel: string;
  adminConfigured: boolean;
  geminiConfigured: boolean;
  mlRuntime: string;
  onAdminConfigured: () => void;
  onRoleChanged: (role: SocRole, label: string) => void;
}

export const SettingsView: React.FC<SettingsViewProps> = ({
  role,
  roleLabel,
  adminConfigured,
  geminiConfigured,
  mlRuntime,
  onAdminConfigured,
  onRoleChanged,
}) => {
  const [targetRole, setTargetRole] = useState<SocRole>(role);
  const [passcode, setPasscode] = useState('');
  const [confirmPasscode, setConfirmPasscode] = useState('');
  const [settings, setSettings] = useState<Record<string, string>>({});
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([]);
  const [msg, setMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadSettingsAndAudit = async () => {
    try {
      const [sRes, aRes] = await Promise.all([
        apiFetch<{ settings: Record<string, string> }>('/api/settings'),
        apiFetch<{ logs: AuditLogEntry[] }>('/api/audit'),
      ]);
      setSettings(sRes.settings);
      setAuditLogs(aRes.logs);
    } catch {
      // ignore transient
    }
  };

  useEffect(() => {
    loadSettingsAndAudit();
  }, []);

  const handleRoleSwitch = async (e: React.FormEvent) => {
    e.preventDefault();
    setMsg(null);
    setError(null);
    try {
      if (targetRole === 'admin' && !adminConfigured) {
        if (passcode.trim().length < 8) {
          setError('Choose a Security Admin password of at least 8 characters.');
          return;
        }
        if (passcode !== confirmPasscode) {
          setError('Admin password confirmation does not match.');
          return;
        }
        const res = await apiFetch<{ token: string; role: SocRole; label: string }>('/api/auth/claim-admin', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ passcode }),
        });
        setAuthToken(res.token);
        onAdminConfigured();
        onRoleChanged(res.role, res.label);
        setPasscode('');
        setConfirmPasscode('');
        setMsg('Security Admin password claimed and hashed on server. Session elevated to Security Admin.');
        await loadSettingsAndAudit();
        return;
      }

      const res = await apiFetch<{ token: string; role: SocRole; label: string }>('/api/auth/session', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ role: targetRole, passcode }),
      });
      setAuthToken(res.token);
      onRoleChanged(res.role, res.label);
      setPasscode('');
      setConfirmPasscode('');
      setMsg(`Active session updated to ${res.label} (${res.role}).`);
      await loadSettingsAndAudit();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Role switch failed.');
    }
  };

  const handleSaveSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    setMsg(null);
    setError(null);
    try {
      await apiFetch('/api/settings', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ settings }),
      });
      setMsg('System threshold settings persisted to SQLite.');
      await loadSettingsAndAudit();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save settings (Security Admin role required).');
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-semibold text-white tracking-tight">Settings, Access Control &amp; Audit Log</h2>
        <p className="text-sm text-slate-400 mt-0.5">
          Manage server-verified RBAC roles, risk scoring thresholds, and security audit trail
        </p>
      </div>

      {error && (
        <div className="p-4 rounded-md bg-red-950/40 border border-red-500/40 text-xs text-red-200">{error}</div>
      )}
      {msg && (
        <div className="p-4 rounded-md bg-emerald-950/35 border border-emerald-500/40 text-xs text-emerald-200">{msg}</div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* RBAC Access Control */}
        <form onSubmit={handleRoleSwitch} className="p-5 rounded-lg bg-[#0C1526] border border-[#1D2F4F] space-y-4">
          <div className="flex items-center gap-2">
            <Lock className="w-4 h-4 text-cyan-400" />
            <h3 className="text-sm font-semibold text-white">Role-Based Access Control (RBAC)</h3>
          </div>
          <p className="text-xs text-slate-400">
            Current Session: <strong className="text-cyan-300">{roleLabel}</strong> ({role}). Server routes enforce permissions using HMAC-signed Bearer tokens held strictly in memory.
          </p>

          <div className="space-y-3">
            <label className="block text-xs text-slate-300">Select Operator Role</label>
            <select
              value={targetRole}
              onChange={(e) => setTargetRole(e.target.value as SocRole)}
              className="w-full rounded-md bg-[#09111F] border border-[#1D2F4F] px-3 py-2 text-xs text-slate-200"
            >
              <option value="viewer">Viewer (Read-only telemetry &amp; reports)</option>
              <option value="analyst">SOC Analyst (Upload logs, ML predict, LangGraph investigation, review)</option>
              <option value="admin">Security Admin (Full access: delete batches/docs, update settings)</option>
            </select>

            {targetRole === 'admin' && !adminConfigured && (
              <div className="p-3 rounded-md bg-[#09111F] border border-[#253B63] space-y-2.5">
                <p className="text-xs text-cyan-300 font-medium">
                  First-Run Security Admin Setup (no environment passcode required)
                </p>
                <p className="text-[11px] text-slate-400">
                  Set an Admin password (min. 8 characters). It is hashed with scrypt on the server and locks first-run claiming.
                </p>
                <input
                  type="password"
                  value={passcode}
                  onChange={(e) => setPasscode(e.target.value)}
                  placeholder="Create Admin password (min 8 chars)"
                  className="w-full rounded-md bg-[#070D1A] border border-[#1D2F4F] px-3 py-2 text-xs text-slate-200"
                />
                <input
                  type="password"
                  value={confirmPasscode}
                  onChange={(e) => setConfirmPasscode(e.target.value)}
                  placeholder="Confirm Admin password"
                  className="w-full rounded-md bg-[#070D1A] border border-[#1D2F4F] px-3 py-2 text-xs text-slate-200"
                />
              </div>
            )}

            {targetRole === 'admin' && adminConfigured && (
              <div>
                <label className="block text-xs text-slate-300 mb-1">Security Admin Password</label>
                <input
                  type="password"
                  value={passcode}
                  onChange={(e) => setPasscode(e.target.value)}
                  placeholder="Enter Security Admin password"
                  className="w-full rounded-md bg-[#09111F] border border-[#1D2F4F] px-3 py-2 text-xs text-slate-200"
                />
              </div>
            )}

            <button
              type="submit"
              className="px-4 py-2 text-xs font-medium rounded-md bg-blue-600 hover:bg-blue-500 text-white"
            >
              {targetRole === 'admin' && !adminConfigured ? 'Claim Security Admin & Elevate' : 'Apply Role Session'}
            </button>
          </div>
        </form>

        {/* Runtime & Environment Verification */}
        <div className="p-5 rounded-lg bg-[#0C1526] border border-[#1D2F4F] space-y-4">
          <div className="flex items-center gap-2">
            <Shield className="w-4 h-4 text-emerald-400" />
            <h3 className="text-sm font-semibold text-white">Platform Integration &amp; Risk Methodology</h3>
          </div>

          <div className="space-y-2 text-xs">
            <div className="flex justify-between py-1.5 border-b border-[#16243E]">
              <span className="text-slate-400">Server-Side Gemini API</span>
              <span className={geminiConfigured ? 'text-emerald-400 font-medium' : 'text-amber-400 font-medium'}>
                {geminiConfigured ? 'Configured (gemini-4-hydrogen)' : 'Not Configured in Secrets'}
              </span>
            </div>
            <div className="flex justify-between py-1.5 border-b border-[#16243E]">
              <span className="text-slate-400">ML Inference Runtime</span>
              <span className="text-cyan-300 font-mono text-[11px]">{mlRuntime}</span>
            </div>
            <div className="flex justify-between py-1.5 border-b border-[#16243E]">
              <span className="text-slate-400">Human-in-the-Loop Gate</span>
              <span className="text-emerald-400">Enforced (No Autonomous Blocking)</span>
            </div>
          </div>

          <p className="text-[11px] text-slate-400 leading-relaxed">
            Risk Score Formula (0–100): ML Threat Weight (0–45) + Behavioral Log Anomalies (0–35) + Exposure Context (0–20). API keys are never exposed in frontend code and remain exclusively on the Express server.
          </p>
        </div>
      </div>

      {/* Threshold Settings (Admin Only) */}
      <form onSubmit={handleSaveSettings} className="p-5 rounded-lg bg-[#0C1526] border border-[#1D2F4F] space-y-4">
        <h3 className="text-sm font-semibold text-white">Pipeline Threshold Parameters (Admin Required)</h3>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          {[
            { key: 'rag_top_k', label: 'RAG Top-K Chunks' },
            { key: 'rag_min_similarity', label: 'RAG Min Similarity (0-1)' },
            { key: 'risk_threshold_high', label: 'High Risk Threshold' },
            { key: 'risk_threshold_critical', label: 'Critical Risk Threshold' },
          ].map((item) => (
            <div key={item.key}>
              <label className="block text-xs text-slate-300 mb-1">{item.label}</label>
              <input
                type="text"
                disabled={role !== 'admin'}
                value={settings[item.key] || ''}
                onChange={(e) => setSettings({ ...settings, [item.key]: e.target.value })}
                className="w-full rounded-md bg-[#09111F] border border-[#1D2F4F] px-3 py-2 text-xs font-mono text-slate-200 disabled:opacity-60"
              />
            </div>
          ))}
        </div>
        <button
          type="submit"
          disabled={role !== 'admin'}
          className="px-4 py-2 text-xs font-medium rounded-md bg-[#101C33] hover:bg-[#172847] disabled:opacity-50 border border-[#253B63] text-cyan-300"
        >
          Save Threshold Settings
        </button>
      </form>

      {/* Security Audit Log */}
      <div className="rounded-lg bg-[#0C1526] border border-[#1D2F4F] overflow-hidden">
        <div className="px-5 py-3.5 border-b border-[#1D2F4F] flex items-center gap-2">
          <Activity className="w-4 h-4 text-cyan-400" />
          <h3 className="text-sm font-semibold text-white">Security Audit Log (Latest 100 Actions)</h3>
        </div>
        {auditLogs.length === 0 ? (
          <div className="p-6 text-xs text-slate-500">No audit records yet.</div>
        ) : (
          <div className="overflow-x-auto max-h-80">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#09111F] text-slate-400 border-b border-[#1D2F4F]">
                <tr>
                  <th className="py-2 px-4 font-medium">Timestamp</th>
                  <th className="py-2 px-4 font-medium">Actor</th>
                  <th className="py-2 px-4 font-medium">Action</th>
                  <th className="py-2 px-4 font-medium">Resource</th>
                  <th className="py-2 px-4 font-medium">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#16243E] font-mono">
                {auditLogs.map((log) => (
                  <tr key={log.id} className="hover:bg-[#101C33]">
                    <td className="py-2 px-4 tabular-nums text-slate-400 whitespace-nowrap">
                      {new Date(log.createdAt).toLocaleString()}
                    </td>
                    <td className="py-2 px-4 text-slate-200">{log.actorLabel} ({log.actorRole})</td>
                    <td className="py-2 px-4 text-cyan-300">{log.action}</td>
                    <td className="py-2 px-4 text-slate-400">{log.resourceType}</td>
                    <td className="py-2 px-4 text-slate-400 truncate max-w-xs">
                      {JSON.stringify(log.details)}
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
