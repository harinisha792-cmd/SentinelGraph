import React from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
  AreaChart,
  Area,
} from 'recharts';
import { ArrowRight, ShieldAlert, UploadCloud, Cpu, FileSearch } from 'lucide-react';
import type { DashboardPayload, NavPage } from '../types/soc';
import { DataOriginText, RiskLevelLabel, ThreatClassLabel } from './SocBadges';

interface DashboardViewProps {
  data: DashboardPayload | null;
  loading: boolean;
  onNavigate: (page: NavPage) => void;
  onInspectIncident: (incidentId: string) => void;
}

export const DashboardView: React.FC<DashboardViewProps> = ({
  data,
  loading,
  onNavigate,
  onInspectIncident,
}) => {
  if (loading && !data) {
    return (
      <div className="space-y-6">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          {[1, 2, 3, 4].map((i) => (
            <div key={i} className="h-28 rounded-lg bg-[#0C1526] border border-[#1D2F4F] animate-pulse" />
          ))}
        </div>
        <div className="h-80 rounded-lg bg-[#0C1526] border border-[#1D2F4F] animate-pulse" />
      </div>
    );
  }

  if (!data) {
    return (
      <div className="p-8 rounded-lg bg-[#0C1526] border border-[#1D2F4F] text-center">
        <p className="text-slate-300 text-sm">Unable to load dashboard telemetry.</p>
      </div>
    );
  }

  const { summary, threatDistribution, dailyTrends, riskDistribution, recentAlerts, recentInvestigations, activeModel } =
    data;

  const normalVsSuspicious = [
    { name: 'Normal', count: summary.normalEvents, color: '#10B981' },
    { name: 'Suspicious', count: summary.suspiciousEvents, color: '#EF4444' },
    { name: 'Unclassified', count: summary.unclassifiedEvents, color: '#64748B' },
  ];

  const riskColors: Record<string, string> = {
    Low: '#10B981',
    Medium: '#06B6D4',
    High: '#F59E0B',
    Critical: '#EF4444',
  };

  return (
    <div className="space-y-6">
      {/* Header & Primary Action */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-white tracking-tight">Security Operations Overview</h2>
          <p className="text-sm text-slate-400 mt-0.5">
            Real-time database telemetry across uploaded logs, Random Forest predictions, and LangGraph investigations
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-3 shrink-0">
          <button
            onClick={() => onNavigate('upload')}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-md bg-blue-600 hover:bg-blue-500 text-white transition-colors whitespace-nowrap"
          >
            <UploadCloud className="w-4 h-4" />
            Upload Security Logs
          </button>
          <button
            onClick={() => onNavigate('investigation')}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-md bg-[#101C33] hover:bg-[#162645] border border-[#253B63] text-cyan-300 transition-colors whitespace-nowrap"
          >
            <FileSearch className="w-4 h-4" />
            Run AI Investigation
          </button>
        </div>
      </div>

      {/* Synthetic vs Uploaded Data Transparency Banner */}
      {summary.totalEvents === 0 ? (
        <div className="p-6 rounded-lg bg-[#0C1526] border border-[#1D2F4F] flex flex-col md:flex-row md:items-center md:justify-between gap-4">
          <div>
            <h3 className="text-base font-medium text-white">No security events ingested yet</h3>
            <p className="text-sm text-slate-400 mt-1">
              Upload CSV, JSON, or syslog files in Upload Security Logs, or load clearly marked synthetic sample traffic to test the pipeline.
            </p>
          </div>
          <button
            onClick={() => onNavigate('upload')}
            className="px-4 py-2 text-xs font-medium rounded-md bg-cyan-600 hover:bg-cyan-500 text-white whitespace-nowrap self-start md:self-auto"
          >
            Ingest First Log Batch
          </button>
        </div>
      ) : (
        <div className="px-4 py-2.5 rounded-md bg-[#0C1526] border border-[#1D2F4F] flex flex-wrap items-center justify-between gap-3 text-xs text-slate-300">
          <span>
            Database Telemetry Breakdown: <strong className="font-mono tabular-nums text-cyan-300">{summary.uploadedEvents}</strong> uploaded events
            <span className="mx-2 text-slate-600">·</span>
            <strong className="font-mono tabular-nums text-amber-300">{summary.syntheticEvents}</strong> synthetic demo events
          </span>
          <span className="text-slate-400">
            Knowledge Base: <strong className="font-mono tabular-nums text-slate-200">{summary.kbDocumentsCount}</strong> document(s) indexed
          </span>
        </div>
      )}

      {/* 4-Column KPI Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="p-5 rounded-lg bg-[#0C1526] border border-[#1D2F4F]">
          <p className="text-xs text-slate-400 font-medium">Total Security Events Analyzed</p>
          <p className="text-3xl font-semibold font-mono tabular-nums text-white mt-2">{summary.totalEvents}</p>
          <p className="text-xs text-slate-500 mt-2">
            {summary.unclassifiedEvents} pending ML classification
          </p>
        </div>

        <div className="p-5 rounded-lg bg-[#0C1526] border border-[#1D2F4F]">
          <p className="text-xs text-slate-400 font-medium">Normal Events</p>
          <p className="text-3xl font-semibold font-mono tabular-nums text-emerald-400 mt-2">{summary.normalEvents}</p>
          <p className="text-xs text-slate-500 mt-2">Classified BENIGN by ML model</p>
        </div>

        <div className="p-5 rounded-lg bg-[#0C1526] border border-[#1D2F4F]">
          <p className="text-xs text-slate-400 font-medium">Suspicious Events</p>
          <p className="text-3xl font-semibold font-mono tabular-nums text-amber-400 mt-2">{summary.suspiciousEvents}</p>
          <p className="text-xs text-slate-500 mt-2">Non-benign ML threat detections</p>
        </div>

        <div className="p-5 rounded-lg bg-[#0C1526] border border-[#1D2F4F]">
          <p className="text-xs text-slate-400 font-medium">High-Risk Incidents</p>
          <p className="text-3xl font-semibold font-mono tabular-nums text-red-400 mt-2">{summary.highRiskIncidents}</p>
          <p className="text-xs text-slate-500 mt-2">
            Out of {summary.totalIncidents} AI investigations
          </p>
        </div>
      </div>

      {/* ML Model Performance Summary Banner */}
      <div className="p-5 rounded-lg bg-[#0C1526] border border-[#1D2F4F]">
        <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
          <div className="flex items-start gap-3">
            <Cpu className="w-5 h-5 text-cyan-400 mt-0.5 shrink-0" />
            <div>
              <h3 className="text-sm font-semibold text-white">Random Forest ML Threat Detection Status</h3>
              {activeModel ? (
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-300 mt-1">
                  <span className="font-mono text-cyan-300">{activeModel.modelVersion}</span>
                  <span className="text-slate-600">·</span>
                  <span>Accuracy: <strong className="font-mono tabular-nums text-emerald-400">{(activeModel.accuracy * 100).toFixed(1)}%</strong></span>
                  <span className="text-slate-600">·</span>
                  <span>Macro F1: <strong className="font-mono tabular-nums text-white">{(activeModel.f1Macro * 100).toFixed(1)}%</strong></span>
                  <span className="text-slate-600">·</span>
                  <span>ROC-AUC: <strong className="font-mono tabular-nums text-white">{activeModel.rocAucOvr.toFixed(3)}</strong></span>
                  <span className="text-slate-600">·</span>
                  <span>FPR: <strong className="font-mono tabular-nums text-amber-300">{(activeModel.falsePositiveRate * 100).toFixed(2)}%</strong></span>
                </div>
              ) : (
                <p className="text-xs text-amber-300 mt-1">
                  Model not trained. No ML predictions can be executed until the Random Forest classifier is trained on labeled data.
                </p>
              )}
            </div>
          </div>
          <button
            onClick={() => onNavigate('performance')}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-[#253B63] bg-[#101C33] hover:bg-[#172847] text-slate-200 whitespace-nowrap self-start md:self-auto"
          >
            {activeModel ? 'Inspect Evaluation Metrics' : 'Train ML Model'}
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      {/* Charts Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Chart 1: Threat Category Distribution */}
        <div className="p-5 rounded-lg bg-[#0C1526] border border-[#1D2F4F]">
          <h3 className="text-sm font-semibold text-white">Threat Category Distribution</h3>
          <p className="text-xs text-slate-400 mt-0.5 mb-4">ML predicted classes across stored security events</p>
          {threatDistribution.length === 0 ? (
            <div className="h-56 flex items-center justify-center text-xs text-slate-500">
              No ML predictions recorded yet. Run Threat Detection to populate distribution.
            </div>
          ) : (
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={threatDistribution}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1D2F4F" />
                  <XAxis dataKey="name" stroke="#94A3B8" fontSize={11} />
                  <YAxis stroke="#94A3B8" fontSize={11} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{ backgroundColor: '#0A1221', borderColor: '#253B63', fontSize: '12px', color: '#E2E8F0' }}
                  />
                  <Bar dataKey="count" name="Events" radius={[4, 4, 0, 0]}>
                    {threatDistribution.map((entry) => (
                      <Cell
                        key={entry.name}
                        fill={entry.name.toUpperCase() === 'BENIGN' ? '#10B981' : '#3B82F6'}
                      />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        {/* Chart 2: Daily Security Event Trends */}
        <div className="p-5 rounded-lg bg-[#0C1526] border border-[#1D2F4F]">
          <h3 className="text-sm font-semibold text-white">Daily Security Event Trends</h3>
          <p className="text-xs text-slate-400 mt-0.5 mb-4">Normal, suspicious, and unclassified event volume by event date</p>
          {dailyTrends.length === 0 ? (
            <div className="h-56 flex items-center justify-center text-xs text-slate-500">
              No event timestamps available yet.
            </div>
          ) : (
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={dailyTrends}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1D2F4F" />
                  <XAxis dataKey="date" stroke="#94A3B8" fontSize={11} />
                  <YAxis stroke="#94A3B8" fontSize={11} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{ backgroundColor: '#0A1221', borderColor: '#253B63', fontSize: '12px', color: '#E2E8F0' }}
                  />
                  <Legend wrapperStyle={{ fontSize: '11px' }} />
                  <Area type="monotone" dataKey="normal" stackId="1" stroke="#10B981" fill="#10B981" fillOpacity={0.28} name="Normal" />
                  <Area type="monotone" dataKey="suspicious" stackId="1" stroke="#EF4444" fill="#EF4444" fillOpacity={0.35} name="Suspicious" />
                  <Area type="monotone" dataKey="unclassified" stackId="1" stroke="#64748B" fill="#64748B" fillOpacity={0.2} name="Unclassified" />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        {/* Chart 3: Normal vs Suspicious Events */}
        <div className="p-5 rounded-lg bg-[#0C1526] border border-[#1D2F4F]">
          <h3 className="text-sm font-semibold text-white">Normal vs. Suspicious Classification Split</h3>
          <p className="text-xs text-slate-400 mt-0.5 mb-4">Binary posture across all ingested telemetry</p>
          <div className="h-52">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={normalVsSuspicious} layout="vertical">
                <CartesianGrid strokeDasharray="3 3" stroke="#1D2F4F" />
                <XAxis type="number" stroke="#94A3B8" fontSize={11} allowDecimals={false} />
                <YAxis dataKey="name" type="category" stroke="#94A3B8" fontSize={11} width={90} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#0A1221', borderColor: '#253B63', fontSize: '12px', color: '#E2E8F0' }}
                />
                <Bar dataKey="count" name="Events" radius={[0, 4, 4, 0]}>
                  {normalVsSuspicious.map((entry) => (
                    <Cell key={entry.name} fill={entry.color} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Chart 4: Risk-Level Distribution */}
        <div className="p-5 rounded-lg bg-[#0C1526] border border-[#1D2F4F]">
          <h3 className="text-sm font-semibold text-white">Incident Risk-Level Distribution</h3>
          <p className="text-xs text-slate-400 mt-0.5 mb-4">Composite Risk Score (0-100) tiers across AI investigations</p>
          <div className="h-52">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={riskDistribution}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1D2F4F" />
                <XAxis dataKey="level" stroke="#94A3B8" fontSize={11} />
                <YAxis stroke="#94A3B8" fontSize={11} allowDecimals={false} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#0A1221', borderColor: '#253B63', fontSize: '12px', color: '#E2E8F0' }}
                />
                <Bar dataKey="count" name="Incidents" radius={[4, 4, 0, 0]}>
                  {riskDistribution.map((entry) => (
                    <Cell key={entry.level} fill={riskColors[entry.level] || '#3B82F6'} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Bottom Tables: Recent Security Alerts & Recent AI Investigations */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        <div className="rounded-lg bg-[#0C1526] border border-[#1D2F4F] overflow-hidden">
          <div className="px-5 py-4 border-b border-[#1D2F4F] flex items-center justify-between">
            <div className="flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-red-400" />
              <h3 className="text-sm font-semibold text-white">Recent Suspicious Alerts</h3>
            </div>
            <button
              onClick={() => onNavigate('detection')}
              className="text-xs text-cyan-400 hover:text-cyan-300 whitespace-nowrap"
            >
              View All Detections
            </button>
          </div>
          {recentAlerts.length === 0 ? (
            <div className="p-6 text-xs text-slate-500">
              No suspicious ML detections recorded yet.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-[#09111F] text-slate-400 border-b border-[#1D2F4F]">
                  <tr>
                    <th className="py-2.5 px-4 font-medium">Source IP</th>
                    <th className="py-2.5 px-4 font-medium">Dest Port</th>
                    <th className="py-2.5 px-4 font-medium">Prediction</th>
                    <th className="py-2.5 px-4 font-medium">Origin</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#16243E]">
                  {recentAlerts.map((alert) => (
                    <tr key={alert.id} className="hover:bg-[#101C33] transition-colors">
                      <td className="py-2.5 px-4 font-mono tabular-nums text-slate-200">{alert.sourceIp}</td>
                      <td className="py-2.5 px-4 font-mono tabular-nums text-slate-300">
                        {alert.protocol}/{alert.destinationPort}
                      </td>
                      <td className="py-2.5 px-4">
                        <ThreatClassLabel label={alert.predictedClass} />
                      </td>
                      <td className="py-2.5 px-4">
                        <DataOriginText isSynthetic={alert.isSynthetic} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="rounded-lg bg-[#0C1526] border border-[#1D2F4F] overflow-hidden">
          <div className="px-5 py-4 border-b border-[#1D2F4F] flex items-center justify-between">
            <h3 className="text-sm font-semibold text-white">Recent AI Investigations</h3>
            <button
              onClick={() => onNavigate('reports')}
              className="text-xs text-cyan-400 hover:text-cyan-300 whitespace-nowrap"
            >
              Open Incident Reports
            </button>
          </div>
          {recentInvestigations.length === 0 ? (
            <div className="p-6 text-xs text-slate-500">
              No multi-agent investigations completed yet.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-[#09111F] text-slate-400 border-b border-[#1D2F4F]">
                  <tr>
                    <th className="py-2.5 px-4 font-medium">Incident</th>
                    <th className="py-2.5 px-4 font-medium">Category</th>
                    <th className="py-2.5 px-4 font-medium">Risk</th>
                    <th className="py-2.5 px-4 font-medium">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#16243E]">
                  {recentInvestigations.map((inc) => (
                    <tr
                      key={inc.id}
                      onClick={() => onInspectIncident(inc.id)}
                      className="hover:bg-[#101C33] cursor-pointer transition-colors"
                    >
                      <td className="py-2.5 px-4 font-mono tabular-nums text-cyan-300">{inc.incidentCode}</td>
                      <td className="py-2.5 px-4">
                        <ThreatClassLabel label={inc.predictedThreatCategory} />
                      </td>
                      <td className="py-2.5 px-4">
                        <div className="flex items-center gap-2">
                          <span className="font-mono tabular-nums text-white">{inc.riskScore}</span>
                          <RiskLevelLabel level={inc.riskLevel} />
                        </div>
                      </td>
                      <td className="py-2.5 px-4 text-slate-300 capitalize">
                        {inc.analystStatus.replace('_', ' ')}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
