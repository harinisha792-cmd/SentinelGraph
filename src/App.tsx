import React, { useCallback, useEffect, useState } from 'react';
import {
  LayoutDashboard,
  UploadCloud,
  Radar,
  Bot,
  SearchCode,
  FileText,
  BookOpen,
  BarChart3,
  Settings,
  Menu,
  X,
  RefreshCw,
} from 'lucide-react';
import { apiFetch } from './utils/api';
import type {
  DashboardPayload,
  IncidentReport,
  LogBatch,
  NavPage,
  RagDocument,
  SecurityEvent,
  SocRole,
  TrainedModelSummary,
} from './types/soc';
import { DashboardView } from './components/DashboardView';
import { LogUploadView } from './components/LogUploadView';
import { ThreatDetectionView } from './components/ThreatDetectionView';
import { AiInvestigationView } from './components/AiInvestigationView';
import { ThreatIntelligenceView } from './components/ThreatIntelligenceView';
import { IncidentReportsView } from './components/IncidentReportsView';
import { KnowledgeBaseView } from './components/KnowledgeBaseView';
import { ModelPerformanceView } from './components/ModelPerformanceView';
import { SettingsView } from './components/SettingsView';

const NAV_ITEMS: Array<{ id: NavPage; label: string; icon: React.ComponentType<{ className?: string }> }> = [
  { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { id: 'upload', label: 'Upload Security Logs', icon: UploadCloud },
  { id: 'detection', label: 'Threat Detection', icon: Radar },
  { id: 'investigation', label: 'AI Investigation', icon: Bot },
  { id: 'intelligence', label: 'Threat Intelligence (RAG)', icon: SearchCode },
  { id: 'reports', label: 'Incident Reports', icon: FileText },
  { id: 'knowledge', label: 'Knowledge Base', icon: BookOpen },
  { id: 'performance', label: 'Model Performance', icon: BarChart3 },
  { id: 'settings', label: 'Settings', icon: Settings },
];

export default function App() {
  const [activePage, setActivePage] = useState<NavPage>('dashboard');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [loading, setLoading] = useState(true);

  const [dashboard, setDashboard] = useState<DashboardPayload | null>(null);
  const [batches, setBatches] = useState<LogBatch[]>([]);
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [activeModel, setActiveModel] = useState<TrainedModelSummary | null>(null);
  const [documents, setDocuments] = useState<RagDocument[]>([]);
  const [incidents, setIncidents] = useState<IncidentReport[]>([]);

  const [selectedEventId, setSelectedEventId] = useState<string | null>(null);
  const [selectedIncidentId, setSelectedIncidentId] = useState<string | null>(null);

  const [role, setRole] = useState<SocRole>('analyst');
  const [roleLabel, setRoleLabel] = useState('SOC Analyst');
  const [adminConfigured, setAdminConfigured] = useState(false);
  const [geminiConfigured, setGeminiConfigured] = useState(false);
  const [mlRuntime, setMlRuntime] = useState('In-Process TypeScript Random Forest Engine');

  const refreshAll = useCallback(async () => {
    setLoading(true);
    try {
      const [healthRes, sessionRes, dashRes, logsRes, mlRes, docsRes, incRes] = await Promise.all([
        apiFetch<{ geminiConfigured: boolean; mlRuntime: string; adminConfigured: boolean }>('/api/health'),
        apiFetch<{ role: SocRole; label: string }>('/api/auth/session'),
        apiFetch<DashboardPayload>('/api/dashboard'),
        apiFetch<{ batches: LogBatch[]; events: SecurityEvent[] }>('/api/logs'),
        apiFetch<{ trained: boolean; model?: TrainedModelSummary }>('/api/ml/status'),
        apiFetch<{ documents: RagDocument[] }>('/api/rag/documents'),
        apiFetch<{ incidents: IncidentReport[] }>('/api/incidents'),
      ]);

      setGeminiConfigured(healthRes.geminiConfigured);
      setMlRuntime(healthRes.mlRuntime);
      setAdminConfigured(healthRes.adminConfigured);
      setRole(sessionRes.role);
      setRoleLabel(sessionRes.label);
      setDashboard(dashRes);
      setBatches(logsRes.batches);
      setEvents(logsRes.events);
      setActiveModel(mlRes.trained && mlRes.model ? mlRes.model : null);
      setDocuments(docsRes.documents);
      setIncidents(incRes.incidents);
    } catch (err) {
      console.error('Failed to refresh SOC workspace:', err);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refreshAll();
  }, [refreshAll]);

  const navigate = (page: NavPage) => {
    setActivePage(page);
    setMobileMenuOpen(false);
  };

  const handleSelectEventForInvestigation = (eventId: string) => {
    setSelectedEventId(eventId);
    setActivePage('investigation');
  };

  const handleInspectIncident = (incidentId: string) => {
    setSelectedIncidentId(incidentId);
    setActivePage('reports');
  };

  const activeNavTitle = NAV_ITEMS.find((item) => item.id === activePage)?.label || 'Dashboard';

  return (
    <div className="min-h-screen bg-[#070D1A] text-slate-100 flex">
      {/* Desktop Sidebar (256px) */}
      <aside className="hidden lg:flex lg:w-64 lg:flex-col lg:fixed lg:inset-y-0 bg-[#0A1221] border-r border-[#1D2F4F]">
        <div className="px-5 py-5 border-b border-[#1D2F4F]">
          <h1 className="text-base font-bold text-white tracking-tight leading-snug">
            SentinelGraph SOC
          </h1>
          <p className="text-[11px] text-cyan-400/90 mt-1 leading-tight">
            AI Threat Analysis · ML &amp; RAG
          </p>
        </div>

        <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activePage === item.id;
            return (
              <button
                key={item.id}
                onClick={() => navigate(item.id)}
                className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-md text-xs font-medium transition-colors text-left ${
                  active
                    ? 'bg-blue-600/20 text-cyan-300 border border-blue-500/40'
                    : 'text-slate-400 hover:text-slate-100 hover:bg-[#101C33] border border-transparent'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span className="truncate">{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="px-4 py-3.5 border-t border-[#1D2F4F] text-[11px] text-slate-400 space-y-1">
          <div className="flex items-center justify-between">
            <span>Operator</span>
            <span className="text-slate-200 font-medium">{roleLabel}</span>
          </div>
          <div className="flex items-center justify-between">
            <span>ML Classifier</span>
            <span className={activeModel ? 'text-emerald-400' : 'text-amber-400'}>
              {activeModel ? 'Trained' : 'Untrained'}
            </span>
          </div>
        </div>
      </aside>

      {/* Mobile Navigation Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="fixed inset-0 bg-black/70" onClick={() => setMobileMenuOpen(false)} />
          <aside className="relative w-64 max-w-[80vw] bg-[#0A1221] border-r border-[#1D2F4F] flex flex-col z-10">
            <div className="px-4 py-4 border-b border-[#1D2F4F] flex items-center justify-between">
              <span className="text-sm font-bold text-white">SentinelGraph SOC</span>
              <button
                onClick={() => setMobileMenuOpen(false)}
                className="p-1.5 text-slate-400 hover:text-white"
                aria-label="Close menu"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                const active = activePage === item.id;
                return (
                  <button
                    key={item.id}
                    onClick={() => navigate(item.id)}
                    className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-md text-xs font-medium text-left ${
                      active
                        ? 'bg-blue-600/20 text-cyan-300 border border-blue-500/40'
                        : 'text-slate-400 hover:text-slate-100'
                    }`}
                  >
                    <Icon className="w-4 h-4 shrink-0" />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </nav>
          </aside>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 lg:pl-64 flex flex-col min-w-0">
        {/* Top Bar (3-zone contract) */}
        <header className="sticky top-0 z-30 h-14 px-4 sm:px-6 bg-[#070D1A]/95 backdrop-blur border-b border-[#1D2F4F] flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-1.5 rounded-md text-slate-300 hover:bg-[#101C33]"
              aria-label="Open navigation"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center gap-2 text-xs text-slate-400 truncate">
              <span className="hidden sm:inline text-slate-500">AI Cybersecurity Threat Analysis Agent</span>
              <span className="hidden sm:inline text-slate-600">/</span>
              <span className="font-medium text-slate-100 truncate">{activeNavTitle}</span>
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            <button
              onClick={refreshAll}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-[#1D2F4F] bg-[#0C1526] hover:bg-[#12203A] text-slate-300 whitespace-nowrap"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              Refresh
            </button>
          </div>
        </header>

        {/* Page Viewport */}
        <main className="flex-1 p-4 sm:p-6 max-w-[1440px] w-full mx-auto">
          {activePage === 'dashboard' && (
            <DashboardView
              data={dashboard}
              loading={loading}
              onNavigate={navigate}
              onInspectIncident={handleInspectIncident}
            />
          )}

          {activePage === 'upload' && (
            <LogUploadView
              batches={batches}
              events={events}
              role={role}
              onRefresh={refreshAll}
              onNavigate={navigate}
            />
          )}

          {activePage === 'detection' && (
            <ThreatDetectionView
              events={events}
              activeModel={activeModel}
              role={role}
              onRefresh={refreshAll}
              onNavigate={navigate}
              onSelectEventForInvestigation={handleSelectEventForInvestigation}
            />
          )}

          {activePage === 'investigation' && (
            <AiInvestigationView
              events={events}
              selectedEventId={selectedEventId}
              onSelectEventId={setSelectedEventId}
              activeModel={activeModel}
              role={role}
              onRefresh={refreshAll}
              onNavigate={navigate}
            />
          )}

          {activePage === 'intelligence' && (
            <ThreatIntelligenceView documents={documents} onNavigate={navigate} />
          )}

          {activePage === 'reports' && (
            <IncidentReportsView
              incidents={incidents}
              selectedIncidentId={selectedIncidentId}
              onSelectIncidentId={setSelectedIncidentId}
              role={role}
              onRefresh={refreshAll}
            />
          )}

          {activePage === 'knowledge' && (
            <KnowledgeBaseView documents={documents} role={role} onRefresh={refreshAll} />
          )}

          {activePage === 'performance' && (
            <ModelPerformanceView activeModel={activeModel} role={role} onRefresh={refreshAll} />
          )}

          {activePage === 'settings' && (
            <SettingsView
              role={role}
              roleLabel={roleLabel}
              adminConfigured={adminConfigured}
              geminiConfigured={geminiConfigured}
              mlRuntime={mlRuntime}
              onAdminConfigured={() => setAdminConfigured(true)}
              onRoleChanged={(nextRole, nextLabel) => {
                setRole(nextRole);
                setRoleLabel(nextLabel);
              }}
            />
          )}
        </main>
      </div>
    </div>
  );
}
