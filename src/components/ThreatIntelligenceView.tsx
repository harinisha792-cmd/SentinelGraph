import React, { useState } from 'react';
import { Search, BookOpen, AlertTriangle } from 'lucide-react';
import { apiFetch } from '../utils/api';
import type { NavPage, RagDocument, RetrievedCitation } from '../types/soc';

interface ThreatIntelligenceViewProps {
  documents: RagDocument[];
  onNavigate: (page: NavPage) => void;
}

interface RagResponse {
  query: string;
  answer: string;
  insufficientEvidence: boolean;
  citations: RetrievedCitation[];
  modelUsed: string;
}

export const ThreatIntelligenceView: React.FC<ThreatIntelligenceViewProps> = ({ documents, onNavigate }) => {
  const [query, setQuery] = useState('');
  const [topK, setTopK] = useState(4);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [ragResult, setRagResult] = useState<RagResponse | null>(null);
  const [searchResults, setSearchResults] = useState<RetrievedCitation[] | null>(null);

  const handleAskGeminiRag = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!query.trim()) return;
    setBusy(true);
    setError(null);
    setSearchResults(null);
    try {
      const res = await apiFetch<RagResponse>('/api/rag/query', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ query: query.trim(), topK }),
      });
      setRagResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'RAG query failed.');
    } finally {
      setBusy(false);
    }
  };

  const handleVectorSearchOnly = async () => {
    if (!query.trim()) return;
    setBusy(true);
    setError(null);
    setRagResult(null);
    try {
      const res = await apiFetch<{ results: RetrievedCitation[] }>('/api/rag/search', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ query: query.trim(), topK }),
      });
      setSearchResults(res.results);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Vector search failed.');
    } finally {
      setBusy(false);
    }
  };

  const activeCitations = ragResult?.citations || searchResults || [];

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-white tracking-tight">Threat Intelligence (RAG)</h2>
          <p className="text-sm text-slate-400 mt-0.5">
            Semantic similarity search and Gemini answers strictly grounded in uploaded cybersecurity documentation
          </p>
        </div>
        <button
          onClick={() => onNavigate('knowledge')}
          className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-md bg-[#101C33] hover:bg-[#172847] border border-[#253B63] text-cyan-300 whitespace-nowrap self-start sm:self-auto"
        >
          <BookOpen className="w-3.5 h-3.5" />
          Manage Knowledge Base ({documents.length})
        </button>
      </div>

      {documents.length === 0 && (
        <div className="p-4 rounded-md bg-amber-950/40 border border-amber-500/40 text-xs text-amber-200 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <span>
            The Knowledge Base currently has zero documents. Upload PDF/TXT manuals or load the built-in NIST/MITRE/OWASP excerpts before querying.
          </span>
          <button
            onClick={() => onNavigate('knowledge')}
            className="px-3 py-1.5 rounded bg-amber-600 hover:bg-amber-500 text-white whitespace-nowrap self-start sm:self-auto"
          >
            Add Documents
          </button>
        </div>
      )}

      <form onSubmit={handleAskGeminiRag} className="p-5 rounded-lg bg-[#0C1526] border border-[#1D2F4F] space-y-4">
        <div className="flex flex-col md:flex-row gap-3">
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Ask e.g. 'What containment steps apply to SSH brute force T1110 before blocking an IP?'"
              className="w-full pl-9 pr-3 py-2 text-xs rounded-md bg-[#09111F] border border-[#1D2F4F] text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500"
            />
          </div>
          <select
            value={topK}
            onChange={(e) => setTopK(Number(e.target.value))}
            className="rounded-md bg-[#09111F] border border-[#1D2F4F] px-3 py-2 text-xs text-slate-200"
          >
            <option value={3}>Top 3 Chunks</option>
            <option value={4}>Top 4 Chunks</option>
            <option value={6}>Top 6 Chunks</option>
          </select>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-400">
            <span>Sample queries:</span>
            {[
              'SSH brute force T1110 mitigation',
              'SYN flood DoS indicators',
              'NIST host containment approval',
            ].map((sample) => (
              <button
                key={sample}
                type="button"
                onClick={() => setQuery(sample)}
                className="underline decoration-slate-600 hover:text-cyan-300"
              >
                {sample}
              </button>
            ))}
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={busy || !query.trim()}
              onClick={handleVectorSearchOnly}
              className="px-3.5 py-2 text-xs font-medium rounded-md bg-[#101C33] hover:bg-[#172847] disabled:opacity-50 border border-[#253B63] text-slate-200 whitespace-nowrap"
            >
              Semantic Search Only
            </button>
            <button
              type="submit"
              disabled={busy || !query.trim()}
              className="px-4 py-2 text-xs font-medium rounded-md bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white whitespace-nowrap"
            >
              {busy ? 'Retrieving...' : 'Ask Grounded Gemini RAG'}
            </button>
          </div>
        </div>
      </form>

      {error && (
        <div className="p-4 rounded-md bg-red-950/40 border border-red-500/40 text-xs text-red-200">{error}</div>
      )}

      {ragResult && (
        <div className="p-5 rounded-lg bg-[#0C1526] border border-[#1D2F4F] space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-white">Grounded Intelligence Answer</h3>
            <span className="text-xs font-mono text-slate-400">Model: {ragResult.modelUsed}</span>
          </div>

          {ragResult.insufficientEvidence && (
            <div className="p-3 rounded bg-amber-950/35 border border-amber-500/40 text-xs text-amber-200 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
              <span>Evidence Gap Detected: Retrieved documents were insufficient to fully answer this query.</span>
            </div>
          )}

          <div className="text-xs text-slate-200 leading-relaxed whitespace-pre-wrap">{ragResult.answer}</div>
        </div>
      )}

      {/* Retrieved Evidence Cards */}
      {(ragResult || searchResults) && (
        <div className="space-y-3">
          <h3 className="text-sm font-semibold text-white">
            Retrieved Document Evidence ({activeCitations.length})
          </h3>
          {activeCitations.length === 0 ? (
            <div className="p-6 rounded-lg bg-[#0C1526] border border-[#1D2F4F] text-xs text-slate-400">
              No document chunks matched your query above the similarity threshold.
            </div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {activeCitations.map((cit) => (
                <div key={cit.chunkId} className="p-4 rounded-lg bg-[#0C1526] border border-[#1D2F4F] space-y-2">
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <p className="text-xs font-semibold text-cyan-300">{cit.documentName}</p>
                      <p className="text-[11px] text-slate-400 mt-0.5">
                        {cit.category} · Page {cit.pageNumber} · Chunk #{cit.chunkIndex + 1}
                      </p>
                    </div>
                    <span className="font-mono tabular-nums text-xs text-emerald-400 shrink-0">
                      {(cit.similarityScore * 100).toFixed(1)}% match
                    </span>
                  </div>
                  <p className="text-xs text-slate-300 leading-relaxed bg-[#09111F] p-3 rounded border border-[#16243E]">
                    {cit.excerpt}
                  </p>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
};
