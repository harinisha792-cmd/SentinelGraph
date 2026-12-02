import React, { useState } from 'react';
import { BookOpen, UploadCloud, Trash2, CheckCircle2 } from 'lucide-react';
import { apiFetch } from '../utils/api';
import type { RagDocument, SocRole } from '../types/soc';

interface KnowledgeBaseViewProps {
  documents: RagDocument[];
  role: SocRole;
  onRefresh: () => Promise<void>;
}

export const KnowledgeBaseView: React.FC<KnowledgeBaseViewProps> = ({ documents, role, onRefresh }) => {
  const [file, setFile] = useState<File | null>(null);
  const [category, setCategory] = useState('NIST');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  const isReadOnly = role === 'viewer';

  const handleUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!file) {
      setError('Select a PDF, TXT, or MD cybersecurity document to ingest.');
      return;
    }
    setBusy(true);
    setError(null);
    setStatusMsg(null);
    try {
      const formData = new FormData();
      formData.append('file', file);
      formData.append('category', category);
      const res = await apiFetch<{
        document: { filename: string; chunkCount: number; pageCount: number; embeddingModel: string };
      }>('/api/rag/upload', {
        method: 'POST',
        body: formData,
      });
      setStatusMsg(
        `Ingested "${res.document.filename}" (${res.document.pageCount} page(s), ${res.document.chunkCount} chunks) using ${res.document.embeddingModel}.`
      );
      setFile(null);
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Document ingestion failed.');
    } finally {
      setBusy(false);
    }
  };

  const handleSeedRefs = async () => {
    setBusy(true);
    setError(null);
    setStatusMsg(null);
    try {
      const res = await apiFetch<{ ingested: Array<{ filename: string; chunkCount: number }> }>(
        '/api/rag/seed-standard-docs',
        { method: 'POST' }
      );
      if (res.ingested.length === 0) {
        setStatusMsg('Built-in NIST, MITRE ATT&CK, and OWASP reference documents are already indexed.');
      } else {
        setStatusMsg(`Indexed ${res.ingested.length} built-in reference document(s) into the vector store.`);
      }
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load reference documents.');
    } finally {
      setBusy(false);
    }
  };

  const handleDelete = async (id: string) => {
    setError(null);
    try {
      await apiFetch(`/api/rag/documents/${id}`, { method: 'DELETE' });
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Delete failed.');
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-white tracking-tight">Cybersecurity Knowledge Base</h2>
          <p className="text-sm text-slate-400 mt-0.5">
            Ingest PDF and TXT guidelines (NIST, MITRE ATT&amp;CK, OWASP, IR playbooks) into the RAG vector index
          </p>
        </div>
        <button
          disabled={busy || isReadOnly}
          onClick={handleSeedRefs}
          className="px-4 py-2 text-xs font-medium rounded-md bg-[#101C33] hover:bg-[#172847] disabled:opacity-50 border border-[#253B63] text-cyan-300 whitespace-nowrap self-start sm:self-auto"
        >
          Load Built-in NIST / MITRE / OWASP Corpus
        </button>
      </div>

      {error && (
        <div className="p-4 rounded-md bg-red-950/40 border border-red-500/40 text-xs text-red-200">{error}</div>
      )}
      {statusMsg && (
        <div className="p-4 rounded-md bg-emerald-950/35 border border-emerald-500/40 text-xs text-emerald-200 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{statusMsg}</span>
        </div>
      )}

      <form onSubmit={handleUpload} className="p-5 rounded-lg bg-[#0C1526] border border-[#1D2F4F] space-y-4">
        <h3 className="text-sm font-semibold text-white">Upload Security Guideline Document</h3>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 items-end">
          <div className="md:col-span-2">
            <label className="block text-xs text-slate-300 mb-1.5">Document File (PDF, TXT, MD up to 15 MB)</label>
            <div className="flex items-center gap-3 p-3 rounded-md bg-[#09111F] border border-[#1D2F4F]">
              <UploadCloud className="w-5 h-5 text-cyan-400 shrink-0" />
              <input
                type="file"
                accept=".pdf,.txt,.md"
                disabled={busy || isReadOnly}
                onChange={(e) => setFile(e.target.files?.[0] || null)}
                className="text-xs text-slate-300 file:mr-3 file:py-1 file:px-3 file:rounded file:border-0 file:text-xs file:font-medium file:bg-blue-600 file:text-white cursor-pointer"
              />
            </div>
          </div>

          <div>
            <label className="block text-xs text-slate-300 mb-1.5">Framework Category</label>
            <select
              value={category}
              onChange={(e) => setCategory(e.target.value)}
              className="w-full rounded-md bg-[#09111F] border border-[#1D2F4F] px-3 py-2.5 text-xs text-slate-200"
            >
              <option value="NIST">NIST Guidelines</option>
              <option value="MITRE ATT&CK">MITRE ATT&amp;CK</option>
              <option value="OWASP">OWASP Documentation</option>
              <option value="Incident Response">Incident Response Manual</option>
              <option value="SOC Playbook">Internal SOC Playbook</option>
            </select>
          </div>
        </div>

        <div className="flex items-center justify-between gap-4">
          <span className="text-xs text-slate-500">
            Pipeline: Extraction → Cleaning → Overlapping Chunking → Embedding Generation → Vector Storage
          </span>
          <button
            type="submit"
            disabled={busy || isReadOnly || !file}
            className="px-4 py-2 text-xs font-medium rounded-md bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white whitespace-nowrap"
          >
            {busy ? 'Processing & Embedding...' : 'Ingest Document'}
          </button>
        </div>
      </form>

      <div className="rounded-lg bg-[#0C1526] border border-[#1D2F4F] overflow-hidden">
        <div className="px-5 py-3.5 border-b border-[#1D2F4F] flex items-center gap-2">
          <BookOpen className="w-4 h-4 text-cyan-400" />
          <h3 className="text-sm font-semibold text-white">Indexed Knowledge Base Documents ({documents.length})</h3>
        </div>
        {documents.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-400">
            No documents indexed yet. Upload a PDF/TXT manual above or load the built-in reference corpus.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#09111F] text-slate-400 border-b border-[#1D2F4F]">
                <tr>
                  <th className="py-2.5 px-4 font-medium">Document Name</th>
                  <th className="py-2.5 px-4 font-medium">Category</th>
                  <th className="py-2.5 px-4 font-medium">Format</th>
                  <th className="py-2.5 px-4 font-medium text-right">Pages</th>
                  <th className="py-2.5 px-4 font-medium text-right">Chunks</th>
                  <th className="py-2.5 px-4 font-medium">Embedding Model</th>
                  <th className="py-2.5 px-4 font-medium">Indexed At</th>
                  {role === 'admin' && <th className="py-2.5 px-4 font-medium text-right">Action</th>}
                </tr>
              </thead>
              <tbody className="divide-y divide-[#16243E]">
                {documents.map((doc) => (
                  <tr key={doc.id} className="hover:bg-[#101C33]">
                    <td className="py-2.5 px-4 font-mono text-slate-200">{doc.filename}</td>
                    <td className="py-2.5 px-4 text-cyan-300">{doc.category}</td>
                    <td className="py-2.5 px-4 font-mono text-slate-400">{doc.doc_type}</td>
                    <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-300">{doc.page_count}</td>
                    <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-300">{doc.chunk_count}</td>
                    <td className="py-2.5 px-4 font-mono text-[11px] text-slate-400">{doc.embedding_model}</td>
                    <td className="py-2.5 px-4 font-mono tabular-nums text-slate-400">
                      {new Date(doc.created_at).toLocaleString()}
                    </td>
                    {role === 'admin' && (
                      <td className="py-2.5 px-4 text-right">
                        <button
                          onClick={() => handleDelete(doc.id)}
                          className="inline-flex items-center gap-1 text-red-400 hover:text-red-300"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                          Remove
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
    </div>
  );
};
