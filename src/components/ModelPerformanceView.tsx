import React, { useState } from 'react';
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { Cpu, AlertTriangle, CheckCircle2 } from 'lucide-react';
import { apiFetch } from '../utils/api';
import type { SocRole, TrainedModelSummary } from '../types/soc';

interface ModelPerformanceViewProps {
  activeModel: TrainedModelSummary | null;
  role: SocRole;
  onRefresh: () => Promise<void>;
}

export const ModelPerformanceView: React.FC<ModelPerformanceViewProps> = ({
  activeModel,
  role,
  onRefresh,
}) => {
  const [nEstimators, setNEstimators] = useState(30);
  const [maxDepth, setMaxDepth] = useState(9);
  const [testSize, setTestSize] = useState(0.25);
  const [balanced, setBalanced] = useState(true);
  const [customCsv, setCustomCsv] = useState<File | null>(null);
  const [training, setTraining] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  const isReadOnly = role === 'viewer';

  const handleTrainModel = async (e: React.FormEvent) => {
    e.preventDefault();
    setTraining(true);
    setError(null);
    setSuccessMsg(null);
    try {
      let res: { model: TrainedModelSummary };
      if (customCsv) {
        const fd = new FormData();
        fd.append('dataset', customCsv);
        fd.append('nEstimators', String(nEstimators));
        fd.append('maxDepth', String(maxDepth));
        fd.append('testSize', String(testSize));
        fd.append('classWeightBalanced', String(balanced));
        res = await apiFetch<{ model: TrainedModelSummary }>('/api/ml/train', {
          method: 'POST',
          body: fd,
        });
      } else {
        res = await apiFetch<{ model: TrainedModelSummary }>('/api/ml/train', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            nEstimators,
            maxDepth,
            testSize,
            classWeightBalanced: balanced,
          }),
        });
      }
      setSuccessMsg(
        `Trained ${res.model.modelVersion} on ${res.model.datasetRows} flows (${res.model.trainRows} train / ${res.model.testRows} test). Test Accuracy: ${(res.model.accuracy * 100).toFixed(2)}%.`
      );
      setCustomCsv(null);
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Model training failed.');
    } finally {
      setTraining(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-semibold text-white tracking-tight">ML Model Training &amp; Performance</h2>
        <p className="text-sm text-slate-400 mt-0.5">
          Real Random Forest training, stratified evaluation, confusion matrix, ROC-AUC, and class-wise metrics
        </p>
      </div>

      {/* Training Controls Card */}
      <form onSubmit={handleTrainModel} className="p-5 rounded-lg bg-[#0C1526] border border-[#1D2F4F] space-y-4">
        <div className="flex items-center justify-between gap-4">
          <h3 className="text-sm font-semibold text-white">Train Random Forest Threat Classifier</h3>
          <span className="text-xs text-slate-400">Dataset: CICIDS2017-schema flows or custom labeled CSV</span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4">
          <div>
            <label className="block text-xs text-slate-300 mb-1">Trees (n_estimators)</label>
            <input
              type="number"
              min={5}
              max={80}
              value={nEstimators}
              onChange={(e) => setNEstimators(Number(e.target.value))}
              className="w-full rounded-md bg-[#09111F] border border-[#1D2F4F] px-3 py-2 text-xs font-mono text-slate-200"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-300 mb-1">Max Tree Depth</label>
            <input
              type="number"
              min={3}
              max={16}
              value={maxDepth}
              onChange={(e) => setMaxDepth(Number(e.target.value))}
              className="w-full rounded-md bg-[#09111F] border border-[#1D2F4F] px-3 py-2 text-xs font-mono text-slate-200"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-300 mb-1">Test Split Ratio</label>
            <select
              value={testSize}
              onChange={(e) => setTestSize(Number(e.target.value))}
              className="w-full rounded-md bg-[#09111F] border border-[#1D2F4F] px-3 py-2 text-xs font-mono text-slate-200"
            >
              <option value={0.2}>0.20 (80/20)</option>
              <option value={0.25}>0.25 (75/25)</option>
              <option value={0.3}>0.30 (70/30)</option>
            </select>
          </div>
          <div>
            <label className="block text-xs text-slate-300 mb-1">Optional Custom Labeled CSV</label>
            <input
              type="file"
              accept=".csv"
              disabled={isReadOnly || training}
              onChange={(e) => setCustomCsv(e.target.files?.[0] || null)}
              className="w-full text-[11px] text-slate-300 file:mr-2 file:py-1.5 file:px-2.5 file:rounded file:border-0 file:bg-[#101C33] file:text-cyan-300"
            />
          </div>
          <div className="flex items-end">
            <label className="flex items-center gap-2 text-xs text-slate-300 pb-2 cursor-pointer">
              <input
                type="checkbox"
                checked={balanced}
                onChange={(e) => setBalanced(e.target.checked)}
              />
              Class Imbalance Weighting
            </label>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-4 pt-1">
          <span className="text-xs text-slate-500">
            Default training uses the curated 1,220-flow CICIDS2017-schema dataset (BENIGN, DDoS, PortScan, BruteForce, WebAttack).
          </span>
          <button
            type="submit"
            disabled={training || isReadOnly}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-md bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white whitespace-nowrap"
          >
            <Cpu className="w-3.5 h-3.5" />
            {training ? 'Training & Evaluating...' : activeModel ? 'Retrain Random Forest Model' : 'Train Random Forest Model'}
          </button>
        </div>
      </form>

      {error && (
        <div className="p-4 rounded-md bg-red-950/40 border border-red-500/40 text-xs text-red-200">{error}</div>
      )}
      {successMsg && (
        <div className="p-4 rounded-md bg-emerald-950/35 border border-emerald-500/40 text-xs text-emerald-200 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{successMsg}</span>
        </div>
      )}

      {/* Untrained State vs Real Evaluation Metrics */}
      {!activeModel ? (
        <div className="p-8 rounded-lg bg-[#0C1526] border border-[#1D2F4F] text-center space-y-2">
          <AlertTriangle className="w-8 h-8 text-amber-400 mx-auto" />
          <h3 className="text-base font-semibold text-white">Model Not Trained</h3>
          <p className="text-xs text-slate-400 max-w-lg mx-auto">
            No fabricated accuracy, precision, or confusion matrices are displayed before training. Click &ldquo;Train Random Forest Model&rdquo; above to fit and evaluate the classifier on real held-out test data.
          </p>
        </div>
      ) : (
        <div className="space-y-6">
          {/* Model Provenance */}
          <div className="px-4 py-3 rounded-md bg-[#0C1526] border border-[#1D2F4F] flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-300">
            <span>Version: <strong className="font-mono text-cyan-300">{activeModel.modelVersion}</strong></span>
            <span className="text-slate-600">·</span>
            <span>Runtime: <strong>{activeModel.runtime}</strong></span>
            <span className="text-slate-600">·</span>
            <span>Dataset: <strong>{activeModel.datasetName}</strong></span>
            <span className="text-slate-600">·</span>
            <span className="font-mono tabular-nums">
              Split: {activeModel.trainRows} train / {activeModel.testRows} test
            </span>
          </div>

          {/* 6 KPI Cards */}
          <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4">
            {[
              { label: 'Accuracy', value: `${(activeModel.accuracy * 100).toFixed(2)}%`, cls: 'text-emerald-400' },
              { label: 'Macro Precision', value: `${(activeModel.precisionMacro * 100).toFixed(2)}%`, cls: 'text-white' },
              { label: 'Macro Recall', value: `${(activeModel.recallMacro * 100).toFixed(2)}%`, cls: 'text-white' },
              { label: 'Macro F1-Score', value: `${(activeModel.f1Macro * 100).toFixed(2)}%`, cls: 'text-cyan-300' },
              { label: 'ROC-AUC (OvR)', value: activeModel.rocAucOvr.toFixed(4), cls: 'text-blue-300' },
              { label: 'False Positive Rate', value: `${(activeModel.falsePositiveRate * 100).toFixed(2)}%`, cls: 'text-amber-300' },
            ].map((kpi) => (
              <div key={kpi.label} className="p-4 rounded-lg bg-[#0C1526] border border-[#1D2F4F]">
                <p className="text-[11px] text-slate-400">{kpi.label}</p>
                <p className={`text-xl font-semibold font-mono tabular-nums mt-1.5 ${kpi.cls}`}>{kpi.value}</p>
              </div>
            ))}
          </div>

          {/* Confusion Matrix & Class-wise Bar Chart */}
          <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
            <div className="p-5 rounded-lg bg-[#0C1526] border border-[#1D2F4F] space-y-3">
              <div>
                <h3 className="text-sm font-semibold text-white">Test Set Confusion Matrix</h3>
                <p className="text-xs text-slate-400">Rows = Actual Label · Columns = Predicted Label</p>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-center text-xs font-mono tabular-nums">
                  <thead>
                    <tr className="text-slate-400 border-b border-[#1D2F4F]">
                      <th className="py-2 px-2 text-left">Actual \ Pred</th>
                      {activeModel.classes.map((cls) => (
                        <th key={cls} className="py-2 px-2 font-medium">{cls}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#16243E]">
                    {activeModel.confusionMatrix.map((row, rIdx) => {
                      const rowMax = Math.max(1, ...row);
                      return (
                        <tr key={activeModel.classes[rIdx]}>
                          <td className="py-2 px-2 text-left font-semibold text-slate-200">
                            {activeModel.classes[rIdx]}
                          </td>
                          {row.map((val, cIdx) => {
                            const isDiag = rIdx === cIdx;
                            const alpha = Math.min(0.45, (val / rowMax) * 0.45);
                            const bg = isDiag
                              ? `rgba(16, 185, 129, ${Math.max(0.08, alpha)})`
                              : val > 0
                                ? `rgba(239, 68, 68, ${Math.max(0.1, alpha)})`
                                : 'transparent';
                            return (
                              <td
                                key={cIdx}
                                className="py-2 px-2 border border-[#16243E] text-slate-100"
                                style={{ backgroundColor: bg }}
                              >
                                {val}
                              </td>
                            );
                          })}
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="p-5 rounded-lg bg-[#0C1526] border border-[#1D2F4F]">
              <h3 className="text-sm font-semibold text-white">Class-Wise Precision, Recall &amp; F1-Score</h3>
              <p className="text-xs text-slate-400 mb-4">Held-out test evaluation per threat class</p>
              <div className="h-64">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={activeModel.classReport.map((c) => ({
                      label: c.label,
                      Precision: Number((c.precision * 100).toFixed(1)),
                      Recall: Number((c.recall * 100).toFixed(1)),
                      F1: Number((c.f1Score * 100).toFixed(1)),
                    }))}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="#1D2F4F" />
                    <XAxis dataKey="label" stroke="#94A3B8" fontSize={11} />
                    <YAxis domain={[0, 100]} stroke="#94A3B8" fontSize={11} />
                    <Tooltip
                      contentStyle={{ backgroundColor: '#0A1221', borderColor: '#253B63', fontSize: '12px', color: '#E2E8F0' }}
                    />
                    <Legend wrapperStyle={{ fontSize: '11px' }} />
                    <Bar dataKey="Precision" fill="#3B82F6" radius={[3, 3, 0, 0]} />
                    <Bar dataKey="Recall" fill="#06B6D4" radius={[3, 3, 0, 0]} />
                    <Bar dataKey="F1" fill="#10B981" radius={[3, 3, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* Classification Report Table */}
          <div className="rounded-lg bg-[#0C1526] border border-[#1D2F4F] overflow-hidden">
            <div className="px-5 py-3.5 border-b border-[#1D2F4F]">
              <h3 className="text-sm font-semibold text-white">Classification Report</h3>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-[#09111F] text-slate-400 border-b border-[#1D2F4F]">
                  <tr>
                    <th className="py-2.5 px-4 font-medium">Class</th>
                    <th className="py-2.5 px-4 font-medium text-right">Precision</th>
                    <th className="py-2.5 px-4 font-medium text-right">Recall</th>
                    <th className="py-2.5 px-4 font-medium text-right">F1-Score</th>
                    <th className="py-2.5 px-4 font-medium text-right">ROC-AUC</th>
                    <th className="py-2.5 px-4 font-medium text-right">FPR</th>
                    <th className="py-2.5 px-4 font-medium text-right">Support</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#16243E] font-mono tabular-nums">
                  {activeModel.classReport.map((row) => (
                    <tr key={row.label} className="hover:bg-[#101C33]">
                      <td className="py-2.5 px-4 font-semibold text-cyan-300">{row.label}</td>
                      <td className="py-2.5 px-4 text-right text-slate-200">{(row.precision * 100).toFixed(2)}%</td>
                      <td className="py-2.5 px-4 text-right text-slate-200">{(row.recall * 100).toFixed(2)}%</td>
                      <td className="py-2.5 px-4 text-right text-emerald-400">{(row.f1Score * 100).toFixed(2)}%</td>
                      <td className="py-2.5 px-4 text-right text-slate-300">{row.rocAuc.toFixed(4)}</td>
                      <td className="py-2.5 px-4 text-right text-amber-300">{(row.falsePositiveRate * 100).toFixed(2)}%</td>
                      <td className="py-2.5 px-4 text-right text-slate-300">{row.support}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
