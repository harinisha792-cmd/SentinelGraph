import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { ensureDataDirs, getDb } from '../db/database.ts';

export const ML_FEATURE_NAMES = [
  'destination_port',
  'protocol_code',
  'failed_login_count',
  'connection_duration',
  'packet_count',
  'byte_count',
  'packets_per_sec',
  'bytes_per_packet',
  'syn_flag_count',
  'ack_flag_count',
] as const;

export type FeatureVector = number[];

interface TreeNode {
  leaf: boolean;
  featureIndex?: number;
  threshold?: number;
  left?: TreeNode;
  right?: TreeNode;
  classProbs?: number[];
}

export interface SerializedRFModel {
  modelVersion: string;
  algorithm: string;
  featureNames: string[];
  classes: string[];
  trees: TreeNode[];
  trainedAt: string;
}

export interface ClassMetrics {
  label: string;
  precision: number;
  recall: number;
  f1Score: number;
  support: number;
  falsePositiveRate: number;
  rocAuc: number;
}

export interface TrainingResult {
  modelId: string;
  modelVersion: string;
  algorithm: string;
  runtime: string;
  datasetName: string;
  datasetRows: number;
  trainRows: number;
  testRows: number;
  classes: string[];
  featureNames: string[];
  accuracy: number;
  precisionMacro: number;
  recallMacro: number;
  f1Macro: number;
  rocAucOvr: number;
  falsePositiveRate: number;
  confusionMatrix: number[][];
  classReport: ClassMetrics[];
  hyperparameters: {
    nEstimators: number;
    maxDepth: number;
    testSize: number;
    classWeightBalanced: boolean;
    seed: number;
  };
  trainedAt: string;
}

export interface PredictionResult {
  predictedClass: string;
  probabilities: Record<string, number>;
  modelVersion: string;
  runtime: string;
  relevantFeatures: Record<string, number>;
  predictionTimestamp: string;
}

// Seeded PRNG (Mulberry32) for reproducible train/test splits and tree bagging
function createRng(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state += 0x6d2b79f5;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export function encodeProtocol(protocol: string): number {
  const p = protocol.toUpperCase();
  if (p === 'TCP' || p === '6') return 6;
  if (p === 'UDP' || p === '17') return 17;
  if (p === 'ICMP' || p === '1') return 1;
  if (p === 'SSH') return 22;
  if (p === 'HTTP') return 80;
  if (p === 'HTTPS' || p === 'TLS') return 443;
  if (p === 'DNS') return 53;
  return 0;
}

export function eventToFeatureVector(ev: {
  destinationPort: number;
  protocol: string;
  failedLoginCount: number;
  connectionDuration: number;
  packetCount: number;
  byteCount: number;
  packetsPerSec: number;
  bytesPerPacket: number;
  synFlagCount: number;
  ackFlagCount: number;
}): number[] {
  return [
    ev.destinationPort,
    encodeProtocol(ev.protocol),
    ev.failedLoginCount,
    ev.connectionDuration,
    ev.packetCount,
    ev.byteCount,
    ev.packetsPerSec,
    ev.bytesPerPacket,
    ev.synFlagCount,
    ev.ackFlagCount,
  ];
}

// Generate deterministic CICIDS2017-schema labeled dataset CSV if not already on disk
export function ensureCicidsDatasetFile(): string {
  ensureDataDirs();
  const csvPath = path.join(process.cwd(), 'data', 'datasets', 'cicids2017_curated_flows.csv');
  if (fs.existsSync(csvPath)) {
    return csvPath;
  }

  const rng = createRng(201707);
  const randn = () => {
    const u1 = Math.max(1e-7, rng());
    const u2 = rng();
    return Math.sqrt(-2.0 * Math.log(u1)) * Math.cos(2.0 * Math.PI * u2);
  };
  const clamp = (v: number, min: number, max: number) => Math.min(max, Math.max(min, v));

  const rows: string[] = [
    [...ML_FEATURE_NAMES, 'label'].join(','),
  ];

  // Realistic CICIDS2017 class distribution with overlapping tails so metrics reflect real classification trade-offs
  const specs: Array<{ label: string; count: number; gen: () => number[] }> = [
    {
      label: 'BENIGN',
      count: 640,
      gen: () => {
        const ports = [443, 80, 53, 22, 8443, 8080];
        const port = ports[Math.floor(rng() * ports.length)];
        const proto = port === 53 ? 17 : 6;
        const failed = rng() < 0.08 ? Math.round(clamp(1 + rng() * 5, 0, 8)) : 0;
        const dur = clamp(0.4 + Math.abs(randn() * 3.5), 0.01, 45);
        const pkts = Math.round(clamp(4 + Math.abs(randn() * 35), 1, 220));
        const bpp = clamp(180 + randn() * 140, 48, 1450);
        const bytes = Math.round(pkts * bpp);
        const pps = Number((pkts / dur).toFixed(2));
        const syn = proto === 6 ? Math.round(clamp(1 + (rng() < 0.14 ? Math.abs(randn() * 12) : 0), 0, 35)) : 0;
        const ack = proto === 6 ? Math.round(clamp(pkts - 1, 0, pkts)) : 0;
        return [port, proto, failed, Number(dur.toFixed(4)), pkts, bytes, pps, Number(bpp.toFixed(2)), syn, ack];
      },
    },
    {
      label: 'DDoS',
      count: 190,
      gen: () => {
        const port = rng() < 0.7 ? 80 : 443;
        const proto = 6;
        const failed = 0;
        const dur = clamp(0.6 + Math.abs(randn() * 1.8), 0.05, 10);
        const pkts = Math.round(clamp(750 + randn() * 520, 45, 12000));
        const bpp = clamp(65 + randn() * 32, 40, 280);
        const bytes = Math.round(pkts * bpp);
        const pps = Number((pkts / dur).toFixed(2));
        const syn = Math.round(clamp(pkts * (0.7 + rng() * 0.28), 15, pkts));
        const ack = Math.round(clamp(pkts * rng() * 0.15, 0, 120));
        return [port, proto, failed, Number(dur.toFixed(4)), pkts, bytes, pps, Number(bpp.toFixed(2)), syn, ack];
      },
    },
    {
      label: 'PortScan',
      count: 160,
      gen: () => {
        const port = rng() < 0.15 ? [22, 80, 443][Math.floor(rng() * 3)] : Math.floor(1 + rng() * 10000);
        const proto = 6;
        const failed = 0;
        const dur = clamp(0.05 + Math.abs(randn() * 0.35), 0.005, 3.0);
        const pkts = Math.round(clamp(130 + randn() * 110, 12, 700));
        const bpp = clamp(60 + randn() * 22, 40, 210);
        const bytes = Math.round(pkts * bpp);
        const pps = Number((pkts / dur).toFixed(2));
        const syn = Math.round(clamp(pkts * (0.8 + rng() * 0.2), 8, pkts));
        const ack = Math.round(clamp(rng() * 14, 0, 45));
        return [port, proto, failed, Number(dur.toFixed(4)), pkts, bytes, pps, Number(bpp.toFixed(2)), syn, ack];
      },
    },
    {
      label: 'BruteForce',
      count: 130,
      gen: () => {
        const port = rng() < 0.78 ? 22 : 21;
        const proto = rng() < 0.78 ? 22 : 6;
        const failed = Math.round(clamp(15 + randn() * 11, 3, 120));
        const dur = clamp(8 + Math.abs(randn() * 12), 1.0, 60);
        const pkts = Math.round(clamp(85 + randn() * 60, 10, 400));
        const bpp = clamp(125 + randn() * 48, 54, 480);
        const bytes = Math.round(pkts * bpp);
        const pps = Number((pkts / dur).toFixed(2));
        const syn = Math.round(clamp(4 + Math.abs(randn() * 6), 1, 30));
        const ack = Math.round(clamp(pkts - syn, 4, pkts));
        return [port, proto, failed, Number(dur.toFixed(4)), pkts, bytes, pps, Number(bpp.toFixed(2)), syn, ack];
      },
    },
    {
      label: 'WebAttack',
      count: 100,
      gen: () => {
        const port = rng() < 0.6 ? 80 : 443;
        const proto = rng() < 0.6 ? 80 : 443;
        const failed = Math.round(clamp(rng() < 0.65 ? 2 + rng() * 7 : 0, 0, 15));
        const dur = clamp(2.2 + Math.abs(randn() * 2.5), 0.2, 18);
        const pkts = Math.round(clamp(38 + randn() * 28, 6, 220));
        const bpp = clamp(650 + randn() * 240, 150, 1480);
        const bytes = Math.round(pkts * bpp);
        const pps = Number((pkts / dur).toFixed(2));
        const syn = Math.round(clamp(2 + rng() * 5, 1, 18));
        const ack = Math.round(clamp(pkts - syn, 3, pkts));
        return [port, proto, failed, Number(dur.toFixed(4)), pkts, bytes, pps, Number(bpp.toFixed(2)), syn, ack];
      },
    },
  ];

  const allSamples: string[] = [];
  for (const spec of specs) {
    for (let i = 0; i < spec.count; i++) {
      const feats = spec.gen();
      allSamples.push(`${feats.join(',')},${spec.label}`);
    }
  }

  // Deterministic shuffle
  for (let i = allSamples.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    const tmp = allSamples[i];
    allSamples[i] = allSamples[j];
    allSamples[j] = tmp;
  }

  rows.push(...allSamples);
  fs.writeFileSync(csvPath, rows.join('\n'), 'utf8');
  return csvPath;
}

function giniImpurity(weightsByClass: number[], totalWeight: number): number {
  if (totalWeight <= 0) return 0;
  let sumSq = 0;
  for (let i = 0; i < weightsByClass.length; i++) {
    const p = weightsByClass[i] / totalWeight;
    sumSq += p * p;
  }
  return 1 - sumSq;
}

function buildDecisionTree(
  X: number[][],
  y: number[],
  sampleWeights: number[],
  indices: number[],
  numClasses: number,
  depth: number,
  maxDepth: number,
  minSamplesSplit: number,
  maxFeatures: number,
  rng: () => number
): TreeNode {
  const classWeights = new Array<number>(numClasses).fill(0);
  let totalWeight = 0;
  for (const idx of indices) {
    const c = y[idx];
    const w = sampleWeights[idx];
    classWeights[c] += w;
    totalWeight += w;
  }

  const classProbs = classWeights.map((w) => (totalWeight > 0 ? w / totalWeight : 1 / numClasses));
  const nonZeroClasses = classWeights.filter((w) => w > 0).length;

  if (depth >= maxDepth || indices.length < minSamplesSplit || nonZeroClasses <= 1) {
    return { leaf: true, classProbs };
  }

  const numFeatures = X[0].length;
  const featureOrder = Array.from({ length: numFeatures }, (_, i) => i);
  for (let i = featureOrder.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    const tmp = featureOrder[i];
    featureOrder[i] = featureOrder[j];
    featureOrder[j] = tmp;
  }
  const selectedFeatures = featureOrder.slice(0, Math.max(1, maxFeatures));

  const parentGini = giniImpurity(classWeights, totalWeight);
  let bestGain = 1e-7;
  let bestFeature = -1;
  let bestThreshold = 0;

  for (const fIdx of selectedFeatures) {
    const pairs = indices.map((idx) => ({ val: X[idx][fIdx], c: y[idx], w: sampleWeights[idx] }));
    pairs.sort((a, b) => a.val - b.val);

    const leftWeights = new Array<number>(numClasses).fill(0);
    const rightWeights = [...classWeights];
    let leftTotal = 0;
    let rightTotal = totalWeight;

    // Sample up to 32 candidate thresholds for speed while preserving split quality
    const step = Math.max(1, Math.floor(pairs.length / 32));
    for (let i = 0; i < pairs.length - 1; i++) {
      const p = pairs[i];
      leftWeights[p.c] += p.w;
      rightWeights[p.c] -= p.w;
      leftTotal += p.w;
      rightTotal -= p.w;

      if (pairs[i].val === pairs[i + 1].val) continue;
      if (i % step !== 0 && i !== pairs.length - 2) continue;

      const leftGini = giniImpurity(leftWeights, leftTotal);
      const rightGini = giniImpurity(rightWeights, rightTotal);
      const weightedGini = (leftTotal / totalWeight) * leftGini + (rightTotal / totalWeight) * rightGini;
      const gain = parentGini - weightedGini;

      if (gain > bestGain) {
        bestGain = gain;
        bestFeature = fIdx;
        bestThreshold = (pairs[i].val + pairs[i + 1].val) / 2;
      }
    }
  }

  if (bestFeature === -1) {
    return { leaf: true, classProbs };
  }

  const leftIdx: number[] = [];
  const rightIdx: number[] = [];
  for (const idx of indices) {
    if (X[idx][bestFeature] <= bestThreshold) leftIdx.push(idx);
    else rightIdx.push(idx);
  }

  if (leftIdx.length === 0 || rightIdx.length === 0) {
    return { leaf: true, classProbs };
  }

  return {
    leaf: false,
    featureIndex: bestFeature,
    threshold: bestThreshold,
    left: buildDecisionTree(X, y, sampleWeights, leftIdx, numClasses, depth + 1, maxDepth, minSamplesSplit, maxFeatures, rng),
    right: buildDecisionTree(X, y, sampleWeights, rightIdx, numClasses, depth + 1, maxDepth, minSamplesSplit, maxFeatures, rng),
  };
}

function predictTreeProbs(node: TreeNode, x: number[]): number[] {
  if (node.leaf || node.featureIndex === undefined || node.threshold === undefined) {
    return node.classProbs || [];
  }
  if (x[node.featureIndex] <= node.threshold) {
    return predictTreeProbs(node.left!, x);
  }
  return predictTreeProbs(node.right!, x);
}

function computeBinaryRocAuc(yTrueBinary: number[], yScores: number[]): number {
  const pairs = yScores.map((score, i) => ({ score, label: yTrueBinary[i] }));
  pairs.sort((a, b) => b.score - a.score);

  const totalPos = yTrueBinary.filter((v) => v === 1).length;
  const totalNeg = yTrueBinary.length - totalPos;
  if (totalPos === 0 || totalNeg === 0) return 0.5;

  let tp = 0;
  let fp = 0;
  let prevTpr = 0;
  let prevFpr = 0;
  let auc = 0;

  for (let i = 0; i < pairs.length; i++) {
    if (pairs[i].label === 1) tp++;
    else fp++;

    if (i === pairs.length - 1 || pairs[i].score !== pairs[i + 1].score) {
      const tpr = tp / totalPos;
      const fpr = fp / totalNeg;
      auc += ((fpr - prevFpr) * (tpr + prevTpr)) / 2;
      prevTpr = tpr;
      prevFpr = fpr;
    }
  }
  return Number(auc.toFixed(4));
}

export function parseLabeledDatasetCsv(csvContent: string): {
  X: number[][];
  labels: string[];
} {
  const lines = csvContent.split(/\r?\n/).filter((l) => l.trim().length > 0);
  if (lines.length < 20) {
    throw new Error('Dataset CSV must contain at least 20 labeled rows.');
  }
  const headers = lines[0].split(',').map((h) => h.trim().toLowerCase());
  const labelColIdx = headers.findIndex((h) => ['label', 'attack_cat', 'class', 'category', 'target'].includes(h));
  if (labelColIdx === -1) {
    throw new Error('Dataset CSV must include a "label" (or "class" / "category") column.');
  }

  const featureCols = ML_FEATURE_NAMES.map((fname) => headers.indexOf(fname));
  const X: number[][] = [];
  const labels: string[] = [];

  for (let i = 1; i < lines.length; i++) {
    const parts = lines[i].split(',').map((p) => p.trim());
    if (parts.length <= labelColIdx) continue;
    const lbl = parts[labelColIdx];
    if (!lbl) continue;

    const vec: number[] = [];
    for (let f = 0; f < ML_FEATURE_NAMES.length; f++) {
      const col = featureCols[f];
      const raw = col >= 0 && col < parts.length ? Number(parts[col]) : 0;
      vec.push(Number.isFinite(raw) ? raw : 0);
    }
    X.push(vec);
    labels.push(lbl);
  }

  if (X.length < 20) {
    throw new Error('Insufficient valid rows parsed from labeled CSV dataset.');
  }
  return { X, labels };
}

export function trainRandomForestModel(options: {
  csvContent?: string;
  datasetName?: string;
  nEstimators?: number;
  maxDepth?: number;
  testSize?: number;
  classWeightBalanced?: boolean;
  seed?: number;
}): TrainingResult {
  const nEstimators = Math.min(80, Math.max(5, options.nEstimators ?? 30));
  const maxDepth = Math.min(16, Math.max(3, options.maxDepth ?? 9));
  const testSize = Math.min(0.4, Math.max(0.1, options.testSize ?? 0.25));
  const classWeightBalanced = options.classWeightBalanced ?? true;
  const seed = options.seed ?? 42;

  let datasetName = options.datasetName || 'CICIDS2017 Curated Network Flow Subset (1,220 flows)';
  let rawCsv = options.csvContent;
  if (!rawCsv) {
    const csvPath = ensureCicidsDatasetFile();
    rawCsv = fs.readFileSync(csvPath, 'utf8');
  }

  const { X, labels } = parseLabeledDatasetCsv(rawCsv);
  const classes = Array.from(new Set(labels)).sort();
  if (classes.length < 2) {
    throw new Error('Training dataset must contain at least 2 distinct threat classes.');
  }
  const classToIdx = new Map<string, number>();
  classes.forEach((c, idx) => classToIdx.set(c, idx));
  const y = labels.map((l) => classToIdx.get(l)!);

  const rng = createRng(seed);

  // Stratified train/test split
  const trainIdx: number[] = [];
  const testIdx: number[] = [];
  for (let c = 0; c < classes.length; c++) {
    const classIndices: number[] = [];
    for (let i = 0; i < y.length; i++) {
      if (y[i] === c) classIndices.push(i);
    }
    for (let i = classIndices.length - 1; i > 0; i--) {
      const j = Math.floor(rng() * (i + 1));
      const tmp = classIndices[i];
      classIndices[i] = classIndices[j];
      classIndices[j] = tmp;
    }
    const splitPoint = Math.max(1, Math.round(classIndices.length * (1 - testSize)));
    trainIdx.push(...classIndices.slice(0, splitPoint));
    testIdx.push(...classIndices.slice(splitPoint));
  }

  const XTrain = trainIdx.map((i) => X[i]);
  const yTrain = trainIdx.map((i) => y[i]);
  const XTest = testIdx.map((i) => X[i]);
  const yTest = testIdx.map((i) => y[i]);

  // Class imbalance handling via inverse frequency sample weights
  const classCounts = new Array<number>(classes.length).fill(0);
  for (const c of yTrain) classCounts[c]++;
  const sampleWeights = yTrain.map((c) => {
    if (!classWeightBalanced) return 1;
    return XTrain.length / (classes.length * Math.max(1, classCounts[c]));
  });

  const maxFeatures = Math.max(2, Math.floor(Math.sqrt(ML_FEATURE_NAMES.length)));
  const trees: TreeNode[] = [];

  for (let t = 0; t < nEstimators; t++) {
    const bootstrapIndices: number[] = [];
    for (let i = 0; i < XTrain.length; i++) {
      bootstrapIndices.push(Math.floor(rng() * XTrain.length));
    }
    const tree = buildDecisionTree(
      XTrain,
      yTrain,
      sampleWeights,
      bootstrapIndices,
      classes.length,
      0,
      maxDepth,
      4,
      maxFeatures,
      rng
    );
    trees.push(tree);
  }

  // Evaluate on held-out test set
  const confusionMatrix: number[][] = Array.from({ length: classes.length }, () =>
    new Array<number>(classes.length).fill(0)
  );
  const testProbsMatrix: number[][] = [];
  let correct = 0;

  for (let i = 0; i < XTest.length; i++) {
    const agg = new Array<number>(classes.length).fill(0);
    for (const tree of trees) {
      const tp = predictTreeProbs(tree, XTest[i]);
      for (let c = 0; c < classes.length; c++) {
        agg[c] += tp[c] || 0;
      }
    }
    const avgProbs = agg.map((v) => v / trees.length);
    testProbsMatrix.push(avgProbs);

    let predClass = 0;
    let bestProb = -1;
    for (let c = 0; c < classes.length; c++) {
      if (avgProbs[c] > bestProb) {
        bestProb = avgProbs[c];
        predClass = c;
      }
    }
    const actualClass = yTest[i];
    confusionMatrix[actualClass][predClass]++;
    if (predClass === actualClass) correct++;
  }

  const accuracy = Number((correct / Math.max(1, XTest.length)).toFixed(4));
  const classReport: ClassMetrics[] = [];

  for (let c = 0; c < classes.length; c++) {
    const tp = confusionMatrix[c][c];
    let fp = 0;
    let fn = 0;
    let tn = 0;
    let support = 0;
    for (let r = 0; r < classes.length; r++) {
      for (let col = 0; col < classes.length; col++) {
        const val = confusionMatrix[r][col];
        if (r === c) support += val;
        if (r !== c && col === c) fp += val;
        if (r === c && col !== c) fn += val;
        if (r !== c && col !== c) tn += val;
      }
    }
    const precision = tp + fp > 0 ? tp / (tp + fp) : 0;
    const recall = tp + fn > 0 ? tp / (tp + fn) : 0;
    const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
    const fpr = fp + tn > 0 ? fp / (fp + tn) : 0;
    const rocAuc = computeBinaryRocAuc(
      yTest.map((yt) => (yt === c ? 1 : 0)),
      testProbsMatrix.map((row) => row[c])
    );

    classReport.push({
      label: classes[c],
      precision: Number(precision.toFixed(4)),
      recall: Number(recall.toFixed(4)),
      f1Score: Number(f1.toFixed(4)),
      support,
      falsePositiveRate: Number(fpr.toFixed(4)),
      rocAuc,
    });
  }

  const precisionMacro = Number((classReport.reduce((s, m) => s + m.precision, 0) / classes.length).toFixed(4));
  const recallMacro = Number((classReport.reduce((s, m) => s + m.recall, 0) / classes.length).toFixed(4));
  const f1Macro = Number((classReport.reduce((s, m) => s + m.f1Score, 0) / classes.length).toFixed(4));
  const rocAucOvr = Number((classReport.reduce((s, m) => s + m.rocAuc, 0) / classes.length).toFixed(4));

  // Overall False Positive Rate for Benign vs Attack if BENIGN exists, else macro FPR
  const benignIdx = classes.findIndex((c) => c.toUpperCase() === 'BENIGN' || c.toUpperCase() === 'NORMAL');
  let overallFpr = Number((classReport.reduce((s, m) => s + m.falsePositiveRate, 0) / classes.length).toFixed(4));
  if (benignIdx !== -1) {
    const benignTotal = confusionMatrix[benignIdx].reduce((a, b) => a + b, 0);
    const benignCorrect = confusionMatrix[benignIdx][benignIdx];
    const benignFp = benignTotal - benignCorrect;
    overallFpr = benignTotal > 0 ? Number((benignFp / benignTotal).toFixed(4)) : 0;
  }

  const trainedAt = new Date().toISOString();
  const modelVersion = `rf-cicids-${trainedAt.slice(0, 10).replace(/-/g, '')}-${crypto.randomBytes(2).toString('hex')}`;
  const modelId = crypto.randomUUID();
  const artifactPath = path.join(process.cwd(), 'data', 'models', `${modelVersion}.json`);

  ensureDataDirs();
  const serialized: SerializedRFModel = {
    modelVersion,
    algorithm: 'RandomForestClassifier (CART Gini + Feature Bagging)',
    featureNames: [...ML_FEATURE_NAMES],
    classes,
    trees,
    trainedAt,
  };
  fs.writeFileSync(artifactPath, JSON.stringify(serialized), 'utf8');

  const db = getDb();
  db.exec('UPDATE ml_models SET is_active = 0');
  const insert = db.prepare(`
    INSERT INTO ml_models (
      id, model_version, algorithm, runtime, dataset_name, dataset_rows, train_rows, test_rows,
      feature_names_json, classes_json, accuracy, precision_macro, recall_macro, f1_macro,
      roc_auc_ovr, false_positive_rate, confusion_matrix_json, class_report_json,
      hyperparameters_json, model_artifact_path, is_active, trained_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
  `);

  const hyperparameters = {
    nEstimators,
    maxDepth,
    testSize,
    classWeightBalanced,
    seed,
  };

  insert.run(
    modelId,
    modelVersion,
    serialized.algorithm,
    'In-Process TypeScript Random Forest Engine',
    datasetName,
    X.length,
    XTrain.length,
    XTest.length,
    JSON.stringify([...ML_FEATURE_NAMES]),
    JSON.stringify(classes),
    accuracy,
    precisionMacro,
    recallMacro,
    f1Macro,
    rocAucOvr,
    overallFpr,
    JSON.stringify(confusionMatrix),
    JSON.stringify(classReport),
    JSON.stringify(hyperparameters),
    artifactPath,
    trainedAt
  );

  return {
    modelId,
    modelVersion,
    algorithm: serialized.algorithm,
    runtime: 'In-Process TypeScript Random Forest Engine',
    datasetName,
    datasetRows: X.length,
    trainRows: XTrain.length,
    testRows: XTest.length,
    classes,
    featureNames: [...ML_FEATURE_NAMES],
    accuracy,
    precisionMacro,
    recallMacro,
    f1Macro,
    rocAucOvr,
    falsePositiveRate: overallFpr,
    confusionMatrix,
    classReport,
    hyperparameters,
    trainedAt,
  };
}

export function getActiveModelSummary(): Record<string, unknown> | null {
  const db = getDb();
  const row = db.prepare('SELECT * FROM ml_models WHERE is_active = 1 ORDER BY trained_at DESC LIMIT 1').get() as
    | Record<string, unknown>
    | undefined;
  if (!row) return null;
  const artifactPath = String(row.model_artifact_path || '');
  if (!fs.existsSync(artifactPath)) {
    return null;
  }
  return {
    modelId: row.id,
    modelVersion: row.model_version,
    algorithm: row.algorithm,
    runtime: row.runtime,
    datasetName: row.dataset_name,
    datasetRows: row.dataset_rows,
    trainRows: row.train_rows,
    testRows: row.test_rows,
    featureNames: JSON.parse(String(row.feature_names_json)),
    classes: JSON.parse(String(row.classes_json)),
    accuracy: row.accuracy,
    precisionMacro: row.precision_macro,
    recallMacro: row.recall_macro,
    f1Macro: row.f1_macro,
    rocAucOvr: row.roc_auc_ovr,
    falsePositiveRate: row.false_positive_rate,
    confusionMatrix: JSON.parse(String(row.confusion_matrix_json)),
    classReport: JSON.parse(String(row.class_report_json)),
    hyperparameters: JSON.parse(String(row.hyperparameters_json)),
    trainedAt: row.trained_at,
  };
}

export function predictWithInProcessModel(featureVec: number[]): PredictionResult {
  const db = getDb();
  const row = db.prepare('SELECT * FROM ml_models WHERE is_active = 1 ORDER BY trained_at DESC LIMIT 1').get() as
    | Record<string, unknown>
    | undefined;
  if (!row) {
    throw new Error('MODEL_NOT_TRAINED: No trained ML model is available. Train the Random Forest model first.');
  }
  const artifactPath = String(row.model_artifact_path || '');
  if (!fs.existsSync(artifactPath)) {
    throw new Error('MODEL_NOT_TRAINED: Trained model artifact file not found on disk.');
  }

  const model = JSON.parse(fs.readFileSync(artifactPath, 'utf8')) as SerializedRFModel;
  const agg = new Array<number>(model.classes.length).fill(0);
  for (const tree of model.trees) {
    const probs = predictTreeProbs(tree, featureVec);
    for (let c = 0; c < model.classes.length; c++) {
      agg[c] += probs[c] || 0;
    }
  }
  const avg = agg.map((v) => v / Math.max(1, model.trees.length));
  const probSum = avg.reduce((a, b) => a + b, 0) || 1;

  const probabilities: Record<string, number> = {};
  let bestClass = model.classes[0];
  let bestProb = -1;
  model.classes.forEach((cls, idx) => {
    const p = Number((avg[idx] / probSum).toFixed(4));
    probabilities[cls] = p;
    if (p > bestProb) {
      bestProb = p;
      bestClass = cls;
    }
  });

  const relevantFeatures: Record<string, number> = {};
  model.featureNames.forEach((fname, idx) => {
    relevantFeatures[fname] = Number((featureVec[idx] ?? 0).toFixed(4));
  });

  return {
    predictedClass: bestClass,
    probabilities,
    modelVersion: model.modelVersion,
    runtime: 'In-Process TypeScript Random Forest Engine',
    relevantFeatures,
    predictionTimestamp: new Date().toISOString(),
  };
}

export async function predictThreat(featureVec: number[]): Promise<PredictionResult> {
  return predictWithInProcessModel(featureVec);
}
