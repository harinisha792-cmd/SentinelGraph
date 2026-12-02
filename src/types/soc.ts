export type SocRole = 'viewer' | 'analyst' | 'admin';

export type NavPage =
  | 'dashboard'
  | 'upload'
  | 'detection'
  | 'investigation'
  | 'intelligence'
  | 'reports'
  | 'knowledge'
  | 'performance'
  | 'settings';

export interface SecurityEvent {
  id: string;
  batchId: string;
  timestamp: string;
  sourceIp: string;
  destinationIp: string;
  protocol: string;
  sourcePort: number;
  destinationPort: number;
  eventType: string;
  failedLoginCount: number;
  connectionDuration: number;
  packetCount: number;
  byteCount: number;
  packetsPerSec: number;
  bytesPerPacket: number;
  synFlagCount: number;
  ackFlagCount: number;
  rawPayload: string;
  isSynthetic: boolean;
  mlPredictedClass: string | null;
  mlProbabilities: Record<string, number> | null;
  mlModelVersion: string | null;
  mlPredictedAt: string | null;
}

export interface LogBatch {
  id: string;
  filename: string;
  format: string;
  source_type: string;
  total_rows: number;
  valid_rows: number;
  duplicate_rows: number;
  missing_filled: number;
  created_by: string;
  created_at: string;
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

export interface TrainedModelSummary {
  modelId: string;
  modelVersion: string;
  algorithm: string;
  runtime: string;
  datasetName: string;
  datasetRows: number;
  trainRows: number;
  testRows: number;
  featureNames: string[];
  classes: string[];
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

export interface RagDocument {
  id: string;
  filename: string;
  doc_type: string;
  category: string;
  page_count: number;
  chunk_count: number;
  embedding_model: string;
  is_builtin_reference: number;
  file_size_bytes: number;
  uploaded_by: string;
  created_at: string;
}

export interface RetrievedCitation {
  chunkId: string;
  documentId: string;
  documentName: string;
  category: string;
  pageNumber: number;
  chunkIndex: number;
  excerpt: string;
  similarityScore: number;
  embeddingModel: string;
}

export interface AgentStepTrace {
  agentName: string;
  status: 'completed' | 'skipped' | 'failed';
  durationMs: number;
  retries: number;
  summary: string;
  timestamp: string;
}

export interface RiskBreakdown {
  mlThreatComponent: number;
  behavioralAnomalyComponent: number;
  serviceExposureComponent: number;
  totalRiskScore: number;
  riskLevel: 'Low' | 'Medium' | 'High' | 'Critical';
  scoringFormulaNotes: string;
}

export interface DefensiveRecommendation {
  id: string;
  title: string;
  description: string;
  requiresHumanApproval: boolean;
  citation: string;
  approved: boolean;
}

export interface IncidentReport {
  id: string;
  eventId: string;
  incidentCode: string;
  createdAt: string;
  eventDescription: string;
  predictedThreatCategory: string;
  mlProbabilities: Record<string, number>;
  mlModelVersion: string;
  riskScore: number;
  riskLevel: 'Low' | 'Medium' | 'High' | 'Critical';
  riskBreakdown: RiskBreakdown;
  logEvidence: string[];
  ragCitations: RetrievedCitation[];
  investigationExplanation: string;
  possibleImpact: string;
  defensiveRecommendations: DefensiveRecommendation[];
  agentTrace: AgentStepTrace[];
  analystStatus: 'pending_review' | 'approved' | 'escalated' | 'dismissed';
  analystNotes: string;
  reviewedBy?: string | null;
  reviewedAt?: string | null;
  isSynthetic: boolean;
}

export interface DashboardPayload {
  summary: {
    totalEvents: number;
    syntheticEvents: number;
    uploadedEvents: number;
    normalEvents: number;
    suspiciousEvents: number;
    unclassifiedEvents: number;
    highRiskIncidents: number;
    totalIncidents: number;
    kbDocumentsCount: number;
  };
  threatDistribution: Array<{ name: string; count: number }>;
  dailyTrends: Array<{ date: string; normal: number; suspicious: number; unclassified: number }>;
  riskDistribution: Array<{ level: string; count: number }>;
  recentAlerts: Array<{
    id: string;
    timestamp: string;
    sourceIp: string;
    destinationIp: string;
    protocol: string;
    destinationPort: number;
    eventType: string;
    predictedClass: string;
    probabilities: Record<string, number> | null;
    isSynthetic: boolean;
  }>;
  recentInvestigations: Array<{
    id: string;
    incidentCode: string;
    createdAt: string;
    eventDescription: string;
    predictedThreatCategory: string;
    riskScore: number;
    riskLevel: string;
    analystStatus: string;
    isSynthetic: boolean;
  }>;
  activeModel: TrainedModelSummary | null;
}

export interface AuditLogEntry {
  id: number;
  actorRole: string;
  actorLabel: string;
  action: string;
  resourceType: string;
  resourceId: string | null;
  details: Record<string, unknown>;
  createdAt: string;
}
