import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const DATA_DIR = path.resolve(process.cwd(), 'data');
const DB_PATH = path.join(DATA_DIR, 'sentinelgraph.db');

let dbInstance: DatabaseSync | null = null;

export function ensureDataDirs(): void {
  const dirs = [
    DATA_DIR,
    path.join(DATA_DIR, 'models'),
    path.join(DATA_DIR, 'datasets'),
    path.join(DATA_DIR, 'uploads'),
    path.join(DATA_DIR, 'docs'),
  ];
  for (const dir of dirs) {
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
  }
}

export function getDb(): DatabaseSync {
  if (dbInstance) {
    return dbInstance;
  }
  ensureDataDirs();
  const db = new DatabaseSync(DB_PATH);
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec('PRAGMA foreign_keys = ON;');

  db.exec(`
    CREATE TABLE IF NOT EXISTS log_batches (
      id TEXT PRIMARY KEY,
      filename TEXT NOT NULL,
      format TEXT NOT NULL,
      source_type TEXT NOT NULL DEFAULT 'uploaded',
      total_rows INTEGER NOT NULL,
      valid_rows INTEGER NOT NULL,
      duplicate_rows INTEGER NOT NULL DEFAULT 0,
      missing_filled INTEGER NOT NULL DEFAULT 0,
      created_by TEXT NOT NULL DEFAULT 'analyst',
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS security_events (
      id TEXT PRIMARY KEY,
      batch_id TEXT NOT NULL,
      event_hash TEXT NOT NULL,
      timestamp TEXT NOT NULL,
      source_ip TEXT NOT NULL,
      destination_ip TEXT NOT NULL,
      protocol TEXT NOT NULL,
      source_port INTEGER NOT NULL,
      destination_port INTEGER NOT NULL,
      event_type TEXT NOT NULL,
      failed_login_count INTEGER NOT NULL DEFAULT 0,
      connection_duration REAL NOT NULL DEFAULT 0,
      packet_count INTEGER NOT NULL DEFAULT 1,
      byte_count INTEGER NOT NULL DEFAULT 64,
      packets_per_sec REAL NOT NULL DEFAULT 1,
      bytes_per_packet REAL NOT NULL DEFAULT 64,
      syn_flag_count INTEGER NOT NULL DEFAULT 0,
      ack_flag_count INTEGER NOT NULL DEFAULT 0,
      raw_payload TEXT NOT NULL,
      is_synthetic INTEGER NOT NULL DEFAULT 0,
      ml_predicted_class TEXT,
      ml_probabilities_json TEXT,
      ml_model_version TEXT,
      ml_predicted_at TEXT,
      created_at TEXT NOT NULL,
      FOREIGN KEY (batch_id) REFERENCES log_batches(id) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_events_batch ON security_events(batch_id);
    CREATE INDEX IF NOT EXISTS idx_events_hash ON security_events(event_hash);
    CREATE INDEX IF NOT EXISTS idx_events_ts ON security_events(timestamp);

    CREATE TABLE IF NOT EXISTS ml_models (
      id TEXT PRIMARY KEY,
      model_version TEXT NOT NULL,
      algorithm TEXT NOT NULL,
      runtime TEXT NOT NULL,
      dataset_name TEXT NOT NULL,
      dataset_rows INTEGER NOT NULL,
      train_rows INTEGER NOT NULL,
      test_rows INTEGER NOT NULL,
      feature_names_json TEXT NOT NULL,
      classes_json TEXT NOT NULL,
      accuracy REAL NOT NULL,
      precision_macro REAL NOT NULL,
      recall_macro REAL NOT NULL,
      f1_macro REAL NOT NULL,
      roc_auc_ovr REAL,
      false_positive_rate REAL NOT NULL,
      confusion_matrix_json TEXT NOT NULL,
      class_report_json TEXT NOT NULL,
      hyperparameters_json TEXT NOT NULL,
      model_artifact_path TEXT NOT NULL,
      is_active INTEGER NOT NULL DEFAULT 1,
      trained_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS rag_documents (
      id TEXT PRIMARY KEY,
      filename TEXT NOT NULL,
      doc_type TEXT NOT NULL,
      category TEXT NOT NULL,
      page_count INTEGER NOT NULL DEFAULT 1,
      chunk_count INTEGER NOT NULL DEFAULT 0,
      embedding_model TEXT NOT NULL,
      is_builtin_reference INTEGER NOT NULL DEFAULT 0,
      file_size_bytes INTEGER NOT NULL DEFAULT 0,
      uploaded_by TEXT NOT NULL DEFAULT 'admin',
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS rag_chunks (
      id TEXT PRIMARY KEY,
      document_id TEXT NOT NULL,
      chunk_index INTEGER NOT NULL,
      page_number INTEGER NOT NULL DEFAULT 1,
      content TEXT NOT NULL,
      embedding_json TEXT NOT NULL,
      FOREIGN KEY (document_id) REFERENCES rag_documents(id) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_rag_chunks_doc ON rag_chunks(document_id);

    CREATE TABLE IF NOT EXISTS incidents (
      id TEXT PRIMARY KEY,
      event_id TEXT NOT NULL,
      incident_code TEXT NOT NULL,
      created_at TEXT NOT NULL,
      event_description TEXT NOT NULL,
      predicted_threat_category TEXT NOT NULL,
      ml_probabilities_json TEXT NOT NULL,
      ml_model_version TEXT NOT NULL,
      risk_score INTEGER NOT NULL,
      risk_level TEXT NOT NULL,
      risk_breakdown_json TEXT NOT NULL,
      log_evidence_json TEXT NOT NULL,
      rag_citations_json TEXT NOT NULL,
      investigation_explanation TEXT NOT NULL,
      possible_impact TEXT NOT NULL,
      defensive_recommendations_json TEXT NOT NULL,
      agent_trace_json TEXT NOT NULL,
      analyst_status TEXT NOT NULL DEFAULT 'pending_review',
      analyst_notes TEXT NOT NULL DEFAULT '',
      reviewed_by TEXT,
      reviewed_at TEXT,
      is_synthetic INTEGER NOT NULL DEFAULT 0,
      FOREIGN KEY (event_id) REFERENCES security_events(id) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_incidents_created ON incidents(created_at);

    CREATE TABLE IF NOT EXISTS audit_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      actor_role TEXT NOT NULL,
      actor_label TEXT NOT NULL,
      action TEXT NOT NULL,
      resource_type TEXT NOT NULL,
      resource_id TEXT,
      details_json TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS app_settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS admin_credentials (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      passcode_hash TEXT NOT NULL,
      claimed_by TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
  `);

  // Initialize default settings if empty
  const existing = db.prepare('SELECT COUNT(*) as cnt FROM app_settings').get() as { cnt: number };
  if (existing.cnt === 0) {
    const now = new Date().toISOString();
    const insertSetting = db.prepare('INSERT INTO app_settings (key, value, updated_at) VALUES (?, ?, ?)');
    insertSetting.run('rag_top_k', '4', now);
    insertSetting.run('rag_min_similarity', '0.18', now);
    insertSetting.run('risk_threshold_high', '65', now);
    insertSetting.run('risk_threshold_critical', '85', now);
    insertSetting.run('max_upload_mb', '10', now);
  }

  dbInstance = db;
  return db;
}

export function recordAudit(
  actorRole: string,
  actorLabel: string,
  action: string,
  resourceType: string,
  resourceId: string | null,
  details: Record<string, unknown>
): void {
  const db = getDb();
  const stmt = db.prepare(
    'INSERT INTO audit_logs (actor_role, actor_label, action, resource_type, resource_id, details_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)'
  );
  stmt.run(
    actorRole,
    actorLabel,
    action,
    resourceType,
    resourceId,
    JSON.stringify(details),
    new Date().toISOString()
  );
}
