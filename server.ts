import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import express, { type NextFunction, type Request, type Response } from 'express';
import multer from 'multer';
import { createServer as createViteServer } from 'vite';
import { ensureDataDirs, getDb, recordAudit } from './server/db/database.ts';
import {
  generateSyntheticSampleEvents,
  parseSecurityLogContent,
  type ParsedSecurityEvent,
} from './server/services/logParser.ts';
import {
  eventToFeatureVector,
  getActiveModelSummary,
  predictThreat,
  trainRandomForestModel,
} from './server/ml/randomForest.ts';
import {
  ingestKnowledgeDocument,
  queryThreatIntelligenceRag,
  seedBuiltinSecurityDocuments,
  semanticSearchKnowledgeBase,
} from './server/services/ragService.ts';
import { runMultiAgentInvestigation } from './server/agents/langgraphOrchestrator.ts';
import { isGeminiConfigured } from './server/services/geminiClient.ts';

type SocRole = 'viewer' | 'analyst' | 'admin';

interface SessionPayload {
  role: SocRole;
  label: string;
  exp: number;
}

const SESSION_SECRET = process.env.SOC_SESSION_SECRET || crypto.randomBytes(32).toString('hex');

function signSessionToken(payload: SessionPayload): string {
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(body).digest('base64url');
  return `${body}.${sig}`;
}

function verifySessionToken(token: string): SessionPayload | null {
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [body, sig] = parts;
  const expected = crypto.createHmac('sha256', SESSION_SECRET).update(body).digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expected);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  try {
    const parsed = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')) as SessionPayload;
    if (!parsed.exp || parsed.exp < Date.now()) return null;
    if (!['viewer', 'analyst', 'admin'].includes(parsed.role)) return null;
    return parsed;
  } catch {
    return null;
  }
}

interface AuthedRequest extends Request {
  socUser?: SessionPayload;
}

function attachSession(req: AuthedRequest, _res: Response, next: NextFunction): void {
  const auth = req.headers.authorization;
  if (auth && auth.startsWith('Bearer ')) {
    const verified = verifySessionToken(auth.slice(7).trim());
    if (verified) {
      req.socUser = verified;
      next();
      return;
    }
  }
  // Default unauthenticated preview session is SOC Analyst unless explicitly scoped or locked down
  req.socUser = {
    role: 'analyst',
    label: 'SOC Analyst',
    exp: Date.now() + 86400_000,
  };
  next();
}

function requireRole(allowed: SocRole[]) {
  return (req: AuthedRequest, res: Response, next: NextFunction): void => {
    const role = req.socUser?.role || 'viewer';
    if (!allowed.includes(role)) {
      res.status(403).json({
        error: `Access denied. Role "${role}" is not permitted for this action. Required: ${allowed.join(' or ')}.`,
      });
      return;
    }
    next();
  };
}

function persistParsedEvents(
  filename: string,
  format: string,
  sourceType: 'uploaded' | 'synthetic',
  totalRows: number,
  duplicateRows: number,
  missingFilled: number,
  events: ParsedSecurityEvent[],
  createdBy: string
) {
  const db = getDb();
  const batchId = crypto.randomUUID();
  const now = new Date().toISOString();
  const isSynthetic = sourceType === 'synthetic' ? 1 : 0;

  db.prepare(`
    INSERT INTO log_batches (id, filename, format, source_type, total_rows, valid_rows, duplicate_rows, missing_filled, created_by, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(batchId, filename, format, sourceType, totalRows, events.length, duplicateRows, missingFilled, createdBy, now);

  const insertEv = db.prepare(`
    INSERT INTO security_events (
      id, batch_id, event_hash, timestamp, source_ip, destination_ip, protocol, source_port, destination_port,
      event_type, failed_login_count, connection_duration, packet_count, byte_count, packets_per_sec,
      bytes_per_packet, syn_flag_count, ack_flag_count, raw_payload, is_synthetic, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const insertedIds: string[] = [];
  for (const ev of events) {
    const evId = crypto.randomUUID();
    insertedIds.push(evId);
    insertEv.run(
      evId,
      batchId,
      ev.eventHash,
      ev.timestamp,
      ev.sourceIp,
      ev.destinationIp,
      ev.protocol,
      ev.sourcePort,
      ev.destinationPort,
      ev.eventType,
      ev.failedLoginCount,
      ev.connectionDuration,
      ev.packetCount,
      ev.byteCount,
      ev.packetsPerSec,
      ev.bytesPerPacket,
      ev.synFlagCount,
      ev.ackFlagCount,
      ev.rawPayload,
      isSynthetic,
      now
    );
  }

  return { batchId, insertedIds };
}

async function startServer() {
  ensureDataDirs();
  getDb();

  const app = express();
  app.use(express.json({ limit: '5mb' }));
  app.use(attachSession);

  // Security headers compatible with AI Studio preview iframe
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
  });

  const logUpload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: 10 * 1024 * 1024 },
  });

  const docUpload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: 15 * 1024 * 1024 },
  });

function hashAdminPasscode(passcode: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(passcode, salt, 64).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

function verifyScryptHash(passcode: string, stored: string): boolean {
  const parts = stored.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const [, salt, hexHash] = parts;
  const expected = Buffer.from(hexHash, 'hex');
  const actual = crypto.scryptSync(passcode, salt, 64);
  return expected.length === actual.length && crypto.timingSafeEqual(actual, expected);
}

function getAdminAuthStatus(): { adminConfigured: boolean; adminManagedByEnv: boolean; claimedHash: string | null } {
  const envPasscode = process.env.SOC_ADMIN_PASSCODE?.trim();
  if (envPasscode) {
    return { adminConfigured: true, adminManagedByEnv: true, claimedHash: null };
  }
  const db = getDb();
  const row = db.prepare('SELECT passcode_hash FROM admin_credentials WHERE id = 1').get() as
    | { passcode_hash: string }
    | undefined;
  return {
    adminConfigured: Boolean(row?.passcode_hash),
    adminManagedByEnv: false,
    claimedHash: row?.passcode_hash || null,
  };
}

  // Health & Environment Status
  app.get('/api/health', (_req, res) => {
    const activeModel = getActiveModelSummary();
    const adminStatus = getAdminAuthStatus();
    res.json({
      status: 'ok',
      geminiConfigured: isGeminiConfigured(),
      mlTrained: Boolean(activeModel),
      mlRuntime: 'In-Process TypeScript Random Forest Engine',
      adminConfigured: adminStatus.adminConfigured,
      adminManagedByEnv: adminStatus.adminManagedByEnv,
    });
  });

  // Role Session Management (RBAC)
  app.get('/api/auth/session', (req: AuthedRequest, res) => {
    const adminStatus = getAdminAuthStatus();
    res.json({
      role: req.socUser?.role || 'analyst',
      label: req.socUser?.label || 'SOC Analyst',
      adminConfigured: adminStatus.adminConfigured,
      adminManagedByEnv: adminStatus.adminManagedByEnv,
    });
  });

  // First-run atomic Admin credential bootstrap (runs only when no env passcode or claimed hash exists)
  app.post('/api/auth/claim-admin', (req: AuthedRequest, res) => {
    const adminStatus = getAdminAuthStatus();
    if (adminStatus.adminConfigured) {
      res.status(409).json({
        error: 'Security Admin credentials are already configured. Sign in with the existing Admin password.',
      });
      return;
    }

    const { passcode, label } = (req.body || {}) as { passcode?: string; label?: string };
    const cleanPasscode = (passcode || '').trim();
    if (cleanPasscode.length < 8) {
      res.status(400).json({ error: 'Admin password must be at least 8 characters long.' });
      return;
    }

    const hashed = hashAdminPasscode(cleanPasscode);
    const cleanLabel = (label || 'Security Admin').trim().slice(0, 40) || 'Security Admin';
    const now = new Date().toISOString();
    const db = getDb();

    try {
      db.prepare(
        'INSERT INTO admin_credentials (id, passcode_hash, claimed_by, created_at) VALUES (1, ?, ?, ?)'
      ).run(hashed, cleanLabel, now);
    } catch {
      res.status(409).json({ error: 'Security Admin account has already been claimed.' });
      return;
    }

    const payload: SessionPayload = {
      role: 'admin',
      label: cleanLabel,
      exp: Date.now() + 24 * 60 * 60 * 1000,
    };
    const token = signSessionToken(payload);
    recordAudit('admin', cleanLabel, 'ADMIN_CREDENTIAL_CLAIMED', 'auth', '1', { method: 'scrypt' });
    res.json({ token, role: payload.role, label: payload.label, adminConfigured: true });
  });

  app.post('/api/auth/session', (req: AuthedRequest, res) => {
    const { role, passcode, label } = (req.body || {}) as {
      role?: string;
      passcode?: string;
      label?: string;
    };
    if (!role || !['viewer', 'analyst', 'admin'].includes(role)) {
      res.status(400).json({ error: 'Invalid role requested.' });
      return;
    }

    if (role === 'admin') {
      const envPasscode = process.env.SOC_ADMIN_PASSCODE?.trim();
      const provided = (passcode || '').trim();
      if (envPasscode) {
        const a = Buffer.from(provided);
        const b = Buffer.from(envPasscode);
        if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
          recordAudit(req.socUser?.role || 'analyst', req.socUser?.label || 'User', 'ADMIN_ELEVATION_DENIED', 'auth', null, {
            reason: 'invalid_env_passcode',
          });
          res.status(401).json({ error: 'Invalid Security Admin passcode.' });
          return;
        }
      } else {
        const adminStatus = getAdminAuthStatus();
        if (!adminStatus.claimedHash) {
          res.status(400).json({
            error: 'No Security Admin password has been configured yet. Complete the first-run Admin setup form first.',
          });
          return;
        }
        if (!provided || !verifyScryptHash(provided, adminStatus.claimedHash)) {
          recordAudit(req.socUser?.role || 'analyst', req.socUser?.label || 'User', 'ADMIN_ELEVATION_DENIED', 'auth', null, {
            reason: 'invalid_claimed_password',
          });
          res.status(401).json({ error: 'Invalid Security Admin password.' });
          return;
        }
      }
    }

    const cleanLabel =
      (label || (role === 'admin' ? 'Security Admin' : role === 'analyst' ? 'SOC Analyst' : 'Read-Only Auditor')).slice(0, 40);
    const payload: SessionPayload = {
      role: role as SocRole,
      label: cleanLabel,
      exp: Date.now() + 24 * 60 * 60 * 1000,
    };
    const token = signSessionToken(payload);
    recordAudit(payload.role, payload.label, 'SESSION_ROLE_SWITCH', 'auth', null, { role: payload.role });
    res.json({ token, role: payload.role, label: payload.label });
  });

  // Dashboard Telemetry (Strictly DB-backed)
  app.get('/api/dashboard', (_req, res) => {
    const db = getDb();
    const totalEventsRow = db.prepare('SELECT COUNT(*) as cnt FROM security_events').get() as { cnt: number };
    const syntheticEventsRow = db.prepare('SELECT COUNT(*) as cnt FROM security_events WHERE is_synthetic = 1').get() as { cnt: number };
    const classifiedEvents = db
      .prepare('SELECT ml_predicted_class, timestamp, is_synthetic FROM security_events')
      .all() as Array<{ ml_predicted_class: string | null; timestamp: string; is_synthetic: number }>;

    let normalEvents = 0;
    let suspiciousEvents = 0;
    let unclassifiedEvents = 0;
    const categoryCounts = new Map<string, number>();
    const dailyTrendMap = new Map<string, { date: string; normal: number; suspicious: number; unclassified: number }>();

    for (const ev of classifiedEvents) {
      const day = ev.timestamp.slice(0, 10);
      if (!dailyTrendMap.has(day)) {
        dailyTrendMap.set(day, { date: day, normal: 0, suspicious: 0, unclassified: 0 });
      }
      const bucket = dailyTrendMap.get(day)!;

      if (!ev.ml_predicted_class) {
        unclassifiedEvents++;
        bucket.unclassified++;
      } else {
        const cls = ev.ml_predicted_class;
        categoryCounts.set(cls, (categoryCounts.get(cls) || 0) + 1);
        if (cls.toUpperCase() === 'BENIGN' || cls.toUpperCase() === 'NORMAL') {
          normalEvents++;
          bucket.normal++;
        } else {
          suspiciousEvents++;
          bucket.suspicious++;
        }
      }
    }

    const incidents = db
      .prepare(
        `SELECT id, incident_code, created_at, event_description, predicted_threat_category, risk_score, risk_level, analyst_status, is_synthetic
         FROM incidents ORDER BY created_at DESC LIMIT 50`
      )
      .all() as Array<{
      id: string;
      incident_code: string;
      created_at: string;
      event_description: string;
      predicted_threat_category: string;
      risk_score: number;
      risk_level: string;
      analyst_status: string;
      is_synthetic: number;
    }>;

    const highRiskIncidents = incidents.filter(
      (i) => i.risk_level === 'High' || i.risk_level === 'Critical'
    ).length;

    const riskDistributionMap = new Map<string, number>([
      ['Low', 0],
      ['Medium', 0],
      ['High', 0],
      ['Critical', 0],
    ]);
    for (const inc of incidents) {
      riskDistributionMap.set(inc.risk_level, (riskDistributionMap.get(inc.risk_level) || 0) + 1);
    }

    const recentAlerts = db
      .prepare(
        `SELECT id, timestamp, source_ip, destination_ip, protocol, destination_port, event_type, ml_predicted_class, ml_probabilities_json, is_synthetic
         FROM security_events
         WHERE ml_predicted_class IS NOT NULL AND UPPER(ml_predicted_class) NOT IN ('BENIGN', 'NORMAL')
         ORDER BY created_at DESC LIMIT 8`
      )
      .all() as Array<Record<string, unknown>>;

    const activeModel = getActiveModelSummary();
    const kbDocsCount = (db.prepare('SELECT COUNT(*) as cnt FROM rag_documents').get() as { cnt: number }).cnt;

    res.json({
      summary: {
        totalEvents: totalEventsRow.cnt,
        syntheticEvents: syntheticEventsRow.cnt,
        uploadedEvents: totalEventsRow.cnt - syntheticEventsRow.cnt,
        normalEvents,
        suspiciousEvents,
        unclassifiedEvents,
        highRiskIncidents,
        totalIncidents: incidents.length,
        kbDocumentsCount: kbDocsCount,
      },
      threatDistribution: Array.from(categoryCounts.entries()).map(([name, count]) => ({ name, count })),
      dailyTrends: Array.from(dailyTrendMap.values()).sort((a, b) => a.date.localeCompare(b.date)),
      riskDistribution: Array.from(riskDistributionMap.entries()).map(([level, count]) => ({ level, count })),
      recentAlerts: recentAlerts.map((a) => ({
        id: a.id,
        timestamp: a.timestamp,
        sourceIp: a.source_ip,
        destinationIp: a.destination_ip,
        protocol: a.protocol,
        destinationPort: a.destination_port,
        eventType: a.event_type,
        predictedClass: a.ml_predicted_class,
        probabilities: a.ml_probabilities_json ? JSON.parse(String(a.ml_probabilities_json)) : null,
        isSynthetic: Boolean(a.is_synthetic),
      })),
      recentInvestigations: incidents.slice(0, 6).map((i) => ({
        id: i.id,
        incidentCode: i.incident_code,
        createdAt: i.created_at,
        eventDescription: i.event_description,
        predictedThreatCategory: i.predicted_threat_category,
        riskScore: i.risk_score,
        riskLevel: i.risk_level,
        analystStatus: i.analyst_status,
        isSynthetic: Boolean(i.is_synthetic),
      })),
      activeModel,
    });
  });

  // Security Log Upload & Parsing
  app.post('/api/logs/upload', requireRole(['analyst', 'admin']), logUpload.single('file'), (req: AuthedRequest, res) => {
    try {
      let filename = 'pasted_logs.txt';
      let content = '';

      if (req.file) {
        filename = path.basename(req.file.originalname);
        const ext = filename.toLowerCase().split('.').pop() || '';
        if (!['csv', 'json', 'ndjson', 'txt', 'log'].includes(ext)) {
          res.status(400).json({ error: 'Unsupported log file format. Allowed: CSV, JSON, NDJSON, TXT, LOG.' });
          return;
        }
        content = req.file.buffer.toString('utf8');
      } else if (req.body && typeof req.body.content === 'string') {
        filename = path.basename(String(req.body.filename || 'pasted_logs.txt'));
        content = req.body.content;
      } else {
        res.status(400).json({ error: 'No log file or content provided.' });
        return;
      }

      if (!content.trim()) {
        res.status(400).json({ error: 'Uploaded log content is empty.' });
        return;
      }

      const parsed = parseSecurityLogContent(filename, content);
      if (parsed.validRows === 0) {
        res.status(400).json({
          error:
            parsed.duplicateRows > 0
              ? `All ${parsed.duplicateRows} parsed rows were already ingested (duplicate detection triggered).`
              : 'No valid log events could be extracted from the file.',
          warnings: parsed.warnings,
        });
        return;
      }

      const { batchId, insertedIds } = persistParsedEvents(
        filename,
        parsed.format,
        'uploaded',
        parsed.totalRows,
        parsed.duplicateRows,
        parsed.missingFilled,
        parsed.events,
        req.socUser?.label || 'SOC Analyst'
      );

      recordAudit(req.socUser?.role || 'analyst', req.socUser?.label || 'Analyst', 'LOGS_UPLOADED', 'log_batch', batchId, {
        filename,
        format: parsed.format,
        validRows: parsed.validRows,
        duplicateRows: parsed.duplicateRows,
        missingFilled: parsed.missingFilled,
      });

      res.json({
        batchId,
        filename,
        format: parsed.format,
        totalRows: parsed.totalRows,
        validRows: parsed.validRows,
        duplicateRows: parsed.duplicateRows,
        missingFilled: parsed.missingFilled,
        warnings: parsed.warnings,
        insertedIds,
        preview: parsed.events.slice(0, 25),
      });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Failed to parse security logs.' });
    }
  });

  app.post('/api/logs/load-sample', requireRole(['analyst', 'admin']), (req: AuthedRequest, res) => {
    const scenario = String((req.body && req.body.scenario) || 'mixed_demo');
    const { filename, events } = generateSyntheticSampleEvents(scenario);
    const { batchId, insertedIds } = persistParsedEvents(
      filename,
      'json',
      'synthetic',
      events.length,
      0,
      0,
      events,
      req.socUser?.label || 'SOC Analyst'
    );

    recordAudit(req.socUser?.role || 'analyst', req.socUser?.label || 'Analyst', 'SYNTHETIC_SAMPLE_LOADED', 'log_batch', batchId, {
      scenario,
      count: events.length,
    });

    res.json({
      batchId,
      filename,
      sourceType: 'synthetic',
      validRows: events.length,
      insertedIds,
      events,
    });
  });

  app.get('/api/logs', (req, res) => {
    const db = getDb();
    const limit = Math.min(200, Math.max(10, Number(req.query.limit) || 100));
    const batchId = req.query.batchId ? String(req.query.batchId) : null;

    const batches = db
      .prepare('SELECT * FROM log_batches ORDER BY created_at DESC LIMIT 30')
      .all();

    const eventsQuery = batchId
      ? db
          .prepare('SELECT * FROM security_events WHERE batch_id = ? ORDER BY created_at DESC LIMIT ?')
          .all(batchId, limit)
      : db.prepare('SELECT * FROM security_events ORDER BY created_at DESC LIMIT ?').all(limit);

    const events = (eventsQuery as Array<Record<string, unknown>>).map((row) => ({
      id: row.id,
      batchId: row.batch_id,
      timestamp: row.timestamp,
      sourceIp: row.source_ip,
      destinationIp: row.destination_ip,
      protocol: row.protocol,
      sourcePort: row.source_port,
      destinationPort: row.destination_port,
      eventType: row.event_type,
      failedLoginCount: row.failed_login_count,
      connectionDuration: row.connection_duration,
      packetCount: row.packet_count,
      byteCount: row.byte_count,
      packetsPerSec: row.packets_per_sec,
      bytesPerPacket: row.bytes_per_packet,
      synFlagCount: row.syn_flag_count,
      ackFlagCount: row.ack_flag_count,
      rawPayload: row.raw_payload,
      isSynthetic: Boolean(row.is_synthetic),
      mlPredictedClass: row.ml_predicted_class,
      mlProbabilities: row.ml_probabilities_json ? JSON.parse(String(row.ml_probabilities_json)) : null,
      mlModelVersion: row.ml_model_version,
      mlPredictedAt: row.ml_predicted_at,
    }));

    res.json({ batches, events });
  });

  app.delete('/api/logs/batch/:batchId', requireRole(['admin']), (req: AuthedRequest, res) => {
    const db = getDb();
    const { batchId } = req.params;
    db.prepare('DELETE FROM log_batches WHERE id = ?').run(batchId);
    recordAudit(req.socUser?.role || 'admin', req.socUser?.label || 'Admin', 'LOG_BATCH_DELETED', 'log_batch', batchId, {});
    res.json({ deleted: true, batchId });
  });

  // Machine Learning Endpoints
  app.get('/api/ml/status', (_req, res) => {
    const model = getActiveModelSummary();
    if (!model) {
      res.json({
        trained: false,
        message: 'Model not trained. Train the Random Forest classifier on CICIDS2017 flows or upload a labeled CSV dataset.',
      });
      return;
    }
    res.json({ trained: true, model });
  });

  app.post('/api/ml/train', requireRole(['analyst', 'admin']), logUpload.single('dataset'), (req: AuthedRequest, res) => {
    try {
      const body = (req.body || {}) as Record<string, unknown>;
      let csvContent: string | undefined;
      let datasetName: string | undefined;

      if (req.file) {
        csvContent = req.file.buffer.toString('utf8');
        datasetName = path.basename(req.file.originalname);
      }

      const result = trainRandomForestModel({
        csvContent,
        datasetName,
        nEstimators: body.nEstimators ? Number(body.nEstimators) : 30,
        maxDepth: body.maxDepth ? Number(body.maxDepth) : 9,
        testSize: body.testSize ? Number(body.testSize) : 0.25,
        classWeightBalanced: body.classWeightBalanced === undefined ? true : body.classWeightBalanced !== 'false' && body.classWeightBalanced !== false,
        seed: body.seed ? Number(body.seed) : 42,
      });

      recordAudit(req.socUser?.role || 'analyst', req.socUser?.label || 'Analyst', 'ML_MODEL_TRAINED', 'ml_model', result.modelId, {
        modelVersion: result.modelVersion,
        datasetName: result.datasetName,
        accuracy: result.accuracy,
        f1Macro: result.f1Macro,
      });

      res.json({ trained: true, model: result });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Model training failed.' });
    }
  });

  app.post('/api/ml/predict', requireRole(['analyst', 'admin']), async (req: AuthedRequest, res) => {
    try {
      const { eventIds } = (req.body || {}) as { eventIds?: string[] };
      if (!Array.isArray(eventIds) || eventIds.length === 0) {
        res.status(400).json({ error: 'Provide one or more eventIds to classify.' });
        return;
      }

      const db = getDb();
      const predictions: Array<{ eventId: string } & Awaited<ReturnType<typeof predictThreat>>> = [];

      for (const id of eventIds.slice(0, 100)) {
        const row = db.prepare('SELECT * FROM security_events WHERE id = ?').get(id) as Record<string, unknown> | undefined;
        if (!row) continue;

        const vec = eventToFeatureVector({
          destinationPort: Number(row.destination_port),
          protocol: String(row.protocol),
          failedLoginCount: Number(row.failed_login_count),
          connectionDuration: Number(row.connection_duration),
          packetCount: Number(row.packet_count),
          byteCount: Number(row.byte_count),
          packetsPerSec: Number(row.packets_per_sec),
          bytesPerPacket: Number(row.bytes_per_packet),
          synFlagCount: Number(row.syn_flag_count),
          ackFlagCount: Number(row.ack_flag_count),
        });

        const pred = await predictThreat(vec);
        db.prepare(`
          UPDATE security_events
          SET ml_predicted_class = ?, ml_probabilities_json = ?, ml_model_version = ?, ml_predicted_at = ?
          WHERE id = ?
        `).run(pred.predictedClass, JSON.stringify(pred.probabilities), pred.modelVersion, pred.predictionTimestamp, id);

        predictions.push({ eventId: id, ...pred });
      }

      recordAudit(req.socUser?.role || 'analyst', req.socUser?.label || 'Analyst', 'ML_PREDICTION_RUN', 'security_event', null, {
        eventCount: predictions.length,
      });

      res.json({ predictions });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'ML prediction failed.';
      const status = msg.includes('MODEL_NOT_TRAINED') ? 400 : 500;
      res.status(status).json({ error: msg });
    }
  });

  // RAG Knowledge Base Endpoints
  app.get('/api/rag/documents', (_req, res) => {
    const db = getDb();
    const docs = db.prepare('SELECT * FROM rag_documents ORDER BY created_at DESC').all();
    res.json({ documents: docs });
  });

  app.post('/api/rag/upload', requireRole(['analyst', 'admin']), docUpload.single('file'), async (req: AuthedRequest, res) => {
    try {
      if (!req.file) {
        res.status(400).json({ error: 'No document uploaded.' });
        return;
      }
      const filename = path.basename(req.file.originalname);
      const ext = filename.toLowerCase().split('.').pop() || '';
      if (!['pdf', 'txt', 'md'].includes(ext)) {
        res.status(400).json({ error: 'Only PDF, TXT, and MD documents are supported.' });
        return;
      }
      const category = String((req.body && req.body.category) || 'Cybersecurity Guideline').slice(0, 60);
      const ingested = await ingestKnowledgeDocument({
        filename,
        buffer: req.file.buffer,
        category,
        uploadedBy: req.socUser?.label || 'Security Admin',
      });

      recordAudit(req.socUser?.role || 'analyst', req.socUser?.label || 'User', 'KB_DOCUMENT_UPLOADED', 'rag_document', ingested.documentId, {
        filename: ingested.filename,
        chunks: ingested.chunkCount,
        embeddingModel: ingested.embeddingModel,
      });

      res.json({ document: ingested });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Failed to ingest document.' });
    }
  });

  app.post('/api/rag/seed-standard-docs', requireRole(['analyst', 'admin']), async (req: AuthedRequest, res) => {
    try {
      const ingested = await seedBuiltinSecurityDocuments(req.socUser?.label || 'Security Admin');
      recordAudit(req.socUser?.role || 'analyst', req.socUser?.label || 'User', 'KB_REFERENCE_DOCS_SEEDED', 'rag_document', null, {
        addedCount: ingested.length,
      });
      res.json({ ingested });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Failed to load reference documents.' });
    }
  });

  app.post('/api/rag/search', async (req, res) => {
    try {
      const { query, topK } = (req.body || {}) as { query?: string; topK?: number };
      if (!query || !query.trim()) {
        res.status(400).json({ error: 'Search query is required.' });
        return;
      }
      const results = await semanticSearchKnowledgeBase(query.trim(), Math.min(10, Math.max(1, Number(topK) || 4)), 0.12);
      res.json({ query: query.trim(), results });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Semantic search failed.' });
    }
  });

  app.post('/api/rag/query', async (req, res) => {
    try {
      const { query, topK } = (req.body || {}) as { query?: string; topK?: number };
      if (!query || !query.trim()) {
        res.status(400).json({ error: 'Question query is required.' });
        return;
      }
      const result = await queryThreatIntelligenceRag(query.trim(), Math.min(8, Math.max(1, Number(topK) || 4)));
      res.json(result);
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'RAG intelligence query failed.' });
    }
  });

  app.delete('/api/rag/documents/:id', requireRole(['admin']), (req: AuthedRequest, res) => {
    const db = getDb();
    const { id } = req.params;
    db.prepare('DELETE FROM rag_documents WHERE id = ?').run(id);
    recordAudit(req.socUser?.role || 'admin', req.socUser?.label || 'Admin', 'KB_DOCUMENT_DELETED', 'rag_document', id, {});
    res.json({ deleted: true, id });
  });

  // Multi-Agent LangGraph Investigation Endpoints
  app.post('/api/investigate/run', requireRole(['analyst', 'admin']), async (req: AuthedRequest, res) => {
    try {
      const { eventId } = (req.body || {}) as { eventId?: string };
      if (!eventId) {
        res.status(400).json({ error: 'eventId is required.' });
        return;
      }
      const incident = await runMultiAgentInvestigation(eventId);
      recordAudit(req.socUser?.role || 'analyst', req.socUser?.label || 'Analyst', 'LANGGRAPH_INVESTIGATION_COMPLETED', 'incident', incident.id, {
        incidentCode: incident.incidentCode,
        predictedThreatCategory: incident.predictedThreatCategory,
        riskScore: incident.riskScore,
        riskLevel: incident.riskLevel,
      });
      res.json({ incident });
    } catch (err) {
      const e = err as Error & { agentTrace?: unknown };
      res.status(400).json({
        error: e.message || 'Multi-agent investigation failed.',
        agentTrace: e.agentTrace || null,
      });
    }
  });

  app.get('/api/incidents', (_req, res) => {
    const db = getDb();
    const rows = db.prepare('SELECT * FROM incidents ORDER BY created_at DESC LIMIT 100').all() as Array<Record<string, unknown>>;
    const incidents = rows.map((row) => ({
      id: row.id,
      eventId: row.event_id,
      incidentCode: row.incident_code,
      createdAt: row.created_at,
      eventDescription: row.event_description,
      predictedThreatCategory: row.predicted_threat_category,
      mlProbabilities: JSON.parse(String(row.ml_probabilities_json)),
      mlModelVersion: row.ml_model_version,
      riskScore: row.risk_score,
      riskLevel: row.risk_level,
      riskBreakdown: JSON.parse(String(row.risk_breakdown_json)),
      logEvidence: JSON.parse(String(row.log_evidence_json)),
      ragCitations: JSON.parse(String(row.rag_citations_json)),
      investigationExplanation: row.investigation_explanation,
      possibleImpact: row.possible_impact,
      defensiveRecommendations: JSON.parse(String(row.defensive_recommendations_json)),
      agentTrace: JSON.parse(String(row.agent_trace_json)),
      analystStatus: row.analyst_status,
      analystNotes: row.analyst_notes,
      reviewedBy: row.reviewed_by,
      reviewedAt: row.reviewed_at,
      isSynthetic: Boolean(row.is_synthetic),
    }));
    res.json({ incidents });
  });

  app.patch('/api/incidents/:id/review', requireRole(['analyst', 'admin']), (req: AuthedRequest, res) => {
    const { id } = req.params;
    const { analystStatus, analystNotes, approvedRecommendationIds } = (req.body || {}) as {
      analystStatus?: string;
      analystNotes?: string;
      approvedRecommendationIds?: string[];
    };

    if (!analystStatus || !['pending_review', 'approved', 'escalated', 'dismissed'].includes(analystStatus)) {
      res.status(400).json({ error: 'Invalid analystStatus.' });
      return;
    }

    const db = getDb();
    const existing = db.prepare('SELECT * FROM incidents WHERE id = ?').get(id) as Record<string, unknown> | undefined;
    if (!existing) {
      res.status(404).json({ error: 'Incident not found.' });
      return;
    }

    let recs = JSON.parse(String(existing.defensive_recommendations_json)) as Array<{
      id: string;
      approved: boolean;
      [k: string]: unknown;
    }>;
    if (Array.isArray(approvedRecommendationIds)) {
      const approvedSet = new Set(approvedRecommendationIds);
      recs = recs.map((r) => ({ ...r, approved: approvedSet.has(r.id) }));
    }

    const now = new Date().toISOString();
    const reviewer = req.socUser?.label || 'SOC Analyst';
    db.prepare(`
      UPDATE incidents
      SET analyst_status = ?, analyst_notes = ?, defensive_recommendations_json = ?, reviewed_by = ?, reviewed_at = ?
      WHERE id = ?
    `).run(analystStatus, String(analystNotes || '').slice(0, 1500), JSON.stringify(recs), reviewer, now, id);

    recordAudit(req.socUser?.role || 'analyst', reviewer, 'INCIDENT_HUMAN_REVIEW', 'incident', id, {
      analystStatus,
      approvedCount: recs.filter((r) => r.approved).length,
    });

    res.json({ updated: true, analystStatus, reviewedBy: reviewer, reviewedAt: now, defensiveRecommendations: recs });
  });

  // Audit Logs & Settings
  app.get('/api/audit', (_req, res) => {
    const db = getDb();
    const logs = db.prepare('SELECT * FROM audit_logs ORDER BY id DESC LIMIT 100').all() as Array<Record<string, unknown>>;
    res.json({
      logs: logs.map((l) => ({
        id: l.id,
        actorRole: l.actor_role,
        actorLabel: l.actor_label,
        action: l.action,
        resourceType: l.resource_type,
        resourceId: l.resource_id,
        details: JSON.parse(String(l.details_json)),
        createdAt: l.created_at,
      })),
    });
  });

  app.get('/api/settings', (_req, res) => {
    const db = getDb();
    const rows = db.prepare('SELECT key, value, updated_at FROM app_settings').all() as Array<{
      key: string;
      value: string;
      updated_at: string;
    }>;
    const settings: Record<string, string> = {};
    for (const r of rows) settings[r.key] = r.value;
    res.json({ settings });
  });

  app.put('/api/settings', requireRole(['admin']), (req: AuthedRequest, res) => {
    const { settings } = (req.body || {}) as { settings?: Record<string, string | number> };
    if (!settings || typeof settings !== 'object') {
      res.status(400).json({ error: 'Invalid settings payload.' });
      return;
    }
    const allowedKeys = new Set([
      'rag_top_k',
      'rag_min_similarity',
      'risk_threshold_high',
      'risk_threshold_critical',
      'max_upload_mb',
    ]);
    const db = getDb();
    const now = new Date().toISOString();
    const upsert = db.prepare(
      'INSERT INTO app_settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at'
    );
    for (const [k, v] of Object.entries(settings)) {
      if (allowedKeys.has(k)) {
        upsert.run(k, String(v).slice(0, 100), now);
      }
    }
    recordAudit(req.socUser?.role || 'admin', req.socUser?.label || 'Admin', 'SETTINGS_UPDATED', 'app_settings', null, {
      keys: Object.keys(settings).filter((k) => allowedKeys.has(k)),
    });
    res.json({ updated: true });
  });

  // Ensure unmatched /api/* routes and upload/multer errors return structured JSON
  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  app.use((err: unknown, req: Request, res: Response, next: NextFunction) => {
    if (!req.path.startsWith('/api')) {
      next(err);
      return;
    }
    if (err instanceof multer.MulterError) {
      const msg =
        err.code === 'LIMIT_FILE_SIZE'
          ? 'Uploaded file exceeds maximum allowed size limit.'
          : `Upload error: ${err.message}`;
      res.status(400).json({ error: msg });
      return;
    }
    const message = err instanceof Error ? err.message : 'Internal server error.';
    res.status(500).json({ error: message });
  });

  // Mount Vite middleware in dev or static dist in production
  const isProd = process.env.NODE_ENV === 'production';
  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(process.cwd(), 'dist');
    if (fs.existsSync(distPath)) {
      app.use(express.static(distPath));
      app.get('*', (_req, res) => {
        res.sendFile(path.join(distPath, 'index.html'));
      });
    }
  }

  const PORT = 3000;
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`SentinelGraph SOC server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Fatal server startup error:', err);
  process.exit(1);
});
