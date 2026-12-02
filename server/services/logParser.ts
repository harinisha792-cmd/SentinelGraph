import crypto from 'node:crypto';
import { getDb } from '../db/database.ts';

export interface ParsedSecurityEvent {
  eventHash: string;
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
  missingFieldsCount: number;
}

export interface LogParseResult {
  format: 'csv' | 'json' | 'txt';
  totalRows: number;
  validRows: number;
  duplicateRows: number;
  missingFilled: number;
  events: ParsedSecurityEvent[];
  warnings: string[];
}

function sanitizeText(val: unknown, maxLen = 500): string {
  if (val === null || val === undefined) return '';
  return String(val)
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '')
    .trim()
    .slice(0, maxLen);
}

function parseSafeNumber(val: unknown, fallback: number, min = 0, max = 1e9): { num: number; imputed: boolean } {
  if (val === null || val === undefined || val === '' || val === '-' || val === 'N/A' || val === 'NaN') {
    return { num: fallback, imputed: true };
  }
  const n = Number(val);
  if (!Number.isFinite(n)) {
    return { num: fallback, imputed: true };
  }
  return { num: Math.min(max, Math.max(min, n)), imputed: false };
}

function normalizeTimestamp(raw: unknown): { iso: string; imputed: boolean } {
  if (!raw || String(raw).trim() === '') {
    return { iso: new Date().toISOString(), imputed: true };
  }
  const str = sanitizeText(raw, 80);
  if (/^\d{10}$/.test(str)) {
    return { iso: new Date(Number(str) * 1000).toISOString(), imputed: false };
  }
  if (/^\d{13}$/.test(str)) {
    return { iso: new Date(Number(str)).toISOString(), imputed: false };
  }
  const d = new Date(str);
  if (!Number.isNaN(d.getTime())) {
    return { iso: d.toISOString(), imputed: false };
  }
  // Syslog format e.g. "Nov 26 14:22:09"
  const syslogMatch = str.match(/^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})/);
  if (syslogMatch) {
    const year = new Date().getUTCFullYear();
    const parsed = new Date(`${syslogMatch[1]} ${syslogMatch[2]} ${year} ${syslogMatch[3]} UTC`);
    if (!Number.isNaN(parsed.getTime())) {
      return { iso: parsed.toISOString(), imputed: false };
    }
  }
  return { iso: new Date().toISOString(), imputed: true };
}

function normalizeIp(raw: unknown): { ip: string; imputed: boolean } {
  const s = sanitizeText(raw, 64);
  const ipv4 = s.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/);
  if (ipv4) return { ip: ipv4[0], imputed: false };
  if (/^[0-9a-fA-F:]{3,39}$/.test(s) && s.includes(':')) return { ip: s, imputed: false };
  return { ip: '0.0.0.0', imputed: true };
}

function normalizeProtocol(raw: unknown): { proto: string; imputed: boolean } {
  const s = sanitizeText(raw, 20).toUpperCase();
  if (!s) return { proto: 'TCP', imputed: true };
  if (s === '6') return { proto: 'TCP', imputed: false };
  if (s === '17') return { proto: 'UDP', imputed: false };
  if (s === '1') return { proto: 'ICMP', imputed: false };
  if (['TCP', 'UDP', 'ICMP', 'HTTP', 'HTTPS', 'SSH', 'DNS', 'FTP', 'TLS'].includes(s)) {
    return { proto: s, imputed: false };
  }
  return { proto: s.slice(0, 12), imputed: false };
}

function getField(obj: Record<string, unknown>, candidates: string[]): unknown {
  const lowerMap = new Map<string, unknown>();
  for (const [k, v] of Object.entries(obj)) {
    lowerMap.set(k.toLowerCase().replace(/[^a-z0-9]/g, ''), v);
  }
  for (const c of candidates) {
    const norm = c.toLowerCase().replace(/[^a-z0-9]/g, '');
    if (lowerMap.has(norm)) return lowerMap.get(norm);
  }
  return undefined;
}

function normalizeRecord(record: Record<string, unknown>, rawLine: string): ParsedSecurityEvent {
  let missing = 0;

  const tsRes = normalizeTimestamp(getField(record, ['timestamp', 'ts', 'time', 'date', 'event_time', 'datetime']));
  if (tsRes.imputed) missing++;

  const srcIpRes = normalizeIp(getField(record, ['source_ip', 'src_ip', 'srcip', 'sourceip', 'src', 'client_ip', 'remote_addr']));
  if (srcIpRes.imputed) missing++;

  const dstIpRes = normalizeIp(getField(record, ['destination_ip', 'dst_ip', 'dstip', 'dest_ip', 'destinationip', 'dst', 'server_ip']));
  if (dstIpRes.imputed) missing++;

  const protoRes = normalizeProtocol(getField(record, ['protocol', 'proto', 'l4_proto']));
  if (protoRes.imputed) missing++;

  const srcPortRes = parseSafeNumber(getField(record, ['source_port', 'src_port', 'sport', 'sourceport']), 0, 0, 65535);
  if (srcPortRes.imputed) missing++;

  const dstPortRes = parseSafeNumber(getField(record, ['destination_port', 'dst_port', 'dport', 'destinationport', 'port']), 0, 0, 65535);
  if (dstPortRes.imputed) missing++;

  const rawEventType = sanitizeText(getField(record, ['event_type', 'event', 'action', 'type', 'category', 'method', 'status']), 80);
  const eventType = rawEventType || 'network_flow';
  if (!rawEventType) missing++;

  const failedRes = parseSafeNumber(getField(record, ['failed_login_count', 'failed_logins', 'auth_failures', 'failures']), 0, 0, 100000);
  if (failedRes.imputed) missing++;

  const durRaw = getField(record, ['connection_duration', 'duration', 'flow_duration', 'dur']);
  const durRes = parseSafeNumber(durRaw, 0.25, 0.001, 86400);
  if (durRes.imputed) missing++;
  // CICIDS2017 Flow Duration is in microseconds when very large; keep seconds if <= 86400
  const connectionDuration = durRes.num > 10000 ? Number((durRes.num / 1e6).toFixed(4)) : Number(durRes.num.toFixed(4));

  const pktRes = parseSafeNumber(getField(record, ['packet_count', 'packets', 'total_fwd_packets', 'pkts']), 4, 1, 1e8);
  if (pktRes.imputed) missing++;

  const byteRes = parseSafeNumber(getField(record, ['byte_count', 'bytes', 'total_length_of_fwd_packets', 'octets']), Math.round(pktRes.num * 64), 0, 1e11);
  if (byteRes.imputed) missing++;

  const synRes = parseSafeNumber(getField(record, ['syn_flag_count', 'syn_count', 'syn_flags']), 0, 0, 1e7);
  const ackRes = parseSafeNumber(getField(record, ['ack_flag_count', 'ack_count', 'ack_flags']), 0, 0, 1e7);

  const ppsRaw = getField(record, ['packets_per_sec', 'flow_packets_s', 'pps']);
  const packetsPerSec = ppsRaw !== undefined
    ? parseSafeNumber(ppsRaw, 1, 0, 1e8).num
    : Number((pktRes.num / Math.max(connectionDuration, 0.01)).toFixed(2));

  const bppRaw = getField(record, ['bytes_per_packet', 'packet_length_mean', 'avg_packet_size']);
  const bytesPerPacket = bppRaw !== undefined
    ? parseSafeNumber(bppRaw, 64, 0, 65535).num
    : Number((byteRes.num / Math.max(pktRes.num, 1)).toFixed(2));

  const payload = sanitizeText(rawLine, 1200);
  const hashInput = `${tsRes.iso}|${srcIpRes.ip}|${dstIpRes.ip}|${protoRes.proto}|${Math.round(dstPortRes.num)}|${eventType}|${payload}`;
  const eventHash = crypto.createHash('sha256').update(hashInput).digest('hex');

  return {
    eventHash,
    timestamp: tsRes.iso,
    sourceIp: srcIpRes.ip,
    destinationIp: dstIpRes.ip,
    protocol: protoRes.proto,
    sourcePort: Math.round(srcPortRes.num),
    destinationPort: Math.round(dstPortRes.num),
    eventType,
    failedLoginCount: Math.round(failedRes.num),
    connectionDuration,
    packetCount: Math.round(pktRes.num),
    byteCount: Math.round(byteRes.num),
    packetsPerSec,
    bytesPerPacket,
    synFlagCount: Math.round(synRes.num),
    ackFlagCount: Math.round(ackRes.num),
    rawPayload: payload,
    missingFieldsCount: missing,
  };
}

function splitCsvLine(line: string): string[] {
  const result: string[] = [];
  let current = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') {
        current += '"';
        i++;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === ',' && !inQuotes) {
      result.push(current.trim());
      current = '';
    } else {
      current += ch;
    }
  }
  result.push(current.trim());
  return result;
}

function parseCsvText(content: string): { records: Array<{ record: Record<string, unknown>; raw: string }>; warnings: string[] } {
  const lines = content.split(/\r?\n/).filter((l) => l.trim().length > 0);
  if (lines.length < 2) {
    return { records: [], warnings: ['CSV file must contain a header row and at least one data row.'] };
  }
  const headers = splitCsvLine(lines[0]).map((h) => h.replace(/^"|"$/g, '').trim());
  const records: Array<{ record: Record<string, unknown>; raw: string }> = [];
  const warnings: string[] = [];

  for (let i = 1; i < lines.length; i++) {
    const line = lines[i];
    const cols = splitCsvLine(line);
    if (cols.length === 0) continue;
    if (cols.length !== headers.length && warnings.length < 5) {
      warnings.push(`Row ${i + 1} column count (${cols.length}) differs from header (${headers.length}); missing columns imputed.`);
    }
    const obj: Record<string, unknown> = {};
    for (let j = 0; j < headers.length; j++) {
      obj[headers[j]] = cols[j] ?? '';
    }
    records.push({ record: obj, raw: line });
  }
  return { records, warnings };
}

function parseJsonText(content: string): { records: Array<{ record: Record<string, unknown>; raw: string }>; warnings: string[] } {
  const trimmed = content.trim();
  const warnings: string[] = [];
  try {
    const parsed = JSON.parse(trimmed);
    let arr: unknown[] = [];
    if (Array.isArray(parsed)) {
      arr = parsed;
    } else if (parsed && typeof parsed === 'object') {
      const obj = parsed as Record<string, unknown>;
      if (Array.isArray(obj.logs)) arr = obj.logs;
      else if (Array.isArray(obj.events)) arr = obj.events;
      else if (Array.isArray(obj.records)) arr = obj.records;
      else arr = [obj];
    }
    return {
      records: arr
        .filter((item): item is Record<string, unknown> => Boolean(item && typeof item === 'object'))
        .map((item) => ({ record: item, raw: JSON.stringify(item) })),
      warnings,
    };
  } catch {
    // Attempt NDJSON
    const lines = trimmed.split(/\r?\n/).filter((l) => l.trim().length > 0);
    const records: Array<{ record: Record<string, unknown>; raw: string }> = [];
    for (let i = 0; i < lines.length; i++) {
      try {
        const item = JSON.parse(lines[i]);
        if (item && typeof item === 'object') {
          records.push({ record: item as Record<string, unknown>, raw: lines[i] });
        }
      } catch {
        if (warnings.length < 5) warnings.push(`Skipped malformed JSON line ${i + 1}.`);
      }
    }
    return { records, warnings };
  }
}

function parsePlainLogLine(line: string): Record<string, unknown> {
  const out: Record<string, unknown> = {};

  // Extract timestamp prefix if ISO or Syslog
  const isoMatch = line.match(/\b(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\b/);
  if (isoMatch) out.timestamp = isoMatch[1];
  else {
    const sysMatch = line.match(/^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})/);
    if (sysMatch) out.timestamp = sysMatch[1];
  }

  // Key-value pairs like SRC=1.2.3.4 DST=5.6.7.8 PROTO=TCP SPT=1234 DPT=22
  const kvPairs = line.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)=([^\s,;]+)/g);
  for (const m of kvPairs) {
    const k = m[1].toLowerCase();
    const v = m[2];
    if (k === 'src' || k === 'src_ip' || k === 'source_ip') out.source_ip = v;
    else if (k === 'dst' || k === 'dst_ip' || k === 'destination_ip') out.destination_ip = v;
    else if (k === 'proto' || k === 'protocol') out.protocol = v;
    else if (k === 'spt' || k === 'src_port' || k === 'sport') out.source_port = v;
    else if (k === 'dpt' || k === 'dst_port' || k === 'dport') out.destination_port = v;
    else if (k === 'event' || k === 'action' || k === 'type') out.event_type = v;
    else if (k === 'failed' || k === 'failed_logins') out.failed_login_count = v;
    else if (k === 'dur' || k === 'duration') out.connection_duration = v;
    else if (k === 'pkts' || k === 'packets') out.packet_count = v;
    else if (k === 'bytes') out.byte_count = v;
    else if (k === 'syn') out.syn_flag_count = v;
    else if (k === 'ack') out.ack_flag_count = v;
  }

  // Fallback IP extraction from unstructured syslog / SSH / web logs
  const ips = line.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [];
  if (!out.source_ip && ips.length >= 1) out.source_ip = ips[0];
  if (!out.destination_ip && ips.length >= 2) out.destination_ip = ips[1];

  const portMatch = line.match(/\bport\s+(\d{1,5})\b/i);
  if (!out.destination_port && portMatch) out.destination_port = Number(portMatch[1]);

  if (/failed password|authentication failure|invalid user/i.test(line)) {
    out.event_type = out.event_type || 'ssh_auth_failure';
    out.protocol = out.protocol || 'SSH';
    out.destination_port = out.destination_port || 22;
    out.failed_login_count = out.failed_login_count || 1;
  } else if (/syn flood|syn_recv|dos/i.test(line)) {
    out.event_type = out.event_type || 'syn_flood_alert';
    out.protocol = out.protocol || 'TCP';
    out.syn_flag_count = out.syn_flag_count || 120;
    out.packet_count = out.packet_count || 450;
  } else if (/union\s+select|sql\s*injection|\/wp-login|xss|<script>/i.test(line)) {
    out.event_type = out.event_type || 'web_attack_probe';
    out.protocol = out.protocol || 'HTTP';
    out.destination_port = out.destination_port || 80;
  } else if (/port\s*scan|nmap|sweep/i.test(line)) {
    out.event_type = out.event_type || 'port_scan';
    out.protocol = out.protocol || 'TCP';
    out.packet_count = out.packet_count || 80;
  } else {
    out.event_type = out.event_type || 'syslog_event';
  }

  return out;
}

export function parseSecurityLogContent(filename: string, rawContent: string): LogParseResult {
  const ext = filename.toLowerCase().split('.').pop() || 'txt';
  let format: 'csv' | 'json' | 'txt' = 'txt';
  let records: Array<{ record: Record<string, unknown>; raw: string }> = [];
  let warnings: string[] = [];

  if (ext === 'csv') {
    format = 'csv';
    const res = parseCsvText(rawContent);
    records = res.records;
    warnings = res.warnings;
  } else if (ext === 'json' || ext === 'ndjson') {
    format = 'json';
    const res = parseJsonText(rawContent);
    records = res.records;
    warnings = res.warnings;
  } else {
    // Auto-detect JSON or CSV inside .txt / .log if structured
    const trimmed = rawContent.trim();
    if (trimmed.startsWith('[') || trimmed.startsWith('{')) {
      format = 'json';
      const res = parseJsonText(rawContent);
      records = res.records;
      warnings = res.warnings;
    } else {
      const lines = rawContent.split(/\r?\n/).filter((l) => l.trim().length > 0);
      if (lines.length >= 2 && lines[0].includes(',') && /ip|port|proto|time|event/i.test(lines[0])) {
        format = 'csv';
        const res = parseCsvText(rawContent);
        records = res.records;
        warnings = res.warnings;
      } else {
        format = 'txt';
        records = lines.map((line) => ({
          record: parsePlainLogLine(line),
          raw: line,
        }));
      }
    }
  }

  // Limit max rows per upload to 2,000 for responsive ingestion
  const MAX_ROWS = 2000;
  if (records.length > MAX_ROWS) {
    warnings.push(`File contained ${records.length} rows; truncated to first ${MAX_ROWS} rows for ingestion.`);
    records = records.slice(0, MAX_ROWS);
  }

  const db = getDb();
  const seenHashes = new Set<string>();
  const existingHashStmt = db.prepare('SELECT 1 FROM security_events WHERE event_hash = ? LIMIT 1');

  const events: ParsedSecurityEvent[] = [];
  let duplicateRows = 0;
  let missingFilled = 0;

  for (const item of records) {
    const parsed = normalizeRecord(item.record, item.raw);
    if (seenHashes.has(parsed.eventHash) || existingHashStmt.get(parsed.eventHash)) {
      duplicateRows++;
      continue;
    }
    seenHashes.add(parsed.eventHash);
    missingFilled += parsed.missingFieldsCount;
    events.push(parsed);
  }

  return {
    format,
    totalRows: records.length,
    validRows: events.length,
    duplicateRows,
    missingFilled,
    events,
    warnings,
  };
}

export function generateSyntheticSampleEvents(scenario: string): { filename: string; events: ParsedSecurityEvent[] } {
  const now = Date.now();
  const ts = (offsetSec: number) => new Date(now - offsetSec * 1000).toISOString();

  const datasets: Record<string, Array<Record<string, unknown>>> = {
    normal: [
      {
        timestamp: ts(180),
        source_ip: '10.24.18.42',
        destination_ip: '10.24.0.10',
        protocol: 'HTTPS',
        source_port: 54218,
        destination_port: 443,
        event_type: 'tls_session_ok',
        failed_login_count: 0,
        connection_duration: 1.45,
        packet_count: 18,
        byte_count: 14200,
        syn_flag_count: 1,
        ack_flag_count: 17,
      },
      {
        timestamp: ts(120),
        source_ip: '10.24.19.11',
        destination_ip: '10.24.0.53',
        protocol: 'UDP',
        source_port: 61420,
        destination_port: 53,
        event_type: 'dns_query_standard',
        failed_login_count: 0,
        connection_duration: 0.04,
        packet_count: 2,
        byte_count: 196,
        syn_flag_count: 0,
        ack_flag_count: 0,
      },
    ],
    brute_force: [
      {
        timestamp: ts(90),
        source_ip: '198.51.100.77',
        destination_ip: '10.24.2.15',
        protocol: 'SSH',
        source_port: 49812,
        destination_port: 22,
        event_type: 'ssh_failed_auth_burst',
        failed_login_count: 42,
        connection_duration: 28.4,
        packet_count: 165,
        byte_count: 19800,
        syn_flag_count: 14,
        ack_flag_count: 150,
      },
    ],
    port_scan: [
      {
        timestamp: ts(75),
        source_ip: '203.0.113.19',
        destination_ip: '10.24.2.0',
        protocol: 'TCP',
        source_port: 41002,
        destination_port: 445,
        event_type: 'rapid_syn_port_probe',
        failed_login_count: 0,
        connection_duration: 0.12,
        packet_count: 340,
        byte_count: 20400,
        syn_flag_count: 340,
        ack_flag_count: 2,
      },
    ],
    ddos_syn_flood: [
      {
        timestamp: ts(45),
        source_ip: '192.0.2.211',
        destination_ip: '10.24.1.80',
        protocol: 'TCP',
        source_port: 33910,
        destination_port: 80,
        event_type: 'high_rate_syn_flood',
        failed_login_count: 0,
        connection_duration: 2.1,
        packet_count: 9800,
        byte_count: 588000,
        syn_flag_count: 9750,
        ack_flag_count: 12,
      },
    ],
    web_sqli_probe: [
      {
        timestamp: ts(30),
        source_ip: '203.0.113.88',
        destination_ip: '10.24.1.25',
        protocol: 'HTTP',
        source_port: 55190,
        destination_port: 443,
        event_type: 'http_sqli_uri_payload',
        failed_login_count: 3,
        connection_duration: 3.8,
        packet_count: 46,
        byte_count: 38200,
        syn_flag_count: 2,
        ack_flag_count: 42,
      },
    ],
  };

  let selected: Array<Record<string, unknown>> = [];
  if (scenario === 'mixed_demo') {
    selected = [
      ...datasets.normal,
      ...datasets.brute_force,
      ...datasets.port_scan,
      ...datasets.ddos_syn_flood,
      ...datasets.web_sqli_probe,
    ];
  } else {
    selected = datasets[scenario] || datasets.mixed_demo;
  }

  const events = selected.map((rec) =>
    normalizeRecord(rec, `[SYNTHETIC_DEMO:${scenario}] ${JSON.stringify(rec)}`)
  );

  // Ensure demo loads stay distinct even if clicked twice by salting hash with batch timestamp
  const salt = crypto.randomBytes(4).toString('hex');
  for (const ev of events) {
    ev.eventHash = crypto.createHash('sha256').update(`${ev.eventHash}:${salt}`).digest('hex');
  }

  return {
    filename: `synthetic_demo_${scenario}.json`,
    events,
  };
}
