import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import type { AuditDecision, AuditEntry, RolloutMode, Severity } from '../types.js';

export interface SqliteAuditFilter {
  limit?: number;
  sessionId?: string;
  toolName?: string;
  decision?: AuditDecision;
  since?: string;
}

interface SqliteStatement {
  run: (...params: unknown[]) => unknown;
  all: (...params: unknown[]) => unknown[];
}

interface SqliteDatabase {
  exec: (sql: string) => unknown;
  pragma: (source: string) => unknown;
  prepare: (sql: string) => SqliteStatement;
  close: () => void;
}

type SqliteConstructor = new (filename: string) => SqliteDatabase;

interface AuditRow {
  timestamp: string;
  timestamp_ms: number | null;
  session_id: string;
  actor: string | null;
  team: string | null;
  role: string | null;
  mode: string | null;
  would_have_blocked: number | null;
  server_command: string;
  method: string;
  tool_name: string | null;
  resource_uri: string | null;
  decision: string;
  triggered_rules: string;
  latency_ms: number;
  input_hash: string;
  output_hash: string | null;
  severity: string | null;
  details: string | null;
}

interface TableInfoRow {
  name: string;
}

interface LegacyTimestampRow {
  id: number;
  timestamp: string;
}

const CREATE_TABLE_SQL = `
  CREATE TABLE IF NOT EXISTS audit_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    timestamp_ms INTEGER,
    session_id TEXT NOT NULL,
    actor TEXT,
    team TEXT,
    role TEXT,
    mode TEXT,
    would_have_blocked INTEGER,
    server_command TEXT NOT NULL,
    method TEXT NOT NULL,
    tool_name TEXT,
    resource_uri TEXT,
    decision TEXT NOT NULL,
    triggered_rules TEXT NOT NULL,
    latency_ms REAL NOT NULL,
    input_hash TEXT NOT NULL,
    output_hash TEXT,
    severity TEXT,
    details TEXT
  );
  CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_entries(timestamp);
  CREATE INDEX IF NOT EXISTS idx_audit_session ON audit_entries(session_id);
  CREATE INDEX IF NOT EXISTS idx_audit_tool ON audit_entries(tool_name);
  CREATE INDEX IF NOT EXISTS idx_audit_decision ON audit_entries(decision);
`;

const MIGRATION_COLUMNS: ReadonlyArray<{ name: string; definition: string }> = [
  { name: 'timestamp_ms', definition: 'INTEGER' },
  { name: 'actor', definition: 'TEXT' },
  { name: 'team', definition: 'TEXT' },
  { name: 'role', definition: 'TEXT' },
  { name: 'mode', definition: 'TEXT' },
  { name: 'would_have_blocked', definition: 'INTEGER' },
];

function validateLimit(limit: number | undefined): number | undefined {
  if (limit === undefined) {
    return undefined;
  }
  if (!Number.isInteger(limit) || limit < 0) {
    throw new RangeError(
      `Audit query limit must be a non-negative integer, got: ${String(limit)}`,
    );
  }
  return limit;
}

function normalizeTimestamp(raw: string): { iso: string; ms: number | null } {
  const parsedMs = Date.parse(raw);
  if (!Number.isFinite(parsedMs)) {
    return { iso: raw, ms: null };
  }
  const roundedMs = Math.round(parsedMs);
  return { iso: new Date(roundedMs).toISOString(), ms: roundedMs };
}

function isMissingSqliteAddonError(err: unknown): boolean {
  if (!(err instanceof Error)) {
    return false;
  }
  const code = (err as NodeJS.ErrnoException).code;
  if (
    code === 'MODULE_NOT_FOUND' ||
    code === 'ERR_MODULE_NOT_FOUND' ||
    code === 'ERR_DLOPEN_FAILED'
  ) {
    return true;
  }
  const msg = err.message;
  return (
    msg.includes('Could not locate the bindings file') ||
    msg.includes('better_sqlite3.node') ||
    msg.includes('NODE_MODULE_VERSION')
  );
}

export class SqliteAuditStore {
  private readonly db: SqliteDatabase;
  private readonly insertStmt: SqliteStatement;

  constructor(db: SqliteDatabase) {
    this.db = db;
    this.db.pragma('journal_mode = WAL');
    this.db.exec(CREATE_TABLE_SQL);
    this.migrateSchema();
    this.db.exec(
      'CREATE INDEX IF NOT EXISTS idx_audit_timestamp_ms ON audit_entries(timestamp_ms);',
    );
    this.insertStmt = this.db.prepare(`
      INSERT INTO audit_entries (
        timestamp, timestamp_ms, session_id, actor, team, role, mode,
        would_have_blocked, server_command, method, tool_name,
        resource_uri, decision, triggered_rules, latency_ms,
        input_hash, output_hash, severity, details
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
  }

  private migrateSchema(): void {
    const tableInfo = this.db
      .prepare('PRAGMA table_info(audit_entries)')
      .all() as TableInfoRow[];
    const existingColumns = new Set(tableInfo.map((col) => col.name));

    for (const column of MIGRATION_COLUMNS) {
      if (!existingColumns.has(column.name)) {
        this.db.exec(
          `ALTER TABLE audit_entries ADD COLUMN ${column.name} ${column.definition};`,
        );
      }
    }

    const legacyRows = this.db
      .prepare('SELECT id, timestamp FROM audit_entries WHERE timestamp_ms IS NULL')
      .all() as LegacyTimestampRow[];
    if (legacyRows.length > 0) {
      const updateStmt = this.db.prepare(
        'UPDATE audit_entries SET timestamp = ?, timestamp_ms = ? WHERE id = ?',
      );
      for (const row of legacyRows) {
        const normalized = normalizeTimestamp(row.timestamp);
        if (normalized.ms !== null) {
          updateStmt.run(normalized.iso, normalized.ms, row.id);
        }
      }
    }
  }

  public insert(entry: AuditEntry): void {
    const normalized = normalizeTimestamp(entry.timestamp);
    this.insertStmt.run(
      normalized.iso,
      normalized.ms,
      entry.sessionId,
      entry.actor ?? null,
      entry.team ?? null,
      entry.role ?? null,
      entry.mode ?? null,
      entry.wouldHaveBlocked === undefined ? null : entry.wouldHaveBlocked ? 1 : 0,
      entry.serverCommand,
      entry.method,
      entry.toolName ?? null,
      entry.resourceUri ?? null,
      entry.decision,
      JSON.stringify(entry.triggeredRules),
      entry.latencyMs,
      entry.inputHash,
      entry.outputHash ?? null,
      entry.severity ?? null,
      entry.details ?? null,
    );
  }

  public query(filter: SqliteAuditFilter = {}): AuditEntry[] {
    const limit = validateLimit(filter.limit);
    if (limit === 0) {
      return [];
    }

    const clauses: string[] = [];
    const params: unknown[] = [];

    if (filter.sessionId !== undefined) {
      clauses.push('session_id = ?');
      params.push(filter.sessionId);
    }
    if (filter.toolName !== undefined) {
      clauses.push('tool_name = ?');
      params.push(filter.toolName);
    }
    if (filter.decision !== undefined) {
      clauses.push('decision = ?');
      params.push(filter.decision);
    }
    if (filter.since !== undefined) {
      const sinceMs = Date.parse(filter.since);
      if (!Number.isFinite(sinceMs)) {
        return [];
      }
      clauses.push('timestamp_ms IS NOT NULL AND timestamp_ms >= ?');
      params.push(Math.round(sinceMs));
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const sql =
      limit !== undefined
        ? `SELECT * FROM (SELECT * FROM audit_entries ${where} ORDER BY id DESC LIMIT ?) ORDER BY id ASC`
        : `SELECT * FROM audit_entries ${where} ORDER BY id ASC`;

    if (limit !== undefined) {
      params.push(limit);
    }

    const rows = this.db.prepare(sql).all(...params) as AuditRow[];
    return rows.map((row) => {
      let triggeredRules: string[] = [];
      try {
        const parsed = JSON.parse(row.triggered_rules) as unknown;
        if (Array.isArray(parsed)) {
          triggeredRules = parsed.filter((v): v is string => typeof v === 'string');
        }
      } catch {
        triggeredRules = [];
      }

      const entry: AuditEntry = {
        timestamp: row.timestamp,
        sessionId: row.session_id,
        serverCommand: row.server_command,
        method: row.method,
        decision: row.decision as AuditDecision,
        triggeredRules,
        latencyMs: row.latency_ms,
        inputHash: row.input_hash,
      };
      if (row.actor !== null) {
        entry.actor = row.actor;
      }
      if (row.team !== null) {
        entry.team = row.team;
      }
      if (row.role !== null) {
        entry.role = row.role;
      }
      if (row.mode !== null) {
        entry.mode = row.mode as RolloutMode;
      }
      if (row.would_have_blocked !== null) {
        entry.wouldHaveBlocked = row.would_have_blocked !== 0;
      }
      if (row.tool_name !== null) {
        entry.toolName = row.tool_name;
      }
      if (row.resource_uri !== null) {
        entry.resourceUri = row.resource_uri;
      }
      if (row.output_hash !== null) {
        entry.outputHash = row.output_hash;
      }
      if (row.severity !== null) {
        entry.severity = row.severity as Severity;
      }
      if (row.details !== null) {
        entry.details = row.details;
      }
      return entry;
    });
  }

  public close(): void {
    this.db.close();
  }
}

/**
 * Attempts to open an optional SQLite audit store using better-sqlite3.
 * Returns null only when better-sqlite3 or its native bindings are unavailable;
 * filesystem and database errors are propagated.
 */
export function tryCreateSqliteStore(dbPath: string): SqliteAuditStore | null {
  let Database: SqliteConstructor;
  try {
    const require = createRequire(import.meta.url);
    Database = require('better-sqlite3') as SqliteConstructor;
  } catch (err) {
    if (isMissingSqliteAddonError(err)) {
      return null;
    }
    throw err;
  }

  fs.mkdirSync(path.dirname(dbPath), { recursive: true });

  let db: SqliteDatabase;
  try {
    db = new Database(dbPath);
  } catch (err) {
    if (isMissingSqliteAddonError(err)) {
      return null;
    }
    throw err;
  }

  return new SqliteAuditStore(db);
}
