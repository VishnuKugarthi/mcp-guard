import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { AuditDecision, AuditEntry, RolloutMode, Severity } from '../types.js';
import { tryCreateSqliteStore, type SqliteAuditStore } from './sqlite.js';

export const DEFAULT_AUDIT_LOG_PATH = path.join(
  os.homedir(),
  '.mcp-guard',
  'audit.jsonl',
);

export interface AuditReadFilter {
  limit?: number;
  sessionId?: string;
  toolName?: string;
  decision?: AuditDecision;
  since?: string;
}

export interface AuditLoggerOptions {
  logPath?: string;
  enableSqlite?: boolean;
  sqlitePath?: string;
}

function canonicalize(value: unknown, seen: WeakSet<object>): unknown {
  if (value === undefined) {
    return ['u'];
  }
  if (value === null) {
    return ['n'];
  }
  if (typeof value === 'boolean') {
    return ['b', value];
  }
  if (typeof value === 'number') {
    if (Number.isNaN(value)) {
      return ['num', 'NaN'];
    }
    if (value === Infinity) {
      return ['num', 'Infinity'];
    }
    if (value === -Infinity) {
      return ['num', '-Infinity'];
    }
    return ['num', value === 0 ? 0 : value];
  }
  if (typeof value === 'string') {
    return ['s', value];
  }
  if (typeof value === 'bigint') {
    return ['bi', value.toString()];
  }
  if (typeof value === 'symbol') {
    return ['sym', value.description ?? null];
  }
  if (typeof value === 'function') {
    return ['fn', value.name || 'anonymous'];
  }
  if (typeof value !== 'object') {
    return ['other', String(value)];
  }
  if (value instanceof Date) {
    return ['date', Number.isNaN(value.getTime()) ? 'Invalid' : value.toISOString()];
  }
  if (value instanceof RegExp) {
    return ['re', value.source, value.flags];
  }
  if (seen.has(value)) {
    return ['circ'];
  }

  seen.add(value);
  try {
    if (value instanceof Map) {
      const entries = [...value.entries()].map(([k, v]) => [
        canonicalize(k, seen),
        canonicalize(v, seen),
      ]);
      entries.sort((a, b) =>
        (JSON.stringify(a) ?? '').localeCompare(JSON.stringify(b) ?? ''),
      );
      return ['map', entries];
    }

    if (value instanceof Set) {
      const items = [...value.values()].map((item) => canonicalize(item, seen));
      items.sort((a, b) =>
        (JSON.stringify(a) ?? '').localeCompare(JSON.stringify(b) ?? ''),
      );
      return ['set', items];
    }

    if (Array.isArray(value)) {
      return ['arr', value.map((item) => canonicalize(item, seen))];
    }

    const record = value as Record<string, unknown>;
    const sortedEntries = Object.keys(record)
      .sort()
      .map((key) => [key, canonicalize(record[key], seen)]);
    return ['obj', sortedEntries];
  } finally {
    seen.delete(value);
  }
}

/**
 * Computes a deterministic SHA-256 hex digest of a canonicalized JSON representation
 * so audit logs never persist raw secrets or sensitive payloads.
 */
export function hashPayload(value: unknown): string {
  const canonical = canonicalize(value, new WeakSet<object>());
  const serialized = JSON.stringify(canonical) ?? 'null';
  return createHash('sha256').update(serialized, 'utf8').digest('hex');
}

const VALID_DECISIONS = new Set<AuditDecision>([
  'ALLOW',
  'DENY',
  'REDACTED',
  'FLAGGED',
]);
const VALID_MODES = new Set<RolloutMode>(['shadow', 'redact', 'enforce']);
const VALID_SEVERITIES = new Set<Severity>([
  'LOW',
  'MEDIUM',
  'HIGH',
  'CRITICAL',
]);

function isOptionalString(value: unknown): boolean {
  return value === undefined || typeof value === 'string';
}

function isValidAuditEntry(value: unknown): value is AuditEntry {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const obj = value as Record<string, unknown>;
  if (
    typeof obj['timestamp'] !== 'string' ||
    typeof obj['sessionId'] !== 'string' ||
    typeof obj['serverCommand'] !== 'string' ||
    typeof obj['method'] !== 'string' ||
    typeof obj['decision'] !== 'string' ||
    !VALID_DECISIONS.has(obj['decision'] as AuditDecision) ||
    !Array.isArray(obj['triggeredRules']) ||
    !obj['triggeredRules'].every((r) => typeof r === 'string') ||
    typeof obj['latencyMs'] !== 'number' ||
    !Number.isFinite(obj['latencyMs']) ||
    typeof obj['inputHash'] !== 'string'
  ) {
    return false;
  }

  if (
    !isOptionalString(obj['actor']) ||
    !isOptionalString(obj['team']) ||
    !isOptionalString(obj['role']) ||
    !isOptionalString(obj['toolName']) ||
    !isOptionalString(obj['resourceUri']) ||
    !isOptionalString(obj['outputHash']) ||
    !isOptionalString(obj['details'])
  ) {
    return false;
  }

  if (
    obj['mode'] !== undefined &&
    (typeof obj['mode'] !== 'string' || !VALID_MODES.has(obj['mode'] as RolloutMode))
  ) {
    return false;
  }
  if (
    obj['wouldHaveBlocked'] !== undefined &&
    typeof obj['wouldHaveBlocked'] !== 'boolean'
  ) {
    return false;
  }
  if (
    obj['severity'] !== undefined &&
    (typeof obj['severity'] !== 'string' ||
      !VALID_SEVERITIES.has(obj['severity'] as Severity))
  ) {
    return false;
  }

  return true;
}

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

function matchesFilter(entry: AuditEntry, filter?: AuditReadFilter): boolean {
  if (!filter) {
    return true;
  }
  if (filter.sessionId !== undefined && entry.sessionId !== filter.sessionId) {
    return false;
  }
  if (filter.toolName !== undefined && entry.toolName !== filter.toolName) {
    return false;
  }
  if (filter.decision !== undefined && entry.decision !== filter.decision) {
    return false;
  }
  if (filter.since !== undefined) {
    const sinceMs = Date.parse(filter.since);
    if (Number.isNaN(sinceMs)) {
      return false;
    }
    const entryMs = Date.parse(entry.timestamp);
    if (Number.isNaN(entryMs) || entryMs < sinceMs) {
      return false;
    }
  }
  return true;
}

export class AuditLogger {
  private readonly logPath: string;
  private readonly sqliteStore: SqliteAuditStore | null;
  private dirEnsured = false;

  constructor(options: AuditLoggerOptions = {}) {
    this.logPath = options.logPath ?? DEFAULT_AUDIT_LOG_PATH;

    if (options.enableSqlite) {
      const dbPath =
        options.sqlitePath ??
        path.join(path.dirname(this.logPath), 'audit.sqlite');
      this.sqliteStore = tryCreateSqliteStore(dbPath);
    } else {
      this.sqliteStore = null;
    }
  }

  public getLogPath(): string {
    return this.logPath;
  }

  public log(entry: AuditEntry): void {
    if (!this.dirEnsured) {
      fs.mkdirSync(path.dirname(this.logPath), { recursive: true });
      this.dirEnsured = true;
    }
    const line = JSON.stringify(entry) + '\n';
    try {
      fs.appendFileSync(this.logPath, line, 'utf8');
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        fs.mkdirSync(path.dirname(this.logPath), { recursive: true });
        this.dirEnsured = true;
        fs.appendFileSync(this.logPath, line, 'utf8');
      } else {
        throw err;
      }
    }

    if (this.sqliteStore) {
      this.sqliteStore.insert(entry);
    }
  }

  public readEntries(options: AuditReadFilter = {}): AuditEntry[] {
    const limit = validateLimit(options.limit);

    if (this.sqliteStore) {
      return this.sqliteStore.query({ ...options, limit });
    }

    if (limit === 0) {
      return [];
    }

    if (!fs.existsSync(this.logPath)) {
      return [];
    }

    const raw = fs.readFileSync(this.logPath, 'utf8');
    if (raw.trim().length === 0) {
      return [];
    }

    const lines = raw.split(/\r?\n/);
    const matched: AuditEntry[] = [];

    for (const line of lines) {
      const trimmed = line.trim();
      if (trimmed.length === 0) {
        continue;
      }
      try {
        const parsed = JSON.parse(trimmed) as unknown;
        if (isValidAuditEntry(parsed) && matchesFilter(parsed, options)) {
          matched.push(parsed);
        }
      } catch {
        // Skip malformed lines without breaking log reading
      }
    }

    if (limit !== undefined) {
      return matched.slice(-limit);
    }
    return matched;
  }

  public close(): void {
    if (this.sqliteStore) {
      this.sqliteStore.close();
    }
  }
}
