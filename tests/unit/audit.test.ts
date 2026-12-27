import { createRequire } from 'node:module';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { AuditLogger, hashPayload } from '../../src/audit/logger.js';
import {
  computeAuditStats,
  exportEntriesToCsv,
  exportEntriesToJson,
  exportEntriesToOtelJson,
  formatLogsTable,
  formatStatsTable,
  writeExportFile,
} from '../../src/audit/reporting.js';
import { tryCreateSqliteStore } from '../../src/audit/sqlite.js';
import type { AuditEntry } from '../../src/types.js';

function createTempDir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-guard-audit-test-'));
}

function makeEntry(overrides: Partial<AuditEntry> = {}): AuditEntry {
  return {
    timestamp: '2026-12-01T10:00:00.000Z',
    sessionId: 'sess-1',
    serverCommand: 'node demo-server.js',
    method: 'tools/call',
    toolName: 'read_file',
    decision: 'ALLOW',
    triggeredRules: [],
    latencyMs: 2.5,
    inputHash: hashPayload({ path: 'README.md' }),
    ...overrides,
  };
}

describe('audit logger and reporting', () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop();
      if (dir && fs.existsSync(dir)) {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  it('hashPayload returns stable SHA-256 hex digest independent of key order', () => {
    const h1 = hashPayload({ b: 2, a: 1, nested: { y: true, x: 'ok' } });
    const h2 = hashPayload({ nested: { x: 'ok', y: true }, a: 1, b: 2 });
    expect(h1).toBe(h2);
    expect(h1).toMatch(/^[0-9a-f]{64}$/);
  });

  it('writes and filters JSONL audit entries safely', () => {
    const dir = createTempDir();
    tempDirs.push(dir);
    const logPath = path.join(dir, 'nested', 'audit.jsonl');
    const logger = new AuditLogger({ logPath });

    expect(logger.readEntries()).toEqual([]);

    logger.log(
      makeEntry({
        timestamp: '2026-12-01T10:00:00.000Z',
        sessionId: 'sess-1',
        toolName: 'read_file',
        decision: 'ALLOW',
        latencyMs: 1.5,
      }),
    );
    logger.log(
      makeEntry({
        timestamp: '2026-12-01T10:01:00.000Z',
        sessionId: 'sess-1',
        toolName: 'run_sql',
        decision: 'DENY',
        triggeredRules: ['policy/sql-drop'],
        latencyMs: 4.0,
      }),
    );
    logger.log(
      makeEntry({
        timestamp: '2026-12-01T10:02:00.000Z',
        sessionId: 'sess-2',
        toolName: 'fetch_url',
        decision: 'REDACTED',
        triggeredRules: ['secret/aws-access-key'],
        latencyMs: 3.0,
      }),
    );

    expect(logger.getLogPath()).toBe(logPath);
    expect(logger.readEntries()).toHaveLength(3);
    expect(logger.readEntries({ decision: 'DENY' })).toHaveLength(1);
    expect(logger.readEntries({ sessionId: 'sess-2' })).toHaveLength(1);
    expect(logger.readEntries({ toolName: 'run_sql' })).toHaveLength(1);
    expect(
      logger.readEntries({ since: '2026-12-01T10:01:00.000Z' }),
    ).toHaveLength(2);
    expect(logger.readEntries({ limit: 2 })).toHaveLength(2);
  });

  it('computes accurate stats and formats terminal tables', () => {
    const entries: AuditEntry[] = [
      makeEntry({ decision: 'ALLOW', latencyMs: 1, sessionId: 's1', toolName: 'a' }),
      makeEntry({ decision: 'ALLOW', latencyMs: 2, sessionId: 's1', toolName: 'b' }),
      makeEntry({
        decision: 'DENY',
        latencyMs: 5,
        sessionId: 's2',
        toolName: 'a',
        triggeredRules: ['rule-x', 'rule-y'],
      }),
      makeEntry({
        decision: 'REDACTED',
        latencyMs: 8,
        sessionId: 's2',
        toolName: 'c',
        triggeredRules: ['rule-x'],
      }),
      makeEntry({
        decision: 'FLAGGED',
        latencyMs: 10,
        sessionId: 's3',
        toolName: 'd',
        triggeredRules: ['rule-z'],
      }),
    ];

    const stats = computeAuditStats(entries);
    expect(stats.totalCalls).toBe(5);
    expect(stats.allowCount).toBe(2);
    expect(stats.denyCount).toBe(1);
    expect(stats.redactedCount).toBe(1);
    expect(stats.flaggedCount).toBe(1);
    expect(stats.blockRate).toBeCloseTo(0.2, 5);
    expect(stats.uniqueSessions).toBe(3);
    expect(stats.uniqueTools).toBe(4);
    expect(stats.topTriggeredRules[0]).toEqual({ ruleId: 'rule-x', count: 2 });
    expect(stats.latencyP50Ms).toBe(5);
    expect(stats.latencyP95Ms).toBe(10);
    expect(stats.latencyP99Ms).toBe(10);
    expect(stats.averageLatencyMs).toBeCloseTo(5.2, 5);

    const statsTable = formatStatsTable(stats);
    expect(statsTable).toContain('mcp-guard Audit Summary');
    expect(statsTable).toContain('rule-x');

    const logsTable = formatLogsTable(entries);
    expect(logsTable).toContain('tools/call');
    expect(formatLogsTable([])).toContain('No audit entries found.');
  });

  it('exports RFC-4180 escaped CSV and JSON files', () => {
    const dir = createTempDir();
    tempDirs.push(dir);
    const entries = [
      makeEntry({
        details: 'Contains, comma and "quotes"\nand newline',
        triggeredRules: ['rule-a', 'rule-b'],
      }),
    ];

    const csv = exportEntriesToCsv(entries);
    expect(csv).toContain('"Contains, comma and ""quotes""\nand newline"');
    expect(csv).toContain('rule-a;rule-b');

    const json = exportEntriesToJson(entries);
    expect(JSON.parse(json)).toEqual(entries);

    const csvPath = path.join(dir, 'exports', 'report.csv');
    const jsonPath = path.join(dir, 'exports', 'report.json');
    writeExportFile(entries, 'csv', csvPath);
    writeExportFile(entries, 'json', jsonPath);

    expect(fs.readFileSync(csvPath, 'utf8')).toBe(csv);
    expect(fs.readFileSync(jsonPath, 'utf8')).toBe(json);
  });

  it('tracks shadow wouldHaveBlocked, mode, actor, and team stats', () => {
    const entries: AuditEntry[] = [
      makeEntry({
        mode: 'shadow',
        wouldHaveBlocked: true,
        actor: 'alice@example.com',
        team: 'platform',
        role: 'sre',
        decision: 'FLAGGED',
      }),
      makeEntry({
        mode: 'enforce',
        wouldHaveBlocked: false,
        actor: 'alice@example.com',
        team: 'platform',
        role: 'sre',
        decision: 'ALLOW',
      }),
      makeEntry({
        mode: 'shadow',
        wouldHaveBlocked: true,
        actor: 'bob@example.com',
        team: 'data',
        role: 'analyst',
        decision: 'FLAGGED',
      }),
    ];

    const stats = computeAuditStats(entries);
    expect(stats.wouldHaveBlockedCount).toBe(2);
    expect(stats.byMode).toEqual([
      { mode: 'shadow', count: 2 },
      { mode: 'enforce', count: 1 },
    ]);
    expect(stats.byActor).toEqual([
      { actor: 'alice@example.com', count: 2 },
      { actor: 'bob@example.com', count: 1 },
    ]);
    expect(stats.byTeam).toEqual([
      { team: 'platform', count: 2 },
      { team: 'data', count: 1 },
    ]);

    const statsTable = formatStatsTable(stats);
    expect(statsTable).toContain('Shadow Would-Have-Blocked');
    expect(statsTable).toContain('alice@example.com');
    expect(statsTable).toContain('platform');

    const logsTable = formatLogsTable(entries);
    expect(logsTable).toContain('Mode');
    expect(logsTable).toContain('Actor');
    expect(logsTable).toContain('shadow');
    expect(logsTable).toContain('bob@example.com');
  });

  it('exports identity columns in CSV and OpenTelemetry JSON spans', () => {
    const dir = createTempDir();
    tempDirs.push(dir);
    const entries: AuditEntry[] = [
      makeEntry({
        sessionId: 'otel-session-1',
        actor: 'alice,jr',
        team: 'secops',
        role: 'admin',
        mode: 'shadow',
        wouldHaveBlocked: true,
        method: 'tools/call',
        toolName: 'run_query',
        decision: 'FLAGGED',
        triggeredRules: ['pii/ssn', 'policy/sql'],
        latencyMs: 12.5,
      }),
    ];

    const csv = exportEntriesToCsv(entries);
    const [headerLine, dataLine] = csv.trim().split('\n');
    expect(headerLine).toContain('actor,team,role,mode,wouldHaveBlocked');
    expect(dataLine).toContain('"alice,jr",secops,admin,shadow,true');

    const otelJson = exportEntriesToOtelJson(entries);
    const parsed = JSON.parse(otelJson) as {
      resourceSpans: Array<{
        scopeSpans: Array<{
          spans: Array<{
            traceId: string;
            spanId: string;
            name: string;
            startTimeUnixNano: string;
            endTimeUnixNano: string;
            attributes: Array<{
              key: string;
              value: {
                stringValue?: string;
                boolValue?: boolean;
                doubleValue?: number;
              };
            }>;
          }>;
        }>;
      }>;
    };

    const span = parsed.resourceSpans[0]?.scopeSpans[0]?.spans[0];
    expect(span).toBeDefined();
    expect(span?.traceId).toMatch(/^[0-9a-f]{32}$/);
    expect(span?.spanId).toMatch(/^[0-9a-f]{16}$/);
    expect(span?.name).toBe('tools/call run_query');
    expect(BigInt(span?.endTimeUnixNano ?? '0')).toBeGreaterThan(
      BigInt(span?.startTimeUnixNano ?? '0'),
    );

    const attrs = new Map(
      (span?.attributes ?? []).map((attr) => [attr.key, attr.value]),
    );
    expect(attrs.get('mcp.method')).toEqual({ stringValue: 'tools/call' });
    expect(attrs.get('mcp.tool.name')).toEqual({ stringValue: 'run_query' });
    expect(attrs.get('mcp.decision')).toEqual({ stringValue: 'FLAGGED' });
    expect(attrs.get('mcp.mode')).toEqual({ stringValue: 'shadow' });
    expect(attrs.get('mcp.would_have_blocked')).toEqual({ boolValue: true });
    expect(attrs.get('enduser.id')).toEqual({ stringValue: 'alice,jr' });
    expect(attrs.get('mcp.team')).toEqual({ stringValue: 'secops' });
    expect(attrs.get('mcp.role')).toEqual({ stringValue: 'admin' });
    expect(attrs.get('mcp.triggered_rules')).toEqual({
      stringValue: 'pii/ssn,policy/sql',
    });
    expect(attrs.get('mcp.latency_ms')).toEqual({ doubleValue: 12.5 });

    const otelPath = path.join(dir, 'exports', 'report.otel.json');
    writeExportFile(entries, 'otel', otelPath);
    expect(fs.readFileSync(otelPath, 'utf8')).toBe(otelJson);
  });

  it('supports optional SQLite store when better-sqlite3 is installed', () => {
    const dir = createTempDir();
    tempDirs.push(dir);
    const dbPath = path.join(dir, 'audit.sqlite');
    const store = tryCreateSqliteStore(dbPath);

    if (store === null) {
      // Graceful fallback when native bindings are unavailable
      expect(store).toBeNull();
      return;
    }

    store.insert(makeEntry({ sessionId: 'sq-1', decision: 'ALLOW' }));
    store.insert(
      makeEntry({
        sessionId: 'sq-1',
        decision: 'DENY',
        triggeredRules: ['rule-sql'],
      }),
    );

    const denied = store.query({ decision: 'DENY', limit: 10 });
    expect(denied).toHaveLength(1);
    expect(denied[0]?.triggeredRules).toEqual(['rule-sql']);
    store.close();
  });

  it('hashPayload handles shared DAGs, cycles, and distinct tagged types without collisions', () => {
    const shared = { k: 'v' };
    expect(hashPayload({ x: shared, y: shared })).toBe(
      hashPayload({ x: { k: 'v' }, y: { k: 'v' } }),
    );

    const cyclic: Record<string, unknown> = { x: 1 };
    cyclic['self'] = cyclic;
    expect(hashPayload(cyclic)).not.toBe(
      hashPayload({ x: 1, self: '[Circular]' }),
    );

    expect(hashPayload(undefined)).not.toBe(hashPayload('__undefined__'));
    expect(hashPayload(123n)).not.toBe(hashPayload('123'));
    expect(hashPayload(123n)).not.toBe(hashPayload(123));

    const dateIso = '2026-01-01T00:00:00.000Z';
    expect(hashPayload(new Date(dateIso))).not.toBe(hashPayload({}));
    expect(hashPayload(new Date(dateIso))).not.toBe(hashPayload(dateIso));

    expect(hashPayload(/abc/gi)).not.toBe(hashPayload({}));
    expect(hashPayload(/abc/gi)).not.toBe(hashPayload(/abc/i));

    expect(hashPayload(new Map([['a', 1]]))).not.toBe(hashPayload({}));
    expect(hashPayload(new Map([['a', 1]]))).not.toBe(hashPayload({ a: 1 }));
    expect(
      hashPayload(
        new Map([
          ['b', 2],
          ['a', 1],
        ]),
      ),
    ).toBe(
      hashPayload(
        new Map([
          ['a', 1],
          ['b', 2],
        ]),
      ),
    );

    expect(hashPayload(new Set([1, 2]))).not.toBe(hashPayload({}));
    expect(hashPayload(new Set([1, 2]))).not.toBe(hashPayload([1, 2]));
    expect(hashPayload(new Set([2, 1]))).toBe(hashPayload(new Set([1, 2])));
  });

  it('validates limit, skips corrupt JSONL lines, rejects bad timestamps on since, and recovers from ENOENT', () => {
    const dir = createTempDir();
    tempDirs.push(dir);
    const logDir = path.join(dir, 'logs');
    const logPath = path.join(logDir, 'audit.jsonl');
    const logger = new AuditLogger({ logPath });

    logger.log(
      makeEntry({
        timestamp: '2026-12-01T10:00:00.000Z',
        sessionId: 'good-1',
      }),
    );
    expect(logger.readEntries().map((e) => e.sessionId)).toEqual(['good-1']);

    // Simulate deleted parent directory after dirEnsured was cached
    fs.rmSync(logDir, { recursive: true, force: true });
    logger.log(
      makeEntry({
        timestamp: '2026-12-01T12:00:00+02:00', // 10:00:00Z
        sessionId: 'good-2',
      }),
    );
    logger.log(
      makeEntry({
        timestamp: 'not-a-timestamp',
        sessionId: 'bad-ts',
      }),
    );

    // Append malformed and wrong-shape JSONL lines
    const corruptLines = [
      'null',
      '{}',
      '42',
      '[]',
      JSON.stringify({ timestamp: '2026-12-01T10:00:00.000Z' }),
      JSON.stringify({
        ...makeEntry({ sessionId: 'bad-decision' }),
        decision: 'UNKNOWN',
      }),
      JSON.stringify({
        ...makeEntry({ sessionId: 'bad-mode' }),
        mode: 'invalid',
      }),
      JSON.stringify({
        ...makeEntry({ sessionId: 'bad-latency' }),
        latencyMs: 'fast',
      }),
      '{not json',
    ];
    fs.appendFileSync(logPath, corruptLines.join('\n') + '\n', 'utf8');

    const all = logger.readEntries();
    expect(all.map((e) => e.sessionId)).toEqual(['good-2', 'bad-ts']);

    expect(logger.readEntries({ limit: 0 })).toEqual([]);
    expect(() => logger.readEntries({ limit: -1 })).toThrow(RangeError);
    expect(() => logger.readEntries({ limit: 1.5 })).toThrow(RangeError);
    expect(() => logger.readEntries({ limit: Number.NaN })).toThrow(RangeError);
    expect(() => logger.readEntries({ limit: Number.POSITIVE_INFINITY })).toThrow(
      RangeError,
    );

    const sinceFiltered = logger.readEntries({
      since: '2026-12-01T10:00:00.000Z',
    });
    expect(sinceFiltered.map((e) => e.sessionId)).toEqual(['good-2']);
    expect(logger.readEntries({ since: 'invalid-date' })).toEqual([]);
  });

  it('SQLite stores identity/mode/shadow fields, normalizes UTC timestamps, migrates legacy DBs, and propagates FS errors', () => {
    const dir = createTempDir();
    tempDirs.push(dir);
    const dbPath = path.join(dir, 'full.sqlite');
    const store = tryCreateSqliteStore(dbPath);
    if (store === null) {
      return;
    }

    store.insert(
      makeEntry({
        timestamp: '2026-12-01T15:30:00+05:30', // 10:00:00Z
        sessionId: 'tz-1',
        actor: 'alice@example.com',
        team: 'platform',
        role: 'admin',
        mode: 'shadow',
        wouldHaveBlocked: true,
      }),
    );
    store.insert(
      makeEntry({
        timestamp: '2026-12-01T05:59:59-04:00', // 09:59:59Z
        sessionId: 'tz-2',
        mode: 'enforce',
        wouldHaveBlocked: false,
      }),
    );
    store.insert(
      makeEntry({
        timestamp: 'unparseable-time',
        sessionId: 'tz-bad',
      }),
    );

    const sinceRows = store.query({ since: '2026-12-01T10:00:00.000Z' });
    expect(sinceRows).toHaveLength(1);
    expect(sinceRows[0]?.sessionId).toBe('tz-1');
    expect(sinceRows[0]?.timestamp).toBe('2026-12-01T10:00:00.000Z');
    expect(sinceRows[0]?.actor).toBe('alice@example.com');
    expect(sinceRows[0]?.team).toBe('platform');
    expect(sinceRows[0]?.role).toBe('admin');
    expect(sinceRows[0]?.mode).toBe('shadow');
    expect(sinceRows[0]?.wouldHaveBlocked).toBe(true);

    const enforceRows = store.query({ sessionId: 'tz-2' });
    expect(enforceRows[0]?.wouldHaveBlocked).toBe(false);
    expect(store.query({ limit: 0 })).toEqual([]);
    expect(() => store.query({ limit: -2 })).toThrow(RangeError);
    expect(store.query({ since: 'not-a-date' })).toEqual([]);
    store.close();

    // Legacy schema migration test
    const legacyPath = path.join(dir, 'legacy.sqlite');
    const require = createRequire(import.meta.url);
    const Database = require('better-sqlite3') as new (file: string) => {
      exec: (sql: string) => void;
      prepare: (sql: string) => { run: (...args: unknown[]) => void };
      close: () => void;
    };
    const legacyDb = new Database(legacyPath);
    legacyDb.exec(`
      CREATE TABLE audit_entries (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        session_id TEXT NOT NULL,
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
    `);
    legacyDb
      .prepare(
        `INSERT INTO audit_entries (
          timestamp, session_id, server_command, method, decision,
          triggered_rules, latency_ms, input_hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        '2026-12-01T12:00:00+02:00',
        'legacy-1',
        'node server.js',
        'tools/call',
        'ALLOW',
        '[]',
        1.2,
        'abc',
      );
    legacyDb.close();

    const migrated = tryCreateSqliteStore(legacyPath);
    expect(migrated).not.toBeNull();
    const migratedRows = migrated?.query({
      since: '2026-12-01T10:00:00.000Z',
    });
    expect(migratedRows).toHaveLength(1);
    expect(migratedRows?.[0]?.sessionId).toBe('legacy-1');
    expect(migratedRows?.[0]?.timestamp).toBe('2026-12-01T10:00:00.000Z');
    migrated?.close();

    // Non-module filesystem error should propagate instead of returning null
    const fileAsDir = path.join(dir, 'not-a-dir');
    fs.writeFileSync(fileAsDir, 'blocker', 'utf8');
    expect(() =>
      tryCreateSqliteStore(path.join(fileAsDir, 'audit.sqlite')),
    ).toThrow();
  });

  it('neutralizes CSV formula injection, hardens OTEL export, and renders byMode in stats table', () => {
    const entries: AuditEntry[] = [
      makeEntry({
        actor: '=CMD("calc")',
        team: '+SUM(1,2)',
        role: '-1+1',
        mode: 'redact',
        toolName: '@risk',
        resourceUri: 'file:///demo/notes.txt',
        severity: 'HIGH',
        details: '\r=inject,"quoted"',
        latencyMs: Number.NaN,
      }),
      makeEntry({
        actor: '\tleading-tab',
        mode: 'shadow',
        latencyMs: Number.POSITIVE_INFINITY,
      }),
    ];

    const csv = exportEntriesToCsv(entries);
    expect(csv).toContain("'=CMD(\"\"calc\"\")");
    expect(csv).toContain("'+SUM(1,2)");
    expect(csv).toContain("'-1+1");
    expect(csv).toContain("'@risk");
    expect(csv).toContain('"\'\r=inject,""quoted"""');
    expect(csv).toContain("'\tleading-tab");

    const otelJson = exportEntriesToOtelJson(entries);
    const parsed = JSON.parse(otelJson) as {
      resourceSpans: Array<{
        scopeSpans: Array<{
          spans: Array<{
            startTimeUnixNano: string;
            endTimeUnixNano: string;
            attributes: Array<{
              key: string;
              value: { stringValue?: string; doubleValue?: number };
            }>;
          }>;
        }>;
      }>;
    };
    const span0 = parsed.resourceSpans[0]?.scopeSpans[0]?.spans[0];
    const span1 = parsed.resourceSpans[0]?.scopeSpans[0]?.spans[1];
    expect(span0?.endTimeUnixNano).toBe(span0?.startTimeUnixNano);
    expect(span1?.endTimeUnixNano).toBe(span1?.startTimeUnixNano);

    const attrs0 = new Map(
      (span0?.attributes ?? []).map((a) => [a.key, a.value]),
    );
    expect(attrs0.get('mcp.resource.uri')).toEqual({
      stringValue: 'file:///demo/notes.txt',
    });
    expect(attrs0.get('mcp.severity')).toEqual({ stringValue: 'HIGH' });
    expect(attrs0.get('mcp.details')).toEqual({
      stringValue: '\r=inject,"quoted"',
    });
    expect(attrs0.get('mcp.latency_ms')).toEqual({ doubleValue: 0 });

    const stats = computeAuditStats(entries);
    const statsTable = formatStatsTable(stats);
    expect(statsTable).toContain('Calls by Mode');
    expect(statsTable).toContain('redact');
    expect(statsTable).toContain('shadow');
  });
});
