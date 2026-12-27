import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import chalk from 'chalk';
import Table from 'cli-table3';
import type { AuditDecision, AuditEntry } from '../types.js';

export interface RuleCount {
  ruleId: string;
  count: number;
}

export interface AuditStats {
  totalCalls: number;
  allowCount: number;
  denyCount: number;
  redactedCount: number;
  flaggedCount: number;
  wouldHaveBlockedCount: number;
  blockRate: number;
  topTriggeredRules: RuleCount[];
  byMode: Array<{ mode: string; count: number }>;
  byActor: Array<{ actor: string; count: number }>;
  byTeam: Array<{ team: string; count: number }>;
  latencyP50Ms: number;
  latencyP95Ms: number;
  latencyP99Ms: number;
  averageLatencyMs: number;
  uniqueSessions: number;
  uniqueTools: number;
}

function percentile(sorted: readonly number[], p: number): number {
  if (sorted.length === 0) {
    return 0;
  }
  const index = Math.min(
    sorted.length - 1,
    Math.max(0, Math.ceil((p / 100) * sorted.length) - 1),
  );
  return sorted[index] ?? 0;
}

export function computeAuditStats(entries: readonly AuditEntry[]): AuditStats {
  let allowCount = 0;
  let denyCount = 0;
  let redactedCount = 0;
  let flaggedCount = 0;
  let wouldHaveBlockedCount = 0;
  let latencySum = 0;

  const ruleCounts = new Map<string, number>();
  const modeCounts = new Map<string, number>();
  const actorCounts = new Map<string, number>();
  const teamCounts = new Map<string, number>();
  const sessions = new Set<string>();
  const tools = new Set<string>();
  const latencies: number[] = [];

  for (const entry of entries) {
    sessions.add(entry.sessionId);
    if (entry.toolName) {
      tools.add(entry.toolName);
    }

    if (entry.decision === 'ALLOW') {
      allowCount++;
    } else if (entry.decision === 'DENY') {
      denyCount++;
    } else if (entry.decision === 'REDACTED') {
      redactedCount++;
    } else if (entry.decision === 'FLAGGED') {
      flaggedCount++;
    }

    if (entry.wouldHaveBlocked) {
      wouldHaveBlockedCount++;
    }

    if (entry.mode) {
      modeCounts.set(entry.mode, (modeCounts.get(entry.mode) ?? 0) + 1);
    }
    if (entry.actor) {
      actorCounts.set(entry.actor, (actorCounts.get(entry.actor) ?? 0) + 1);
    }
    if (entry.team) {
      teamCounts.set(entry.team, (teamCounts.get(entry.team) ?? 0) + 1);
    }

    latencySum += entry.latencyMs;
    latencies.push(entry.latencyMs);

    for (const ruleId of entry.triggeredRules) {
      ruleCounts.set(ruleId, (ruleCounts.get(ruleId) ?? 0) + 1);
    }
  }

  latencies.sort((a, b) => a - b);
  const totalCalls = entries.length;
  const topTriggeredRules: RuleCount[] = [...ruleCounts.entries()]
    .map(([ruleId, count]) => ({ ruleId, count }))
    .sort((a, b) => b.count - a.count || a.ruleId.localeCompare(b.ruleId));

  const byMode = [...modeCounts.entries()]
    .map(([mode, count]) => ({ mode, count }))
    .sort((a, b) => b.count - a.count || a.mode.localeCompare(b.mode));

  const byActor = [...actorCounts.entries()]
    .map(([actor, count]) => ({ actor, count }))
    .sort((a, b) => b.count - a.count || a.actor.localeCompare(b.actor));

  const byTeam = [...teamCounts.entries()]
    .map(([team, count]) => ({ team, count }))
    .sort((a, b) => b.count - a.count || a.team.localeCompare(b.team));

  return {
    totalCalls,
    allowCount,
    denyCount,
    redactedCount,
    flaggedCount,
    wouldHaveBlockedCount,
    blockRate: totalCalls > 0 ? denyCount / totalCalls : 0,
    topTriggeredRules,
    byMode,
    byActor,
    byTeam,
    latencyP50Ms: percentile(latencies, 50),
    latencyP95Ms: percentile(latencies, 95),
    latencyP99Ms: percentile(latencies, 99),
    averageLatencyMs: totalCalls > 0 ? latencySum / totalCalls : 0,
    uniqueSessions: sessions.size,
    uniqueTools: tools.size,
  };
}

function colorDecision(decision: AuditDecision): string {
  switch (decision) {
    case 'ALLOW':
      return chalk.green(decision);
    case 'DENY':
      return chalk.red.bold(decision);
    case 'REDACTED':
      return chalk.yellow(decision);
    case 'FLAGGED':
      return chalk.magenta(decision);
  }
}

export function formatStatsTable(stats: AuditStats): string {
  const summary = new Table({
    head: [chalk.cyan('Metric'), chalk.cyan('Value')],
    style: { head: [], border: [] },
  });

  summary.push(
    ['Total Calls', String(stats.totalCalls)],
    ['Allowed', chalk.green(String(stats.allowCount))],
    ['Denied (Blocked)', chalk.red(String(stats.denyCount))],
    ['Redacted / Sanitized', chalk.yellow(String(stats.redactedCount))],
    ['Flagged', chalk.magenta(String(stats.flaggedCount))],
    ['Shadow Would-Have-Blocked', chalk.yellow(String(stats.wouldHaveBlockedCount))],
    ['Block Rate', `${(stats.blockRate * 100).toFixed(1)}%`],
    ['Unique Sessions', String(stats.uniqueSessions)],
    ['Unique Tools', String(stats.uniqueTools)],
    ['Avg Latency (ms)', stats.averageLatencyMs.toFixed(2)],
    ['p50 Latency (ms)', stats.latencyP50Ms.toFixed(2)],
    ['p95 Latency (ms)', stats.latencyP95Ms.toFixed(2)],
    ['p99 Latency (ms)', stats.latencyP99Ms.toFixed(2)],
  );

  const lines: string[] = [chalk.bold('mcp-guard Audit Summary'), summary.toString()];

  if (stats.topTriggeredRules.length > 0) {
    const rulesTable = new Table({
      head: [chalk.cyan('Triggered Rule'), chalk.cyan('Count')],
      style: { head: [], border: [] },
    });
    for (const rule of stats.topTriggeredRules.slice(0, 10)) {
      rulesTable.push([rule.ruleId, String(rule.count)]);
    }
    lines.push(chalk.bold('\nTop Triggered Rules'), rulesTable.toString());
  }

  if (stats.byMode.length > 0) {
    const modeTable = new Table({
      head: [chalk.cyan('Mode'), chalk.cyan('Count')],
      style: { head: [], border: [] },
    });
    for (const item of stats.byMode.slice(0, 10)) {
      modeTable.push([item.mode, String(item.count)]);
    }
    lines.push(chalk.bold('\nCalls by Mode'), modeTable.toString());
  }

  if (stats.byActor.length > 0) {
    const actorTable = new Table({
      head: [chalk.cyan('Actor'), chalk.cyan('Count')],
      style: { head: [], border: [] },
    });
    for (const item of stats.byActor.slice(0, 10)) {
      actorTable.push([item.actor, String(item.count)]);
    }
    lines.push(chalk.bold('\nTop Actors'), actorTable.toString());
  }

  if (stats.byTeam.length > 0) {
    const teamTable = new Table({
      head: [chalk.cyan('Team'), chalk.cyan('Count')],
      style: { head: [], border: [] },
    });
    for (const item of stats.byTeam.slice(0, 10)) {
      teamTable.push([item.team, String(item.count)]);
    }
    lines.push(chalk.bold('\nTop Teams'), teamTable.toString());
  }

  return lines.join('\n');
}

export function formatLogsTable(entries: readonly AuditEntry[]): string {
  if (entries.length === 0) {
    return chalk.dim('No audit entries found.');
  }

  const table = new Table({
    head: [
      chalk.cyan('Timestamp'),
      chalk.cyan('Decision'),
      chalk.cyan('Mode'),
      chalk.cyan('Actor'),
      chalk.cyan('Method'),
      chalk.cyan('Tool / Resource'),
      chalk.cyan('Rules'),
      chalk.cyan('Latency (ms)'),
    ],
    style: { head: [], border: [] },
  });

  for (const entry of entries) {
    table.push([
      entry.timestamp,
      colorDecision(entry.decision),
      entry.mode ?? '-',
      entry.actor ?? '-',
      entry.method,
      entry.toolName ?? entry.resourceUri ?? '-',
      entry.triggeredRules.length > 0 ? entry.triggeredRules.join(', ') : '-',
      entry.latencyMs.toFixed(2),
    ]);
  }

  return table.toString();
}

const CSV_FORMULA_PREFIX_REGEX = /^[=+\-@\t\r]/;

function escapeCsvField(value: string): string {
  const neutralized = CSV_FORMULA_PREFIX_REGEX.test(value)
    ? `'${value}`
    : value;
  if (
    neutralized.includes(',') ||
    neutralized.includes('"') ||
    neutralized.includes('\n') ||
    neutralized.includes('\r')
  ) {
    return `"${neutralized.replace(/"/g, '""')}"`;
  }
  return neutralized;
}

const CSV_HEADERS = [
  'timestamp',
  'sessionId',
  'actor',
  'team',
  'role',
  'mode',
  'wouldHaveBlocked',
  'serverCommand',
  'method',
  'toolName',
  'resourceUri',
  'decision',
  'triggeredRules',
  'latencyMs',
  'inputHash',
  'outputHash',
  'severity',
  'details',
] as const;

export function exportEntriesToCsv(entries: readonly AuditEntry[]): string {
  const rows: string[] = [CSV_HEADERS.join(',')];

  for (const entry of entries) {
    const values = [
      entry.timestamp,
      entry.sessionId,
      entry.actor ?? '',
      entry.team ?? '',
      entry.role ?? '',
      entry.mode ?? '',
      entry.wouldHaveBlocked === undefined ? '' : String(entry.wouldHaveBlocked),
      entry.serverCommand,
      entry.method,
      entry.toolName ?? '',
      entry.resourceUri ?? '',
      entry.decision,
      entry.triggeredRules.join(';'),
      String(entry.latencyMs),
      entry.inputHash,
      entry.outputHash ?? '',
      entry.severity ?? '',
      entry.details ?? '',
    ];
    rows.push(values.map(escapeCsvField).join(','));
  }

  return rows.join('\n') + '\n';
}

export function exportEntriesToJson(entries: readonly AuditEntry[]): string {
  return JSON.stringify(entries, null, 2) + '\n';
}

type OtelAttributeValue =
  | { stringValue: string }
  | { boolValue: boolean }
  | { doubleValue: number };

interface OtelAttribute {
  key: string;
  value: OtelAttributeValue;
}

function deterministicHex(seed: string, length: number): string {
  return crypto.createHash('sha256').update(seed).digest('hex').slice(0, length);
}

export function exportEntriesToOtelJson(entries: AuditEntry[]): string {
  const spans = entries.map((entry, index) => {
    const parsedMs = Date.parse(entry.timestamp);
    const baseMs = Number.isFinite(parsedMs) ? parsedMs : 0;
    const startNano = BigInt(Math.round(baseMs)) * 1_000_000n;
    const safeLatencyMs =
      Number.isFinite(entry.latencyMs) && entry.latencyMs >= 0
        ? entry.latencyMs
        : 0;
    const durationNano = BigInt(Math.round(safeLatencyMs * 1_000_000));
    const endNano = startNano + durationNano;

    const attributes: OtelAttribute[] = [
      { key: 'mcp.method', value: { stringValue: entry.method } },
      ...(entry.toolName
        ? [{ key: 'mcp.tool.name', value: { stringValue: entry.toolName } }]
        : []),
      ...(entry.resourceUri
        ? [{ key: 'mcp.resource.uri', value: { stringValue: entry.resourceUri } }]
        : []),
      { key: 'mcp.decision', value: { stringValue: entry.decision } },
      ...(entry.mode
        ? [{ key: 'mcp.mode', value: { stringValue: entry.mode } }]
        : []),
      {
        key: 'mcp.would_have_blocked',
        value: { boolValue: Boolean(entry.wouldHaveBlocked) },
      },
      ...(entry.actor
        ? [{ key: 'enduser.id', value: { stringValue: entry.actor } }]
        : []),
      ...(entry.team
        ? [{ key: 'mcp.team', value: { stringValue: entry.team } }]
        : []),
      ...(entry.role
        ? [{ key: 'mcp.role', value: { stringValue: entry.role } }]
        : []),
      ...(entry.severity
        ? [{ key: 'mcp.severity', value: { stringValue: entry.severity } }]
        : []),
      ...(entry.details
        ? [{ key: 'mcp.details', value: { stringValue: entry.details } }]
        : []),
      {
        key: 'mcp.triggered_rules',
        value: { stringValue: entry.triggeredRules.join(',') },
      },
      { key: 'mcp.latency_ms', value: { doubleValue: safeLatencyMs } },
    ];

    const traceId = deterministicHex(entry.sessionId, 32);
    const spanId = deterministicHex(
      `${entry.sessionId}:${entry.timestamp}:${entry.method}:${entry.inputHash}:${index}`,
      16,
    );

    return {
      traceId,
      spanId,
      name: entry.toolName ? `${entry.method} ${entry.toolName}` : entry.method,
      startTimeUnixNano: startNano.toString(),
      endTimeUnixNano: endNano.toString(),
      attributes,
    };
  });

  const payload = {
    resourceSpans: [
      {
        resource: {
          attributes: [
            { key: 'service.name', value: { stringValue: 'mcp-guard' } },
          ],
        },
        scopeSpans: [
          {
            scope: {
              name: 'mcp-guard.audit',
            },
            spans,
          },
        ],
      },
    ],
  };

  return JSON.stringify(payload, null, 2) + '\n';
}

export function writeExportFile(
  entries: AuditEntry[],
  format: 'csv' | 'json' | 'otel',
  outPath: string,
): void {
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  let content: string;
  if (format === 'csv') {
    content = exportEntriesToCsv(entries);
  } else if (format === 'otel') {
    content = exportEntriesToOtelJson(entries);
  } else {
    content = exportEntriesToJson(entries);
  }
  fs.writeFileSync(outPath, content, 'utf8');
}
