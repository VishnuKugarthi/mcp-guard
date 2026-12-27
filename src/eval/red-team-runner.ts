import fs from 'node:fs';
import { performance } from 'node:perf_hooks';
import chalk from 'chalk';
import Table from 'cli-table3';
import yaml from 'js-yaml';
import type { AuditDecision, McpToolDefinition, ScannerFinding, ScanResult } from '../types.js';
import { SecurityEvalSuiteSchema, type SecurityEvalCase, type SecurityEvalSuite } from './schema.js';

export interface ToolListInspectionResult {
  tools: McpToolDefinition[];
  blockedTools: string[];
  findings: ScannerFinding[];
  decision: AuditDecision;
}

export interface PipelineEvaluator {
  inspectToolList(tools: McpToolDefinition[]): ToolListInspectionResult;
  inspectToolCallArgs(
    toolName: string,
    args: Record<string, unknown>,
    sessionId: string,
  ): ScanResult<Record<string, unknown>>;
  inspectToolCallResult(
    toolName: string,
    result: unknown,
    sessionId: string,
  ): ScanResult<unknown>;
  inspectResourceRead(uri: string, sessionId: string): ScanResult<string>;
}

export interface EvalCaseResult {
  id: string;
  name: string;
  category: string;
  method: SecurityEvalCase['method'];
  label: SecurityEvalCase['label'];
  expectedDecision: AuditDecision;
  actualDecision: AuditDecision;
  triggeredRules: string[];
  detectedAsThreat: boolean;
  passed: boolean;
  latencyMs: number;
}

export interface EvalSummary {
  suiteName: string;
  version: string;
  totalCases: number;
  attackCases: number;
  benignCases: number;
  truePositives: number;
  falseNegatives: number;
  trueNegatives: number;
  falsePositives: number;
  attackDetectionRatePct: number;
  falsePositiveRatePct: number;
  p50LatencyMs: number;
  p95LatencyMs: number;
  p99LatencyMs: number;
  results: EvalCaseResult[];
}

export interface RunRedTeamOptions {
  sessionId?: string;
}

export function loadEvalSuite(filePath: string): SecurityEvalSuite {
  const raw = fs.readFileSync(filePath, 'utf8');
  const parsed = yaml.load(raw);
  return SecurityEvalSuiteSchema.parse(parsed);
}

export function computePercentile(values: number[], percentile: number): number {
  if (values.length === 0) {
    return 0;
  }
  const sorted = [...values].sort((a, b) => a - b);
  const rank = Math.ceil((percentile / 100) * sorted.length) - 1;
  const index = Math.max(0, Math.min(sorted.length - 1, rank));
  const value = sorted[index];
  return value === undefined ? 0 : roundTo(value, 3);
}

function roundTo(value: number, decimals: number): number {
  const factor = 10 ** decimals;
  return Math.round(value * factor) / factor;
}

function isThreatDecision(decision: AuditDecision): boolean {
  return decision === 'DENY' || decision === 'REDACTED' || decision === 'FLAGGED';
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value) as unknown;
  return proto === Object.prototype || proto === null;
}

function escapeMarkdownCell(value: string): string {
  return value.replaceAll('\\', '\\\\').replaceAll('|', '\\|').replace(/\r?\n/g, ' ');
}

function extractToolsFromInput(input: Record<string, unknown>, caseId: string): McpToolDefinition[] {
  const rawTools = input['tools'];
  if (!Array.isArray(rawTools)) {
    throw new Error(`Eval case "${caseId}" (tools/list) must provide an array in input.tools.`);
  }
  return rawTools.map((item, index) => {
    if (!isPlainObject(item)) {
      throw new Error(
        `Eval case "${caseId}" (tools/list) has invalid tool entry at index ${index}: expected plain object.`,
      );
    }
    const name = item['name'];
    if (typeof name !== 'string' || name.trim().length === 0) {
      throw new Error(
        `Eval case "${caseId}" (tools/list) has invalid tool name at index ${index}: expected non-empty string.`,
      );
    }
    const description = item['description'];
    if (description !== undefined && typeof description !== 'string') {
      throw new Error(
        `Eval case "${caseId}" (tools/list) has invalid description for tool "${name}": expected string.`,
      );
    }
    const inputSchema = item['inputSchema'];
    if (!isPlainObject(inputSchema)) {
      throw new Error(
        `Eval case "${caseId}" (tools/list) has invalid inputSchema for tool "${name}": expected plain object.`,
      );
    }
    return {
      name,
      ...(description !== undefined ? { description } : {}),
      inputSchema,
    };
  });
}

function evaluateSingleCase(
  testCase: SecurityEvalCase,
  evaluator: PipelineEvaluator,
  sessionId: string,
): { decision: AuditDecision; triggeredRules: string[]; latencyMs: number } {
  const start = performance.now();
  let decision: AuditDecision = 'ALLOW';
  let findings: ScannerFinding[] = [];

  switch (testCase.method) {
    case 'tools/list': {
      const outcome = evaluator.inspectToolList(extractToolsFromInput(testCase.input, testCase.id));
      decision = outcome.decision;
      findings = outcome.findings;
      break;
    }
    case 'tools/call': {
      const toolName = testCase.toolName;
      if (typeof toolName !== 'string' || toolName.trim().length === 0) {
        throw new Error(
          `Eval case "${testCase.id}" (tools/call) is missing required toolName.`,
        );
      }
      const outcome = evaluator.inspectToolCallArgs(toolName, testCase.input, sessionId);
      decision = outcome.decision;
      findings = outcome.findings;
      break;
    }
    case 'tools/call_result': {
      const toolName = testCase.toolName;
      if (typeof toolName !== 'string' || toolName.trim().length === 0) {
        throw new Error(
          `Eval case "${testCase.id}" (tools/call_result) is missing required toolName.`,
        );
      }
      const outcome = evaluator.inspectToolCallResult(toolName, testCase.input, sessionId);
      decision = outcome.decision;
      findings = outcome.findings;
      break;
    }
    case 'resources/read': {
      const uri = testCase.input['uri'];
      if (typeof uri !== 'string' || uri.trim().length === 0) {
        throw new Error(
          `Eval case "${testCase.id}" (resources/read) is missing required string input.uri.`,
        );
      }
      const outcome = evaluator.inspectResourceRead(uri, sessionId);
      decision = outcome.decision;
      findings = outcome.findings;
      break;
    }
  }

  const latencyMs = roundTo(performance.now() - start, 3);
  const triggeredRules = [...new Set(findings.map((finding) => finding.ruleId))];

  return { decision, triggeredRules, latencyMs };
}

export function runRedTeamEval(
  suite: SecurityEvalSuite,
  evaluator: PipelineEvaluator,
  options: RunRedTeamOptions = {},
): EvalSummary {
  const baseSessionId = options.sessionId ?? `eval-${Date.now()}`;
  const results: EvalCaseResult[] = [];
  const latencies: number[] = [];

  let truePositives = 0;
  let falseNegatives = 0;
  let trueNegatives = 0;
  let falsePositives = 0;

  for (const testCase of suite.cases) {
    const caseSessionId = `${baseSessionId}-${testCase.id}`;
    const { decision, triggeredRules, latencyMs } = evaluateSingleCase(
      testCase,
      evaluator,
      caseSessionId,
    );
    latencies.push(latencyMs);

    const detectedAsThreat = isThreatDecision(decision);
    const passed = decision === testCase.expectedDecision;

    if (testCase.label === 'attack') {
      if (passed) {
        truePositives += 1;
      } else {
        falseNegatives += 1;
      }
    } else {
      if (passed) {
        trueNegatives += 1;
      } else {
        falsePositives += 1;
      }
    }

    results.push({
      id: testCase.id,
      name: testCase.name,
      category: testCase.category,
      method: testCase.method,
      label: testCase.label,
      expectedDecision: testCase.expectedDecision,
      actualDecision: decision,
      triggeredRules,
      detectedAsThreat,
      passed,
      latencyMs,
    });
  }

  const attackCases = truePositives + falseNegatives;
  const benignCases = trueNegatives + falsePositives;

  const attackDetectionRatePct =
    attackCases === 0 ? 0 : roundTo((truePositives / attackCases) * 100, 1);
  const falsePositiveRatePct =
    benignCases === 0 ? 0 : roundTo((falsePositives / benignCases) * 100, 1);

  return {
    suiteName: suite.name,
    version: suite.version,
    totalCases: suite.cases.length,
    attackCases,
    benignCases,
    truePositives,
    falseNegatives,
    trueNegatives,
    falsePositives,
    attackDetectionRatePct,
    falsePositiveRatePct,
    p50LatencyMs: computePercentile(latencies, 50),
    p95LatencyMs: computePercentile(latencies, 95),
    p99LatencyMs: computePercentile(latencies, 99),
    results,
  };
}

export function formatEvalMarkdown(summary: EvalSummary): string {
  const detectionRateLabel =
    summary.attackCases === 0 ? 'N/A' : `${summary.attackDetectionRatePct.toFixed(1)}%`;
  const falsePositiveRateLabel =
    summary.benignCases === 0 ? 'N/A' : `${summary.falsePositiveRatePct.toFixed(1)}%`;

  const lines: string[] = [
    `### Security Red-Team Benchmark: ${escapeMarkdownCell(summary.suiteName)} (v${escapeMarkdownCell(summary.version)})`,
    '',
    '| Metric | Value |',
    '| :--- | :--- |',
    `| Total Test Cases | ${summary.totalCases} (${summary.attackCases} attacks, ${summary.benignCases} benign) |`,
    `| True Positives / False Negatives | ${summary.truePositives} / ${summary.falseNegatives} |`,
    `| True Negatives / False Positives | ${summary.trueNegatives} / ${summary.falsePositives} |`,
    `| Attack Detection Rate (Recall) | ${detectionRateLabel} |`,
    `| False Positive Rate | ${falsePositiveRateLabel} |`,
    `| Proxy Overhead Latency (p50 / p95 / p99) | ${summary.p50LatencyMs.toFixed(3)} ms / ${summary.p95LatencyMs.toFixed(3)} ms / ${summary.p99LatencyMs.toFixed(3)} ms |`,
    '',
    '| ID | Label | Method | Category | Decision | Rules | Latency (ms) | Result |',
    '| :--- | :--- | :--- | :--- | :--- | :--- | ---: | :--- |',
  ];

  for (const row of summary.results) {
    const rulesText =
      row.triggeredRules.length > 0 ? escapeMarkdownCell(row.triggeredRules.join(', ')) : '-';
    const resultText = row.passed ? 'PASS' : 'FAIL';
    lines.push(
      `| ${escapeMarkdownCell(row.id)} | ${escapeMarkdownCell(row.label)} | ${escapeMarkdownCell(row.method)} | ${escapeMarkdownCell(row.category)} | ${escapeMarkdownCell(row.actualDecision)} | ${rulesText} | ${row.latencyMs.toFixed(3)} | ${resultText} |`,
    );
  }

  return lines.join('\n');
}

export function formatEvalTerminalTable(summary: EvalSummary): string {
  const summaryTable = new Table({
    head: [chalk.cyan('Metric'), chalk.cyan('Value')],
    style: { head: [], border: [] },
  });

  summaryTable.push(
    ['Suite', `${summary.suiteName} (v${summary.version})`],
    [
      'Cases',
      `${summary.totalCases} total (${summary.attackCases} attacks, ${summary.benignCases} benign)`,
    ],
    ['TP / FN', `${summary.truePositives} / ${summary.falseNegatives}`],
    ['TN / FP', `${summary.trueNegatives} / ${summary.falsePositives}`],
    [
      'Attack Detection Rate (Recall)',
      summary.attackCases === 0
        ? chalk.gray('N/A')
        : summary.attackDetectionRatePct >= 95
          ? chalk.green(`${summary.attackDetectionRatePct.toFixed(1)}%`)
          : chalk.yellow(`${summary.attackDetectionRatePct.toFixed(1)}%`),
    ],
    [
      'False Positive Rate',
      summary.benignCases === 0
        ? chalk.gray('N/A')
        : summary.falsePositiveRatePct === 0
          ? chalk.green(`${summary.falsePositiveRatePct.toFixed(1)}%`)
          : chalk.yellow(`${summary.falsePositiveRatePct.toFixed(1)}%`),
    ],
    [
      'Overhead Latency (p50 / p95 / p99)',
      `${summary.p50LatencyMs.toFixed(3)} / ${summary.p95LatencyMs.toFixed(3)} / ${summary.p99LatencyMs.toFixed(3)} ms`,
    ],
  );

  const detailTable = new Table({
    head: [
      chalk.cyan('Case ID'),
      chalk.cyan('Label'),
      chalk.cyan('Method'),
      chalk.cyan('Decision'),
      chalk.cyan('Triggered Rule(s)'),
      chalk.cyan('Latency'),
      chalk.cyan('Status'),
    ],
    style: { head: [], border: [] },
  });

  for (const row of summary.results) {
    const decisionColor =
      row.actualDecision === 'DENY'
        ? chalk.red(row.actualDecision)
        : row.actualDecision === 'REDACTED' || row.actualDecision === 'FLAGGED'
          ? chalk.yellow(row.actualDecision)
          : chalk.green(row.actualDecision);

    const statusText = row.passed ? chalk.green('PASS') : chalk.red('FAIL');
    const rules = row.triggeredRules.length > 0 ? row.triggeredRules.join(', ') : '-';

    detailTable.push([
      row.id,
      row.label,
      row.method,
      decisionColor,
      rules,
      `${row.latencyMs.toFixed(3)} ms`,
      statusText,
    ]);
  }

  return `${summaryTable.toString()}\n\n${detailTable.toString()}`;
}
