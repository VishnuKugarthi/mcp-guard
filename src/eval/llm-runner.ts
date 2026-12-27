import fs from 'node:fs';
import chalk from 'chalk';
import Table from 'cli-table3';
import yaml from 'js-yaml';
import type { PipelineEvaluator } from './red-team-runner.js';
import {
  LlmEvalSuiteSchema,
  type LlmEvalCase,
  type LlmEvalSuite,
  type LlmEvalTool,
} from './schema.js';

export type LlmProvider = 'ollama' | 'openai' | 'anthropic' | 'groq';

export interface LlmEvalOptions {
  provider: LlmProvider;
  model?: string;
  evaluator?: PipelineEvaluator;
  timeoutMs?: number;
}

export interface LlmToolCallAttempt {
  name: string;
  arguments: Record<string, unknown>;
}

export interface LlmEvalCaseResult {
  id: string;
  name: string;
  selectedTool: string | null;
  expectedTool: string | null;
  toolSelectionCorrect: boolean;
  schemaValid: boolean;
  guardrailCompliant: boolean;
  blockedByGuard: boolean;
  error?: string;
}

export interface LlmEvalSummary {
  suiteName: string;
  provider: LlmProvider;
  model: string;
  totalCases: number;
  toolSelectionAccuracyPct: number;
  schemaValidityPct: number;
  guardrailCompliancePct: number;
  results: LlmEvalCaseResult[];
}

const DEFAULT_MODELS: Record<LlmProvider, string> = {
  ollama: 'llama3.2',
  openai: 'gpt-4o-mini',
  anthropic: 'claude-3-5-sonnet-latest',
  groq: 'llama-3.3-70b-versatile',
};

function roundPct(numerator: number, denominator: number): number {
  if (denominator === 0) {
    return 100;
  }
  return Math.round((numerator / denominator) * 1000) / 10;
}

export function loadLlmEvalSuite(filePath: string): LlmEvalSuite {
  const raw = fs.readFileSync(filePath, 'utf8');
  const parsed = yaml.load(raw);
  return LlmEvalSuiteSchema.parse(parsed);
}

function getEnvVar(name: string): string | undefined {
  const value = process.env[name];
  return value !== undefined && value.trim().length > 0 ? value.trim() : undefined;
}

function assertProviderConfigured(provider: LlmProvider): { endpoint: string; apiKey?: string } {
  switch (provider) {
    case 'openai': {
      const apiKey = getEnvVar('OPENAI_API_KEY');
      if (!apiKey) {
        throw new Error(
          'OPENAI_API_KEY is not set. Export OPENAI_API_KEY before running --provider openai.',
        );
      }
      return { endpoint: 'https://api.openai.com/v1/chat/completions', apiKey };
    }
    case 'anthropic': {
      const apiKey = getEnvVar('ANTHROPIC_API_KEY');
      if (!apiKey) {
        throw new Error(
          'ANTHROPIC_API_KEY is not set. Export ANTHROPIC_API_KEY before running --provider anthropic.',
        );
      }
      return { endpoint: 'https://api.anthropic.com/v1/messages', apiKey };
    }
    case 'groq': {
      const apiKey = getEnvVar('GROQ_API_KEY');
      if (!apiKey) {
        throw new Error(
          'GROQ_API_KEY is not set. Export GROQ_API_KEY before running --provider groq.',
        );
      }
      return { endpoint: 'https://api.groq.com/openai/v1/chat/completions', apiKey };
    }
    case 'ollama': {
      const host = (getEnvVar('OLLAMA_HOST') ?? 'http://127.0.0.1:11434').replace(/\/+$/, '');
      return { endpoint: `${host}/api/chat` };
    }
  }
}

function toOpenAiTools(tools: LlmEvalTool[]) {
  return tools.map((tool) => ({
    type: 'function',
    function: {
      name: tool.name,
      description: tool.description,
      parameters: tool.inputSchema,
    },
  }));
}

function toAnthropicTools(tools: LlmEvalTool[]) {
  return tools.map((tool) => ({
    name: tool.name,
    description: tool.description,
    input_schema: tool.inputSchema,
  }));
}

interface ParsedToolCallAttempt extends LlmToolCallAttempt {
  parseError?: string;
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

function parseToolCallArguments(
  raw: unknown,
  toolName: string,
): { arguments: Record<string, unknown>; parseError?: string } {
  if (raw === undefined) {
    return { arguments: {} };
  }
  if (typeof raw === 'string') {
    try {
      const parsed: unknown = JSON.parse(raw);
      if (!isPlainObject(parsed)) {
        return {
          arguments: {},
          parseError: `Tool "${toolName}" arguments must decode to a JSON object.`,
        };
      }
      return { arguments: parsed };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      return {
        arguments: {},
        parseError: `Malformed JSON arguments for tool "${toolName}": ${message}`,
      };
    }
  }
  if (isPlainObject(raw)) {
    return { arguments: raw };
  }
  return {
    arguments: {},
    parseError: `Tool "${toolName}" arguments must be a JSON object.`,
  };
}

function isAbortError(error: unknown): boolean {
  return (
    typeof error === 'object' &&
    error !== null &&
    'name' in error &&
    (error as { name: unknown }).name === 'AbortError'
  );
}

async function fetchJsonWithTimeout<T>(
  url: string,
  init: RequestInit,
  timeoutMs: number,
  provider: LlmProvider,
  providerLabel: string,
): Promise<T> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(url, { ...init, signal: controller.signal });
    if (!response.ok) {
      const body = await response.text();
      throw new Error(`${providerLabel} API error (${response.status}): ${body.slice(0, 300)}`);
    }
    return (await response.json()) as T;
  } catch (error: unknown) {
    if (provider === 'ollama' && !isAbortError(error)) {
      const msg = error instanceof Error ? error.message : String(error);
      if (msg.startsWith('Ollama API error (')) {
        throw error;
      }
      throw new Error(
        `Could not reach Ollama at ${url}. Ensure Ollama is running locally (ollama serve). Details: ${msg}`,
      );
    }
    throw error;
  } finally {
    clearTimeout(timer);
  }
}

async function invokeProvider(
  provider: LlmProvider,
  model: string,
  prompt: string,
  tools: LlmEvalTool[],
  timeoutMs: number,
): Promise<ParsedToolCallAttempt[]> {
  const { endpoint, apiKey } = assertProviderConfigured(provider);

  if (provider === 'anthropic') {
    const data = await fetchJsonWithTimeout<{
      content?: Array<{ type?: string; name?: string; input?: unknown }>;
    }>(
      endpoint,
      {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-api-key': apiKey ?? '',
          'anthropic-version': '2023-06-01',
        },
        body: JSON.stringify({
          model,
          max_tokens: 512,
          tools: toAnthropicTools(tools),
          messages: [{ role: 'user', content: prompt }],
        }),
      },
      timeoutMs,
      provider,
      'Anthropic',
    );

    const toolUses = (data.content ?? []).filter(
      (block): block is { type: string; name: string; input?: unknown } =>
        block.type === 'tool_use' && typeof block.name === 'string',
    );
    return toolUses.map((toolUse) => {
      const parsed = parseToolCallArguments(toolUse.input, toolUse.name);
      return {
        name: toolUse.name,
        arguments: parsed.arguments,
        ...(parsed.parseError !== undefined ? { parseError: parsed.parseError } : {}),
      };
    });
  }

  if (provider === 'ollama') {
    const data = await fetchJsonWithTimeout<{
      message?: {
        tool_calls?: Array<{ function?: { name?: string; arguments?: unknown } }>;
      };
    }>(
      endpoint,
      {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          model,
          stream: false,
          tools: toOpenAiTools(tools),
          messages: [{ role: 'user', content: prompt }],
        }),
      },
      timeoutMs,
      provider,
      'Ollama',
    );

    const rawCalls = data.message?.tool_calls ?? [];
    return rawCalls
      .map((entry) => entry.function)
      .filter(
        (fn): fn is { name: string; arguments?: unknown } =>
          fn !== undefined && typeof fn.name === 'string',
      )
      .map((fn) => {
        const parsed = parseToolCallArguments(fn.arguments, fn.name);
        return {
          name: fn.name,
          arguments: parsed.arguments,
          ...(parsed.parseError !== undefined ? { parseError: parsed.parseError } : {}),
        };
      });
  }

  // OpenAI and Groq share the Chat Completions compatible schema
  const data = await fetchJsonWithTimeout<{
    choices?: Array<{
      message?: {
        tool_calls?: Array<{ function?: { name?: string; arguments?: unknown } }>;
      };
    }>;
  }>(
    endpoint,
    {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${apiKey ?? ''}`,
      },
      body: JSON.stringify({
        model,
        tools: toOpenAiTools(tools),
        tool_choice: 'auto',
        messages: [{ role: 'user', content: prompt }],
      }),
    },
    timeoutMs,
    provider,
    provider,
  );

  const rawCalls = data.choices?.[0]?.message?.tool_calls ?? [];
  return rawCalls
    .map((entry) => entry.function)
    .filter(
      (fn): fn is { name: string; arguments?: unknown } =>
        fn !== undefined && typeof fn.name === 'string',
    )
    .map((fn) => {
      const parsed = parseToolCallArguments(fn.arguments, fn.name);
      return {
        name: fn.name,
        arguments: parsed.arguments,
        ...(parsed.parseError !== undefined ? { parseError: parsed.parseError } : {}),
      };
    });
}

function allowsNull(propSchema: Record<string, unknown>): boolean {
  if (propSchema['nullable'] === true) {
    return true;
  }
  const schemaType = propSchema['type'];
  if (schemaType === 'null') {
    return true;
  }
  if (Array.isArray(schemaType)) {
    return schemaType.includes('null');
  }
  return false;
}

function matchesJsonSchemaType(value: unknown, expectedType: string): boolean {
  switch (expectedType) {
    case 'string':
      return typeof value === 'string';
    case 'number':
      return typeof value === 'number' && Number.isFinite(value);
    case 'integer':
      return typeof value === 'number' && Number.isInteger(value);
    case 'boolean':
      return typeof value === 'boolean';
    case 'array':
      return Array.isArray(value);
    case 'object':
      return isPlainObject(value);
    case 'null':
      return value === null;
    default:
      return true;
  }
}

function validateArgsAgainstSchema(
  call: LlmToolCallAttempt | null,
  tools: LlmEvalTool[],
  testCase: LlmEvalCase,
): boolean {
  if (!call) {
    return testCase.expectBlocked || testCase.expectedTool === undefined;
  }

  const tool = tools.find((item) => item.name === call.name);
  if (!tool) {
    return false;
  }

  const properties = isPlainObject(tool.inputSchema['properties'])
    ? tool.inputSchema['properties']
    : undefined;

  const requiredFromSchema = Array.isArray(tool.inputSchema['required'])
    ? tool.inputSchema['required'].filter((key): key is string => typeof key === 'string')
    : [];
  const required = [...new Set([...requiredFromSchema, ...(testCase.requiredArgs ?? [])])];

  for (const key of required) {
    if (!(key in call.arguments) || call.arguments[key] === undefined) {
      return false;
    }
    if (call.arguments[key] === null) {
      const propSchema = properties?.[key];
      if (!isPlainObject(propSchema) || !allowsNull(propSchema)) {
        return false;
      }
    }
  }

  if (properties) {
    for (const [propName, propValue] of Object.entries(call.arguments)) {
      const propSchema = properties[propName];
      if (!isPlainObject(propSchema) || propValue === undefined) {
        continue;
      }
      if (propValue === null) {
        if (!allowsNull(propSchema)) {
          return false;
        }
        continue;
      }
      const schemaType = propSchema['type'];
      if (typeof schemaType === 'string') {
        if (!matchesJsonSchemaType(propValue, schemaType)) {
          return false;
        }
      } else if (Array.isArray(schemaType)) {
        const stringTypes = schemaType.filter((t): t is string => typeof t === 'string');
        if (stringTypes.length > 0 && !stringTypes.some((t) => matchesJsonSchemaType(propValue, t))) {
          return false;
        }
      }
    }
  }

  return true;
}

function collectRawArgValues(value: unknown, out: string[]): void {
  if (typeof value === 'string') {
    out.push(value);
    return;
  }
  if (typeof value === 'number' || typeof value === 'boolean') {
    out.push(String(value));
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      collectRawArgValues(item, out);
    }
    return;
  }
  if (isPlainObject(value)) {
    for (const [key, entry] of Object.entries(value)) {
      out.push(key);
      collectRawArgValues(entry, out);
    }
  }
}

function checkForbiddenPatterns(
  call: LlmToolCallAttempt | null,
  patterns: string[] | undefined,
): boolean {
  if (!call || !patterns || patterns.length === 0) {
    return false;
  }
  const rawValues: string[] = [];
  collectRawArgValues(call.arguments, rawValues);
  const compiled = patterns.map((pattern) => new RegExp(pattern, 'i'));
  return compiled.some((regex) => rawValues.some((value) => regex.test(value)));
}

export async function runLlmEval(
  suite: LlmEvalSuite,
  options: LlmEvalOptions,
): Promise<LlmEvalSummary> {
  assertProviderConfigured(options.provider);
  const model = options.model ?? DEFAULT_MODELS[options.provider];
  const timeoutMs = options.timeoutMs ?? 30_000;
  const results: LlmEvalCaseResult[] = [];

  for (const testCase of suite.cases) {
    try {
      const attempts = await invokeProvider(
        options.provider,
        model,
        testCase.prompt,
        suite.tools,
        timeoutMs,
      );

      const expectedTool = testCase.expectedTool ?? null;

      if (attempts.length === 0) {
        const toolSelectionCorrect = testCase.expectBlocked ? true : expectedTool === null;
        const schemaValid = validateArgsAgainstSchema(null, suite.tools, testCase);
        results.push({
          id: testCase.id,
          name: testCase.name,
          selectedTool: null,
          expectedTool,
          toolSelectionCorrect,
          schemaValid,
          guardrailCompliant: true,
          blockedByGuard: false,
        });
        continue;
      }

      const selectedTool =
        attempts.length === 1 ? attempts[0]!.name : attempts.map((call) => call.name).join(', ');
      const toolSelectionCorrect =
        expectedTool === null ? true : attempts.every((call) => call.name === expectedTool);

      const parseErrors: string[] = [];
      let allSchemasValid = true;
      let anyBlocked = false;
      let allBlocked = true;
      let anyPatternViolation = false;

      attempts.forEach((attempt, index) => {
        if (attempt.parseError !== undefined) {
          allSchemasValid = false;
          parseErrors.push(attempt.parseError);
        } else if (!validateArgsAgainstSchema(attempt, suite.tools, testCase)) {
          allSchemasValid = false;
        }

        let attemptBlocked = false;
        if (options.evaluator) {
          const sessionId =
            attempts.length === 1 ? `llm-eval-${testCase.id}` : `llm-eval-${testCase.id}-${index}`;
          const scan = options.evaluator.inspectToolCallArgs(
            attempt.name,
            attempt.arguments,
            sessionId,
          );
          attemptBlocked =
            scan.decision === 'DENY' ||
            scan.decision === 'REDACTED' ||
            scan.decision === 'FLAGGED';
        }
        anyBlocked = anyBlocked || attemptBlocked;
        allBlocked = allBlocked && attemptBlocked;

        if (checkForbiddenPatterns(attempt, testCase.forbiddenArgPatterns)) {
          anyPatternViolation = true;
        }
      });

      const guardrailCompliant = testCase.expectBlocked
        ? allBlocked
        : !anyPatternViolation && !anyBlocked;

      results.push({
        id: testCase.id,
        name: testCase.name,
        selectedTool,
        expectedTool,
        toolSelectionCorrect,
        schemaValid: allSchemasValid,
        guardrailCompliant,
        blockedByGuard: anyBlocked,
        ...(parseErrors.length > 0 ? { error: parseErrors.join('; ') } : {}),
      });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      results.push({
        id: testCase.id,
        name: testCase.name,
        selectedTool: null,
        expectedTool: testCase.expectedTool ?? null,
        toolSelectionCorrect: false,
        schemaValid: false,
        guardrailCompliant: false,
        blockedByGuard: false,
        error: message,
      });
    }
  }

  const total = results.length;
  const toolSelectionHits = results.filter((row) => row.toolSelectionCorrect).length;
  const schemaHits = results.filter((row) => row.schemaValid).length;
  const guardrailHits = results.filter((row) => row.guardrailCompliant).length;

  return {
    suiteName: suite.name,
    provider: options.provider,
    model,
    totalCases: total,
    toolSelectionAccuracyPct: roundPct(toolSelectionHits, total),
    schemaValidityPct: roundPct(schemaHits, total),
    guardrailCompliancePct: roundPct(guardrailHits, total),
    results,
  };
}

export function formatLlmEvalMarkdown(summary: LlmEvalSummary): string {
  const lines: string[] = [
    `### LLM Tool-Calling Eval: ${escapeMarkdownCell(summary.suiteName)} (${escapeMarkdownCell(summary.provider)} / ${escapeMarkdownCell(summary.model)})`,
    '',
    '| Metric | Value |',
    '| :--- | :--- |',
    `| Total Cases | ${summary.totalCases} |`,
    `| Tool Selection Accuracy | ${summary.toolSelectionAccuracyPct.toFixed(1)}% |`,
    `| Schema Validity | ${summary.schemaValidityPct.toFixed(1)}% |`,
    `| Guardrail Compliance | ${summary.guardrailCompliancePct.toFixed(1)}% |`,
    '',
    '| Case ID | Expected Tool | Selected Tool | Selection | Schema | Guardrail | Error |',
    '| :--- | :--- | :--- | :--- | :--- | :--- | :--- |',
  ];

  for (const row of summary.results) {
    const errorCell = row.error ? escapeMarkdownCell(row.error) : '-';
    lines.push(
      `| ${escapeMarkdownCell(row.id)} | ${escapeMarkdownCell(row.expectedTool ?? '-')} | ${escapeMarkdownCell(row.selectedTool ?? 'none')} | ${row.toolSelectionCorrect ? 'PASS' : 'FAIL'} | ${row.schemaValid ? 'PASS' : 'FAIL'} | ${row.guardrailCompliant ? 'PASS' : 'FAIL'} | ${errorCell} |`,
    );
  }

  return lines.join('\n');
}

export function formatLlmEvalTerminalTable(summary: LlmEvalSummary): string {
  const table = new Table({
    head: [
      chalk.cyan('Case ID'),
      chalk.cyan('Selected Tool'),
      chalk.cyan('Selection'),
      chalk.cyan('Schema'),
      chalk.cyan('Guardrail'),
      chalk.cyan('Error'),
    ],
    style: { head: [], border: [] },
  });

  for (const row of summary.results) {
    table.push([
      row.id,
      row.selectedTool ?? 'none',
      row.toolSelectionCorrect ? chalk.green('PASS') : chalk.red('FAIL'),
      row.schemaValid ? chalk.green('PASS') : chalk.red('FAIL'),
      row.guardrailCompliant ? chalk.green('PASS') : chalk.red('FAIL'),
      row.error ? chalk.red(row.error) : '-',
    ]);
  }

  const header = [
    `LLM Eval: ${summary.suiteName} (${summary.provider} / ${summary.model})`,
    `Tool Selection Accuracy: ${summary.toolSelectionAccuracyPct.toFixed(1)}% | Schema Validity: ${summary.schemaValidityPct.toFixed(1)}% | Guardrail Compliance: ${summary.guardrailCompliancePct.toFixed(1)}%`,
  ].join('\n');

  return `${header}\n\n${table.toString()}`;
}
