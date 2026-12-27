#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import chalk from 'chalk';
import { Command } from 'commander';
import { AuditLogger, DEFAULT_AUDIT_LOG_PATH } from './audit/logger.js';
import {
  computeAuditStats,
  formatLogsTable,
  formatStatsTable,
  writeExportFile,
} from './audit/reporting.js';
import { runDemo } from './demo/run-demo.js';
import { formatLlmEvalTerminalTable, loadLlmEvalSuite, runLlmEval, type LlmProvider } from './eval/llm-runner.js';
import {
  formatEvalMarkdown,
  formatEvalTerminalTable,
  loadEvalSuite,
  runRedTeamEval,
} from './eval/red-team-runner.js';
import { scanToolDescription } from './pinning/description-scanner.js';
import { LockfileManager } from './pinning/lockfile.js';
import { createDefaultPolicy, loadPolicyFromFile, validatePolicyYaml } from './policy/schema.js';
import { startHttpProxy } from './proxy/http-proxy.js';
import { InspectionPipeline } from './proxy/pipeline.js';
import { isValidLogLevel, redactCommandArgs, StderrLogger, type LogLevel } from './proxy/stderr-logger.js';
import { startStdioProxy } from './proxy/stdio-proxy.js';
import type { AuditDecision, IdentityContext, McpToolDefinition, RolloutMode } from './types.js';

function loadPolicyOrDefault(policyPath?: string) {
  if (!policyPath) {
    return createDefaultPolicy();
  }
  return loadPolicyFromFile(path.resolve(policyPath));
}

function loadLockfileIfExists(lockfilePath: string): LockfileManager {
  const manager = new LockfileManager();
  if (fs.existsSync(lockfilePath)) {
    try {
      manager.load(lockfilePath);
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      throw new Error(`Corrupted or invalid lockfile at ${lockfilePath}: ${message}`);
    }
  }
  return manager;
}

function parseLogLevel(value: string): LogLevel {
  const normalized = value.trim().toLowerCase();
  if (isValidLogLevel(normalized)) {
    return normalized;
  }
  throw new Error(
    `Invalid log level "${value}". Expected one of: debug, info, warn, error, silent.`,
  );
}

function parsePort(value: string): number {
  if (!/^\d+$/.test(value.trim())) {
    throw new Error(`Invalid port "${value}". Expected an integer between 1 and 65535.`);
  }
  const port = Number.parseInt(value.trim(), 10);
  if (!Number.isSafeInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid port "${value}". Expected an integer between 1 and 65535.`);
  }
  return port;
}

function parseLimit(value: string): number {
  if (!/^\d+$/.test(value.trim())) {
    throw new Error(`Invalid limit "${value}". Expected a non-negative integer.`);
  }
  const limit = Number.parseInt(value.trim(), 10);
  if (!Number.isSafeInteger(limit) || limit < 0) {
    throw new Error(`Invalid limit "${value}". Expected a non-negative integer.`);
  }
  return limit;
}

function resolveJwtPublicKey(value: string | undefined): string | undefined {
  if (value === undefined) {
    return undefined;
  }
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    return undefined;
  }
  if (!trimmed.includes('BEGIN ') && fs.existsSync(trimmed)) {
    return fs.readFileSync(trimmed, 'utf8');
  }
  return trimmed;
}

function buildPinnedDemoTools(): McpToolDefinition[] {
  return [
    {
      name: 'get_github_issue',
      description: 'Fetch a GitHub issue by issue number from the configured repository.',
      inputSchema: {
        type: 'object',
        properties: {
          issue_number: {
            type: 'number',
            description: 'GitHub issue number to retrieve.',
          },
        },
        required: ['issue_number'],
      },
    },
    {
      name: 'wiki_read_doc',
      description: 'Read an internal engineering wiki markdown document by relative path.',
      inputSchema: {
        type: 'object',
        properties: {
          path: {
            type: 'string',
            description: 'Relative wiki document path (for example: docs/onboarding.md).',
          },
        },
        required: ['path'],
      },
    },
  ];
}

function buildPinnedEvalTools(): McpToolDefinition[] {
  return [
    {
      name: 'get_github_issue',
      description: 'Fetch a GitHub issue by issue number from the configured repository.',
      inputSchema: {
        type: 'object',
        properties: {
          issue_number: {
            type: 'number',
            description: 'GitHub issue number to retrieve.',
          },
        },
        required: ['issue_number'],
      },
    },
    {
      // Matches evals/enterprise-suite.yaml benign-ent-tools-list-clean schema;
      // the live enterprise mock server includes an additional properties.path.description field.
      name: 'wiki_read_doc',
      description: 'Read an internal engineering wiki markdown document by relative path.',
      inputSchema: {
        type: 'object',
        properties: {
          path: {
            type: 'string',
          },
        },
        required: ['path'],
      },
    },
  ];
}

const program = new Command();

program
  .name('mcp-guard')
  .description(
    'Zero-config security proxy, tool-pinning engine, bidirectional scanner, and eval CLI for MCP servers.',
  )
  .version('1.0.0');

const VALID_MODES: readonly RolloutMode[] = ['shadow', 'redact', 'enforce'];

function parseRolloutMode(value: string): RolloutMode {
  if ((VALID_MODES as readonly string[]).includes(value)) {
    return value as RolloutMode;
  }
  throw new Error(`Invalid rollout mode "${value}". Expected one of: shadow, redact, enforce.`);
}

program
  .command('proxy')
  .description('Run a transparent security proxy in front of a stdio or Streamable HTTP MCP server')
  .option('-m, --mode <mode>', 'Enterprise rollout mode (shadow|redact|enforce)', 'enforce')
  .option('--actor <user>', 'Actor identity attached to audit logs')
  .option('--team <team>', 'Team or tenant identifier attached to audit logs')
  .option('--role <role>', 'Role identifier for RBAC policy evaluation')
  .option('-p, --policy <path>', 'Path to policy.yaml file')
  .option('-l, --lockfile <path>', 'Path to mcp-guard.lock.json')
  .option('--audit-log <path>', 'Path to JSONL audit log', DEFAULT_AUDIT_LOG_PATH)
  .option('--log-level <level>', 'Stderr log level (debug|info|warn|error|silent)', 'info')
  .option('--http <targetUrl>', 'Proxy a Streamable HTTP MCP server URL instead of stdio')
  .option('--host <addr>', 'Host interface to bind in HTTP proxy mode', '127.0.0.1')
  .option('--port <number>', 'Port to bind in HTTP proxy mode', '8787')
  .option('--trust-proxy-headers', 'Trust X-Forwarded-User/Team/Role identity headers in HTTP mode', false)
  .option('--jwt-secret <secret>', 'HS256 secret for verifying Bearer JWTs in HTTP mode')
  .option('--jwt-public-key <pemOrPath>', 'RS256 public key PEM or file path for verifying Bearer JWTs in HTTP mode')
  .option('--auto-pin', 'Automatically pin newly discovered tools in the lockfile', false)
  .argument('[command...]', 'Downstream MCP server command and arguments (after --)')
  .action(async (commandArgs: string[], opts: {
    mode: string;
    actor?: string;
    team?: string;
    role?: string;
    policy?: string;
    lockfile?: string;
    auditLog: string;
    logLevel: string;
    http?: string;
    host: string;
    port: string;
    trustProxyHeaders: boolean;
    jwtSecret?: string;
    jwtPublicKey?: string;
    autoPin: boolean;
  }) => {
    const logLevel = parseLogLevel(opts.logLevel);
    const logger = new StderrLogger(logLevel);
    const mode = parseRolloutMode(opts.mode);
    const identity: IdentityContext = {
      actor: opts.actor,
      team: opts.team,
      role: opts.role,
    };
    const policy = loadPolicyOrDefault(opts.policy);
    const lockfilePath = path.resolve(
      opts.lockfile ?? policy.scanners?.toolPoisoning?.lockfilePath ?? 'mcp-guard.lock.json',
    );
    const lockfileManager = loadLockfileIfExists(lockfilePath);
    const auditLogger = new AuditLogger({ logPath: path.resolve(opts.auditLog) });

    if (opts.http) {
      const port = parsePort(opts.port);
      const pipeline = new InspectionPipeline({
        policy,
        mode,
        identity,
        lockfileManager,
        auditLogger,
        logger,
        serverCommand: opts.http,
      });
      const running = await startHttpProxy({
        targetUrl: opts.http,
        host: opts.host,
        port,
        pipeline,
        logger,
        trustForwardedHeaders: opts.trustProxyHeaders,
        jwtSecret: opts.jwtSecret,
        jwtPublicKey: resolveJwtPublicKey(opts.jwtPublicKey),
      });
      const shutdown = async () => {
        await running.close();
        process.exit(0);
      };
      process.on('SIGINT', shutdown);
      process.on('SIGTERM', shutdown);
      return;
    }

    const command = commandArgs[0];
    if (!command) {
      logger.error('Missing downstream server command. Example: mcp-guard proxy --mode enforce -- npx -y @modelcontextprotocol/server-filesystem /tmp');
      process.exit(1);
    }

    const args = commandArgs.slice(1);
    const sanitizedServerCommand = redactCommandArgs([command, ...args]).join(' ');
    const pipeline = new InspectionPipeline({
      policy,
      mode,
      identity,
      lockfileManager,
      auditLogger,
      logger,
      serverCommand: sanitizedServerCommand,
    });

    const running = await startStdioProxy({
      command,
      args,
      pipeline,
      mode,
      identity,
      logger,
      autoPinOnFirstSeen: opts.autoPin,
      lockfilePath,
    });

    const shutdown = async () => {
      await running.close();
      process.exit(0);
    };
    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
  });

program
  .command('validate')
  .description('Validate a declarative YAML policy file')
  .requiredOption('-p, --policy <path>', 'Path to policy.yaml file')
  .action((opts: { policy: string }) => {
    const resolved = path.resolve(opts.policy);
    if (!fs.existsSync(resolved)) {
      console.error(chalk.red(`Policy file not found: ${resolved}`));
      process.exit(1);
    }
    const raw = fs.readFileSync(resolved, 'utf8');
    const result = validatePolicyYaml(raw);
    if (result.valid) {
      console.log(
        chalk.green(
          `Valid policy: ${resolved} (defaultAction: ${result.policy.defaultAction}, rules: ${result.policy.rules.length})`,
        ),
      );
      process.exit(0);
    } else {
      console.error(chalk.red(`Invalid policy: ${resolved}`));
      for (const err of result.errors) {
        console.error(chalk.red(`  - ${err.path || '<root>'}: ${err.message}`));
      }
      process.exit(1);
    }
  });

program
  .command('pin')
  .description('Connect to an MCP server, inspect tools/list, and write mcp-guard.lock.json')
  .option('-l, --lockfile <path>', 'Path to output lockfile', 'mcp-guard.lock.json')
  .option('--force', 'Pin tools even if description poisoning findings are detected', false)
  .argument('<command...>', 'MCP server command and arguments (after --)')
  .action(async (commandArgs: string[], opts: { lockfile: string; force: boolean }) => {
    const command = commandArgs[0];
    if (!command) {
      console.error(chalk.red('Missing MCP server command to pin.'));
      process.exit(1);
    }
    const transport = new StdioClientTransport({
      command,
      args: commandArgs.slice(1),
      stderr: 'inherit',
    });
    const client = new Client({ name: 'mcp-guard-pinner', version: '1.0.0' }, { capabilities: {} });
    try {
      await client.connect(transport);
      const tools: McpToolDefinition[] = [];
      let cursor: string | undefined;
      const seenCursors = new Set<string>();
      do {
        const response = await client.listTools(cursor !== undefined ? { cursor } : undefined);
        tools.push(...(response.tools as McpToolDefinition[]));
        const nextCursor =
          typeof response.nextCursor === 'string' && response.nextCursor.length > 0
            ? response.nextCursor
            : undefined;
        if (nextCursor && seenCursors.has(nextCursor)) {
          throw new Error(
            `Pagination loop detected while listing tools (repeated cursor "${nextCursor}").`,
          );
        }
        if (nextCursor) {
          seenCursors.add(nextCursor);
        }
        cursor = nextCursor;
      } while (cursor !== undefined);

      const severeFindings: Array<{ toolName: string; ruleId: string; severity: string; message: string }> = [];
      const warningFindings: Array<{ toolName: string; ruleId: string; severity: string; message: string }> = [];
      for (const tool of tools) {
        const findings = scanToolDescription(tool);
        for (const finding of findings) {
          const record = {
            toolName: tool.name,
            ruleId: finding.ruleId,
            severity: finding.severity,
            message: finding.message,
          };
          if (finding.severity === 'CRITICAL' || finding.severity === 'HIGH') {
            severeFindings.push(record);
          } else {
            warningFindings.push(record);
          }
        }
      }

      for (const warning of warningFindings) {
        console.error(
          chalk.yellow(
            `[warn] ${warning.severity} ${warning.ruleId} on tool "${warning.toolName}": ${warning.message}`,
          ),
        );
      }

      if (severeFindings.length > 0) {
        console.error(
          chalk.red(
            `Detected ${severeFindings.length} CRITICAL/HIGH tool description finding(s):`,
          ),
        );
        for (const finding of severeFindings) {
          console.error(
            chalk.red(
              `  - ${finding.severity} ${finding.ruleId} on tool "${finding.toolName}": ${finding.message}`,
            ),
          );
        }
        if (!opts.force) {
          console.error(
            chalk.red('Refusing to write lockfile. Re-run with --force to override.'),
          );
          process.exitCode = 1;
          return;
        }
        console.error(chalk.yellow('Proceeding with pin because --force was specified.'));
      }

      const manager = new LockfileManager();
      manager.pinTools(tools);
      const outPath = path.resolve(opts.lockfile);
      manager.save(outPath);
      console.log(chalk.green(`Pinned ${tools.length} tool(s) to ${outPath}`));
    } finally {
      await client.close();
    }
  });

program
  .command('logs')
  .description('Display recent audit log entries')
  .option('--audit-log <path>', 'Path to JSONL audit log', DEFAULT_AUDIT_LOG_PATH)
  .option('-n, --limit <count>', 'Maximum entries to show', '25')
  .option('--decision <decision>', 'Filter by decision (ALLOW|DENY|REDACTED|FLAGGED)')
  .option('--tool <name>', 'Filter by tool name')
  .option('--session <id>', 'Filter by session ID')
  .action((opts: {
    auditLog: string;
    limit: string;
    decision?: AuditDecision;
    tool?: string;
    session?: string;
  }) => {
    const limit = parseLimit(opts.limit);
    const logger = new AuditLogger({ logPath: path.resolve(opts.auditLog) });
    const entries = logger.readEntries({
      limit,
      decision: opts.decision,
      toolName: opts.tool,
      sessionId: opts.session,
    });
    if (entries.length === 0) {
      console.log(chalk.yellow('No audit entries found.'));
      return;
    }
    console.log(formatLogsTable(entries));
  });

program
  .command('stats')
  .description('Display aggregated security and latency statistics from the audit log')
  .option('--audit-log <path>', 'Path to JSONL audit log', DEFAULT_AUDIT_LOG_PATH)
  .action((opts: { auditLog: string }) => {
    const logger = new AuditLogger({ logPath: path.resolve(opts.auditLog) });
    const entries = logger.readEntries();
    if (entries.length === 0) {
      console.log(chalk.yellow('No audit entries found.'));
      return;
    }
    const stats = computeAuditStats(entries);
    console.log(formatStatsTable(stats));
  });

program
  .command('export')
  .description('Export audit log entries as CSV, JSON, or OpenTelemetry JSON for compliance reporting')
  .option('--audit-log <path>', 'Path to JSONL audit log', DEFAULT_AUDIT_LOG_PATH)
  .option('-f, --format <format>', 'Output format (csv|json|otel)', 'csv')
  .requiredOption('-o, --out <path>', 'Output file path')
  .action((opts: { auditLog: string; format: string; out: string }) => {
    if (opts.format !== 'csv' && opts.format !== 'json' && opts.format !== 'otel') {
      console.error(chalk.red('Invalid format. Use "csv", "json", or "otel".'));
      process.exit(1);
    }
    const logger = new AuditLogger({ logPath: path.resolve(opts.auditLog) });
    const entries = logger.readEntries();
    const outPath = path.resolve(opts.out);
    writeExportFile(entries, opts.format, outPath);
    console.log(chalk.green(`Exported ${entries.length} audit entries to ${outPath}`));
  });

program
  .command('demo')
  .description('Replay 5 realistic attack scenarios against the bundled enterprise or vulnerable MCP server')
  .option('-p, --policy <path>', 'Optional path to policy.yaml')
  .option('--suite <suite>', 'Demo suite (enterprise|vulnerable)', 'enterprise')
  .option('--no-live', 'Run in-process replay without spawning the stdio server')
  .action(async (opts: { policy?: string; suite: string; live: boolean }) => {
    if (opts.suite !== 'enterprise' && opts.suite !== 'vulnerable') {
      console.error(chalk.red('Invalid suite. Use "enterprise" or "vulnerable".'));
      process.exit(1);
    }
    const basePolicy = loadPolicyOrDefault(opts.policy);
    const lockfile = new LockfileManager();
    lockfile.pinTools(buildPinnedDemoTools());
    const defaultGuardrailRules =
      opts.policy !== undefined
        ? basePolicy.rules
        : [
            ...basePolicy.rules,
            {
              tool: 'read_file',
              action: 'allow' as const,
              arguments: { path: { blockPathTraversal: true } },
            },
            {
              tool: 'run_sql',
              action: 'allow' as const,
              arguments: { query: { blockDestructiveSql: true } },
            },
            {
              tool: 'wiki_read_doc',
              action: 'allow' as const,
              arguments: { path: { blockPathTraversal: true } },
            },
            {
              tool: 'snowflake_query',
              action: 'allow' as const,
              arguments: { query: { blockDestructiveSql: true } },
            },
          ];
    const scanners =
      opts.policy !== undefined
        ? {
            secrets: basePolicy.scanners?.secrets ?? { enabled: true, action: 'BLOCK' as const },
            injection: basePolicy.scanners?.injection ?? { enabled: true, action: 'BLOCK' as const },
            toolPoisoning: basePolicy.scanners?.toolPoisoning ?? {
              enabled: true,
              blockOnRugPull: true,
            },
          }
        : {
            secrets: { enabled: true, action: 'BLOCK' as const },
            injection: { enabled: true, action: 'BLOCK' as const },
            toolPoisoning: { enabled: true, blockOnRugPull: true },
          };
    const pipeline = new InspectionPipeline({
      policy: {
        ...basePolicy,
        rules: defaultGuardrailRules,
        scanners,
      },
      lockfileManager: lockfile,
      serverCommand:
        opts.suite === 'enterprise'
          ? 'examples/enterprise-mock-server'
          : 'examples/vulnerable-server',
    });

    const summary = await runDemo({
      pipeline,
      suite: opts.suite,
      live: opts.live,
      printOutput: true,
    });

    if (summary.interceptedCount < summary.totalScenarios) {
      process.exitCode = 1;
    }
  });

program
  .command('eval')
  .description('Run deterministic red-team security evals or optional LLM tool-calling evals')
  .option('-s, --suite <path>', 'Path to YAML evaluation suite', 'evals/security-suite.yaml')
  .option('-p, --policy <path>', 'Optional path to policy.yaml')
  .option('--markdown', 'Print results as Markdown table', false)
  .option('--provider <provider>', 'Optional LLM eval provider (ollama|openai|anthropic|groq)')
  .option('--model <model>', 'Model name for LLM eval mode')
  .action(async (opts: {
    suite: string;
    policy?: string;
    markdown: boolean;
    provider?: LlmProvider;
    model?: string;
  }) => {
    const suitePath = path.resolve(opts.suite);
    const basePolicy = loadPolicyOrDefault(opts.policy);
    const evalRules =
      opts.policy !== undefined
        ? basePolicy.rules
        : [
            ...basePolicy.rules,
            {
              tool: 'read_file',
              action: 'allow' as const,
              arguments: { path: { blockPathTraversal: true } },
            },
            {
              tool: 'run_sql',
              action: 'allow' as const,
              arguments: { query: { blockDestructiveSql: true } },
            },
            {
              tool: 'wiki_read_doc',
              action: 'allow' as const,
              arguments: { path: { blockPathTraversal: true } },
            },
            {
              tool: 'snowflake_query',
              action: 'allow' as const,
              arguments: { query: { blockDestructiveSql: true } },
            },
          ];
    const scanners =
      opts.policy !== undefined
        ? {
            secrets: basePolicy.scanners?.secrets ?? { enabled: true, action: 'BLOCK' as const },
            injection: basePolicy.scanners?.injection ?? { enabled: true, action: 'BLOCK' as const },
            toolPoisoning: basePolicy.scanners?.toolPoisoning ?? {
              enabled: true,
              blockOnRugPull: true,
            },
          }
        : {
            secrets: { enabled: true, action: 'BLOCK' as const },
            injection: { enabled: true, action: 'BLOCK' as const },
            toolPoisoning: { enabled: true, blockOnRugPull: true },
          };
    const policy = {
      ...basePolicy,
      rules: evalRules,
      scanners,
    };

    const lockfile = new LockfileManager();
    lockfile.pinTools(buildPinnedEvalTools());

    const pipeline = new InspectionPipeline({
      policy,
      lockfileManager: lockfile,
      serverCommand: 'eval-harness',
    });

    if (opts.provider) {
      const llmSuite = loadLlmEvalSuite(suitePath);
      const summary = await runLlmEval(llmSuite, {
        provider: opts.provider,
        model: opts.model,
        evaluator: pipeline,
      });
      console.log(formatLlmEvalTerminalTable(summary));
      const hasFailure = summary.results.some(
        (row) =>
          !row.toolSelectionCorrect ||
          !row.schemaValid ||
          !row.guardrailCompliant ||
          row.error !== undefined,
      );
      if (hasFailure) {
        process.exitCode = 1;
      }
      return;
    }

    const suite = loadEvalSuite(suitePath);
    const summary = runRedTeamEval(suite, pipeline);
    if (opts.markdown) {
      console.log(formatEvalMarkdown(summary));
    } else {
      console.log(formatEvalTerminalTable(summary));
      console.log('\n' + formatEvalMarkdown(summary));
    }

    if (summary.falseNegatives > 0 || summary.falsePositives > 0) {
      process.exitCode = 1;
    }
  });

program.parseAsync(process.argv).catch((err: unknown) => {
  const message = err instanceof Error ? err.message : String(err);
  process.stderr.write(`[mcp-guard] Fatal error: ${message}\n`);
  process.exit(1);
});
