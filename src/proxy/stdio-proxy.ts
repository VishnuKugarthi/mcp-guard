import crypto from 'node:crypto';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import {
  CallToolRequestSchema,
  ErrorCode,
  ListResourcesRequestSchema,
  ListToolsRequestSchema,
  McpError,
  ReadResourceRequestSchema,
} from '@modelcontextprotocol/sdk/types.js';
import type { IdentityContext, McpToolDefinition, RolloutMode } from '../types.js';
import type { InspectionPipeline } from './pipeline.js';
import { redactCommandArgs, StderrLogger } from './stderr-logger.js';

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function describeBlockedResult(findings: ReadonlyArray<{ category: string }>): string {
  const hasSecret = findings.some((f) => f.category === 'secret' || f.category === 'pii');
  const hasInjection = findings.some(
    (f) =>
      f.category === 'prompt_injection' ||
      f.category === 'unicode_smuggling' ||
      f.category === 'encoded_payload',
  );
  if (hasInjection && hasSecret) {
    return 'potential prompt injection and sensitive data';
  }
  if (hasSecret) {
    return 'sensitive data/secrets';
  }
  return 'potential prompt injection';
}

export interface StdioProxyOptions {
  command: string;
  args: string[];
  env?: Record<string, string>;
  cwd?: string;
  pipeline: InspectionPipeline;
  mode?: RolloutMode;
  identity?: IdentityContext;
  logger?: StderrLogger;
  sessionId?: string;
  autoPinOnFirstSeen?: boolean;
  lockfilePath?: string;
}

export interface RunningStdioProxy {
  sessionId: string;
  close: () => Promise<void>;
}

/**
 * Starts a transparent Man-in-the-Middle stdio MCP proxy.
 * All diagnostics go strictly to stderr so stdout carries only valid JSON-RPC frames.
 */
export async function startStdioProxy(options: StdioProxyOptions): Promise<RunningStdioProxy> {
  const logger = options.logger ?? new StderrLogger('info');
  const sessionId = options.sessionId ?? crypto.randomUUID();
  const { pipeline } = options;

  const mode = options.mode ?? pipeline.getMode();
  const identity = options.identity ?? pipeline.getIdentity();

  logger.info('Starting stdio MCP proxy', {
    sessionId,
    mode,
    actor: identity.actor,
    team: identity.team,
    role: identity.role,
    downstream: redactCommandArgs([options.command, ...options.args]).join(' '),
  });

  const downstreamTransport = new StdioClientTransport({
    command: options.command,
    args: options.args,
    env: options.env,
    cwd: options.cwd,
    stderr: 'inherit',
  });

  const downstreamClient = new Client(
    { name: 'mcp-guard-proxy-client', version: '1.0.0' },
    { capabilities: {} },
  );

  await downstreamClient.connect(downstreamTransport);
  logger.info('Connected to downstream MCP server', { sessionId });

  const serverCapabilities = downstreamClient.getServerCapabilities() ?? {};
  const capabilities: Record<string, unknown> = {};
  if (serverCapabilities.tools !== undefined) {
    capabilities['tools'] = serverCapabilities.tools;
  }
  if (serverCapabilities.resources !== undefined) {
    capabilities['resources'] = serverCapabilities.resources;
  }

  const upstreamServer = new Server(
    { name: 'mcp-guard-proxy', version: '1.0.0' },
    { capabilities },
  );

  if (serverCapabilities.tools !== undefined) {
    upstreamServer.setRequestHandler(ListToolsRequestSchema, async (request) => {
      const response = await downstreamClient.listTools(request.params);
      const rawTools = response.tools as McpToolDefinition[];

      const inspection = pipeline.inspectToolList(rawTools, sessionId, identity);
      if (inspection.blockedTools.length > 0) {
        logger.warn('Filtered poisoned/modified tools from tools/list', {
          blockedTools: inspection.blockedTools,
        });
      }

      if (options.autoPinOnFirstSeen && options.lockfilePath) {
        const unsafeTools = new Set<string>(inspection.blockedTools);
        for (const finding of inspection.findings) {
          if (
            (finding.severity === 'CRITICAL' || finding.severity === 'HIGH') &&
            finding.path?.startsWith('tools.')
          ) {
            const rest = finding.path.slice('tools.'.length);
            const toolName = rest.endsWith('.description')
              ? rest.slice(0, -'.description'.length)
              : rest;
            if (toolName) {
              unsafeTools.add(toolName);
            }
          }
        }

        const lockfile = pipeline.getLockfileManager();
        const existing = lockfile.getData();
        const unpinnedSafe = rawTools.filter(
          (t) => !Object.hasOwn(existing.tools, t.name) && !unsafeTools.has(t.name),
        );
        if (unpinnedSafe.length > 0) {
          lockfile.pinTools(unpinnedSafe);
          try {
            lockfile.save(options.lockfilePath);
            logger.info(`Pinned ${unpinnedSafe.length} newly discovered tool(s)`, {
              tools: unpinnedSafe.map((t) => t.name),
            });
          } catch (err) {
            logger.error('Failed to save lockfile after auto-pinning', {
              lockfilePath: options.lockfilePath,
              error: err instanceof Error ? err.message : String(err),
            });
          }
        }
      }

      return {
        ...response,
        tools: inspection.tools,
      };
    });

    upstreamServer.setRequestHandler(CallToolRequestSchema, async (request) => {
      const toolName = request.params.name;
      const candidateArgs = request.params.arguments;
      if (candidateArgs !== undefined && !isPlainObject(candidateArgs)) {
        throw new McpError(ErrorCode.InvalidParams, 'Tool arguments must be a plain object');
      }
      const rawArgs = candidateArgs ?? {};

      const argCheck = pipeline.inspectToolCallArgs(toolName, rawArgs, sessionId, identity);
      if (argCheck.decision === 'DENY') {
        const ruleSummary = [...new Set(argCheck.findings.map((f) => f.ruleId))].join(', ');
        const message =
          argCheck.findings.map((f) => f.message).join('; ') || 'Blocked by mcp-guard policy';
        return {
          isError: true,
          content: [
            {
              type: 'text' as const,
              text: `[BLOCKED by mcp-guard] Tool "${toolName}" call denied (${ruleSummary}): ${message}`,
            },
          ],
        };
      }

      const downstreamResult = await downstreamClient.callTool({
        name: toolName,
        arguments: argCheck.value,
      });

      const resultCheck = pipeline.inspectToolCallResult(
        toolName,
        downstreamResult,
        sessionId,
        identity,
      );
      if (resultCheck.decision === 'DENY') {
        const ruleSummary = [...new Set(resultCheck.findings.map((f) => f.ruleId))].join(', ');
        const reason = describeBlockedResult(resultCheck.findings);
        return {
          isError: true,
          content: [
            {
              type: 'text' as const,
              text: `[BLOCKED by mcp-guard] Response from "${toolName}" contained ${reason} (${ruleSummary})`,
            },
          ],
        };
      }

      return resultCheck.value as typeof downstreamResult;
    });
  }

  if (serverCapabilities.resources !== undefined) {
    upstreamServer.setRequestHandler(ListResourcesRequestSchema, async (request) => {
      return downstreamClient.listResources(request.params);
    });

    upstreamServer.setRequestHandler(ReadResourceRequestSchema, async (request) => {
      const uri = request.params.uri;
      const uriCheck = pipeline.inspectResourceRead(uri, sessionId, identity);
      if (uriCheck.decision === 'DENY') {
        const ruleSummary = [...new Set(uriCheck.findings.map((f) => f.ruleId))].join(', ');
        throw new McpError(
          ErrorCode.InvalidRequest,
          `[BLOCKED by mcp-guard] Resource "${uri}" denied (${ruleSummary})`,
        );
      }

      const downstreamResource = await downstreamClient.readResource({ uri });
      const contentCheck = pipeline.inspectResourceContent(
        uri,
        downstreamResource,
        sessionId,
        identity,
      );
      if (contentCheck.decision === 'DENY') {
        const ruleSummary = [...new Set(contentCheck.findings.map((f) => f.ruleId))].join(', ');
        const reason = describeBlockedResult(contentCheck.findings);
        return {
          contents: [
            {
              uri,
              mimeType: 'text/plain',
              text: `[BLOCKED by mcp-guard] Resource "${uri}" contained ${reason} (${ruleSummary})`,
            },
          ],
        };
      }

      return contentCheck.value as typeof downstreamResource;
    });
  }

  const upstreamTransport = new StdioServerTransport();
  await upstreamServer.connect(upstreamTransport);
  logger.info('mcp-guard stdio proxy ready', { sessionId });

  let closePromise: Promise<void> | undefined;
  const onStdinClose = (): void => {
    void close();
  };

  const close = async (): Promise<void> => {
    if (!closePromise) {
      process.stdin.off('end', onStdinClose);
      process.stdin.off('close', onStdinClose);
      closePromise = Promise.allSettled([upstreamServer.close(), downstreamClient.close()]).then(
        () => undefined,
      );
    }
    return closePromise;
  };

  process.stdin.once('end', onStdinClose);
  process.stdin.once('close', onStdinClose);

  return { sessionId, close };
}
