import http from 'node:http';
import crypto from 'node:crypto';
import type { IdentityContext, McpToolDefinition, ScannerFinding } from '../types.js';
import type { InspectionPipeline } from './pipeline.js';
import { StderrLogger } from './stderr-logger.js';

const DEFAULT_MAX_BODY_BYTES = 10 * 1024 * 1024;
const DEFAULT_UPSTREAM_TIMEOUT_MS = 30_000;

export interface ExtractIdentityOptions {
  trustForwardedHeaders?: boolean;
  jwtSecret?: string;
  jwtPublicKey?: string;
  allowUnverifiedJwt?: boolean;
}

export interface ExtractedIdentity extends IdentityContext {
  roles?: string[];
}

export interface HttpProxyOptions {
  targetUrl: string;
  port?: number;
  host?: string;
  pipeline: InspectionPipeline;
  logger?: StderrLogger;
  sessionId?: string;
  headers?: Record<string, string>;
  trustForwardedHeaders?: boolean;
  jwtSecret?: string;
  jwtPublicKey?: string;
  allowUnverifiedJwt?: boolean;
  maxBodyBytes?: number;
  upstreamTimeoutMs?: number;
}

export interface RunningHttpProxy {
  url: string;
  port: number;
  close: () => Promise<void>;
}

interface JsonRpcMessage {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: unknown;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

class PayloadTooLargeError extends Error {
  constructor(maxBytes: number) {
    super(`Payload exceeds maximum allowed size of ${maxBytes} bytes`);
    this.name = 'PayloadTooLargeError';
  }
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function readBody(req: http.IncomingMessage, maxBytes: number): Promise<string> {
  return new Promise((resolve, reject) => {
    const contentLengthHeader = req.headers['content-length'];
    if (typeof contentLengthHeader === 'string') {
      const declared = Number.parseInt(contentLengthHeader, 10);
      if (Number.isFinite(declared) && declared > maxBytes) {
        reject(new PayloadTooLargeError(maxBytes));
        return;
      }
    }

    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let settled = false;

    const fail = (err: Error) => {
      if (settled) {
        return;
      }
      settled = true;
      reject(err);
    };

    req.on('data', (chunk: Buffer) => {
      if (settled) {
        return;
      }
      totalBytes += chunk.length;
      if (totalBytes > maxBytes) {
        fail(new PayloadTooLargeError(maxBytes));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (!settled) {
        settled = true;
        resolve(Buffer.concat(chunks).toString('utf8'));
      }
    });
    req.on('error', fail);
  });
}

async function readStreamWithLimit(
  response: Response,
  maxBytes: number,
): Promise<string> {
  if (!response.body) {
    return '';
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel();
        throw new PayloadTooLargeError(maxBytes);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks).toString('utf8');
}

function sendJson(
  res: http.ServerResponse,
  statusCode: number,
  body: unknown,
  extraHeaders?: Record<string, string>,
): void {
  const payload = JSON.stringify(body);
  res.writeHead(statusCode, {
    ...(extraHeaders ?? {}),
    'content-type': 'application/json',
    'content-length': Buffer.byteLength(payload),
  });
  res.end(payload);
}

function getHeaderString(value: string | string[] | undefined): string | undefined {
  if (typeof value === 'string') {
    const trimmed = value.trim();
    return trimmed.length > 0 ? trimmed : undefined;
  }
  if (Array.isArray(value) && value.length > 0) {
    const first = value[0];
    if (typeof first === 'string') {
      const trimmed = first.trim();
      return trimmed.length > 0 ? trimmed : undefined;
    }
  }
  return undefined;
}

function getNonEmptyString(value: unknown): string | undefined {
  if (typeof value !== 'string') {
    return undefined;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function getStringArray(value: unknown): string[] {
  if (!Array.isArray(value)) {
    return [];
  }
  const out: string[] = [];
  for (const item of value) {
    const str = getNonEmptyString(item);
    if (str !== undefined) {
      out.push(str);
    }
  }
  return out;
}

function getFirstNonEmptyString(value: unknown): string | undefined {
  const items = getStringArray(value);
  return items[0];
}

function decodeJwtPayload(
  authHeader: string | undefined,
  options: ExtractIdentityOptions = {},
): Record<string, unknown> {
  if (!authHeader) {
    return {};
  }
  const match = /^Bearer\s+(.+)$/i.exec(authHeader.trim());
  const token = match?.[1]?.trim();
  if (!token) {
    return {};
  }
  const parts = token.split('.');
  if (parts.length !== 3) {
    return {};
  }
  const [headerSegment, payloadSegment, signatureSegment] = parts;
  if (!headerSegment || !payloadSegment || !signatureSegment) {
    return {};
  }

  let header: Record<string, unknown>;
  try {
    const decodedHeader: unknown = JSON.parse(
      Buffer.from(headerSegment, 'base64url').toString('utf8'),
    );
    if (!isPlainObject(decodedHeader)) {
      return {};
    }
    header = decodedHeader;
  } catch {
    return {};
  }

  const alg = header['alg'];
  if (typeof alg !== 'string' || alg.toLowerCase() === 'none') {
    return {};
  }

  const hasVerificationKey = Boolean(options.jwtSecret || options.jwtPublicKey);
  const signingInput = `${headerSegment}.${payloadSegment}`;

  if (alg === 'HS256' && options.jwtSecret) {
    const expected = crypto
      .createHmac('sha256', options.jwtSecret)
      .update(signingInput, 'utf8')
      .digest();
    const provided = Buffer.from(signatureSegment, 'base64url');
    if (expected.length !== provided.length || !crypto.timingSafeEqual(expected, provided)) {
      return {};
    }
  } else if (alg === 'RS256' && options.jwtPublicKey) {
    try {
      const provided = Buffer.from(signatureSegment, 'base64url');
      const ok = crypto.verify(
        'RSA-SHA256',
        Buffer.from(signingInput, 'utf8'),
        options.jwtPublicKey,
        provided,
      );
      if (!ok) {
        return {};
      }
    } catch {
      return {};
    }
  } else if (hasVerificationKey) {
    // Reject algorithm mismatch / unsupported alg when a verification key is configured
    return {};
  } else if (!options.allowUnverifiedJwt) {
    return {};
  }

  try {
    const decoded = Buffer.from(payloadSegment, 'base64url').toString('utf8');
    const parsed: unknown = JSON.parse(decoded);
    if (!isPlainObject(parsed)) {
      return {};
    }

    const nowSec = Math.floor(Date.now() / 1000);
    if ('exp' in parsed && parsed['exp'] !== undefined) {
      const exp = parsed['exp'];
      if (typeof exp !== 'number' || !Number.isFinite(exp) || exp <= nowSec) {
        return {};
      }
    }
    if ('nbf' in parsed && parsed['nbf'] !== undefined) {
      const nbf = parsed['nbf'];
      if (typeof nbf !== 'number' || !Number.isFinite(nbf) || nbf > nowSec) {
        return {};
      }
    }

    return parsed;
  } catch {
    return {};
  }
}

/**
 * Extracts caller identity metadata from optional trusted forwarding headers
 * and verified (or explicitly allowed unverified) Bearer JWT claims.
 * Raw tokens are never stored or logged.
 */
export function extractIdentityFromHeaders(
  headers: http.IncomingHttpHeaders,
  options: ExtractIdentityOptions = {},
): ExtractedIdentity {
  const trustForwarded = options.trustForwardedHeaders ?? false;
  const jwtClaims = decodeJwtPayload(getHeaderString(headers['authorization']), options);

  const actor =
    (trustForwarded ? getHeaderString(headers['x-forwarded-user']) : undefined) ??
    getNonEmptyString(jwtClaims['sub']) ??
    getNonEmptyString(jwtClaims['email']);

  const team =
    (trustForwarded ? getHeaderString(headers['x-forwarded-team']) : undefined) ??
    getNonEmptyString(jwtClaims['team']) ??
    getNonEmptyString(jwtClaims['org']) ??
    getFirstNonEmptyString(jwtClaims['groups']);

  const forwardedRole = trustForwarded
    ? getHeaderString(headers['x-forwarded-role'])
    : undefined;
  const jwtRole = getNonEmptyString(jwtClaims['role']);
  const jwtRoles = getStringArray(jwtClaims['roles']);
  const allRoles = [
    ...new Set([
      ...(forwardedRole !== undefined ? [forwardedRole] : []),
      ...(jwtRole !== undefined ? [jwtRole] : []),
      ...jwtRoles,
    ]),
  ];

  const identity: ExtractedIdentity = {};
  if (actor !== undefined) {
    identity.actor = actor;
  }
  if (team !== undefined) {
    identity.team = team;
  }
  if (allRoles.length > 0) {
    identity.role = allRoles[0];
    identity.roles = allRoles;
  }
  return identity;
}

function describeBlockedResult(findings: readonly ScannerFinding[]): string {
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

function toValidToolDefinitions(rawTools: unknown[]): McpToolDefinition[] {
  const tools: McpToolDefinition[] = [];
  for (const item of rawTools) {
    if (isPlainObject(item) && typeof item['name'] === 'string' && isPlainObject(item['inputSchema'])) {
      tools.push(item as McpToolDefinition);
    }
  }
  return tools;
}

function inspectOutboundMessage(
  message: JsonRpcMessage,
  pipeline: InspectionPipeline,
  sessionId: string,
  identity: IdentityContext,
):
  | { action: 'forward'; message: JsonRpcMessage }
  | { action: 'respond'; response: JsonRpcMessage } {
  if (message.method === 'tools/call') {
    if (!isPlainObject(message.params)) {
      return {
        action: 'respond',
        response: {
          jsonrpc: '2.0',
          id: message.id ?? null,
          error: { code: -32600, message: 'Invalid Request: tools/call requires an object params' },
        },
      };
    }
    const toolName = message.params['name'];
    if (typeof toolName !== 'string' || toolName.length === 0) {
      return {
        action: 'respond',
        response: {
          jsonrpc: '2.0',
          id: message.id ?? null,
          error: { code: -32600, message: 'Invalid Request: tools/call requires a non-empty string name' },
        },
      };
    }
    const rawArgsCandidate = message.params['arguments'];
    if (rawArgsCandidate !== undefined && !isPlainObject(rawArgsCandidate)) {
      return {
        action: 'respond',
        response: {
          jsonrpc: '2.0',
          id: message.id ?? null,
          error: { code: -32600, message: 'Invalid Request: tool arguments must be a plain object' },
        },
      };
    }
    const rawArgs = rawArgsCandidate ?? {};
    const argCheck = pipeline.inspectToolCallArgs(toolName, rawArgs, sessionId, identity);

    if (argCheck.decision === 'DENY') {
      const rules = [...new Set(argCheck.findings.map((f) => f.ruleId))].join(', ');
      return {
        action: 'respond',
        response: {
          jsonrpc: '2.0',
          id: message.id ?? null,
          result: {
            isError: true,
            content: [
              {
                type: 'text',
                text: `[BLOCKED by mcp-guard] Tool "${toolName}" call denied (${rules})`,
              },
            ],
          },
        },
      };
    }

    if (argCheck.modified) {
      return {
        action: 'forward',
        message: {
          ...message,
          params: {
            ...message.params,
            arguments: argCheck.value,
          },
        },
      };
    }
    return { action: 'forward', message };
  }

  if (message.method === 'resources/read') {
    if (!isPlainObject(message.params) || typeof message.params['uri'] !== 'string' || message.params['uri'].length === 0) {
      return {
        action: 'respond',
        response: {
          jsonrpc: '2.0',
          id: message.id ?? null,
          error: { code: -32600, message: 'Invalid Request: resources/read requires a non-empty string uri' },
        },
      };
    }
    const uri = message.params['uri'];
    const uriCheck = pipeline.inspectResourceRead(uri, sessionId, identity);
    if (uriCheck.decision === 'DENY') {
      const rules = [...new Set(uriCheck.findings.map((f) => f.ruleId))].join(', ');
      return {
        action: 'respond',
        response: {
          jsonrpc: '2.0',
          id: message.id ?? null,
          error: {
            code: -32001,
            message: `[BLOCKED by mcp-guard] Resource "${uri}" denied (${rules})`,
          },
        },
      };
    }
  }

  return { action: 'forward', message };
}

function inspectInboundMessage(
  responseJson: JsonRpcMessage,
  requestMessage: JsonRpcMessage | undefined,
  pipeline: InspectionPipeline,
  sessionId: string,
  identity: IdentityContext,
): JsonRpcMessage {
  if (!requestMessage || !isPlainObject(responseJson.result)) {
    return responseJson;
  }

  if (requestMessage.method === 'tools/list') {
    const rawTools = responseJson.result['tools'];
    if (Array.isArray(rawTools)) {
      const tools = toValidToolDefinitions(rawTools);
      const inspection = pipeline.inspectToolList(tools, sessionId, identity);
      return {
        ...responseJson,
        result: {
          ...responseJson.result,
          tools: inspection.tools,
        },
      };
    }
    return responseJson;
  }

  if (requestMessage.method === 'tools/call' && isPlainObject(requestMessage.params)) {
    const toolName =
      typeof requestMessage.params['name'] === 'string' ? requestMessage.params['name'] : '';
    const resultCheck = pipeline.inspectToolCallResult(
      toolName,
      responseJson.result,
      sessionId,
      identity,
    );
    if (resultCheck.decision === 'DENY') {
      const rules = [...new Set(resultCheck.findings.map((f) => f.ruleId))].join(', ');
      const reason = describeBlockedResult(resultCheck.findings);
      return {
        ...responseJson,
        result: {
          isError: true,
          content: [
            {
              type: 'text',
              text: `[BLOCKED by mcp-guard] Response from "${toolName}" contained ${reason} (${rules})`,
            },
          ],
        },
      };
    }
    return {
      ...responseJson,
      result: resultCheck.value,
    };
  }

  if (requestMessage.method === 'resources/read' && isPlainObject(requestMessage.params)) {
    const uri =
      typeof requestMessage.params['uri'] === 'string' ? requestMessage.params['uri'] : '';
    const contentCheck = pipeline.inspectResourceContent(
      uri,
      responseJson.result,
      sessionId,
      identity,
    );
    if (contentCheck.decision === 'DENY') {
      const rules = [...new Set(contentCheck.findings.map((f) => f.ruleId))].join(', ');
      const reason = describeBlockedResult(contentCheck.findings);
      return {
        ...responseJson,
        result: {
          contents: [
            {
              uri,
              mimeType: 'text/plain',
              text: `[BLOCKED by mcp-guard] Resource "${uri}" contained ${reason} (${rules})`,
            },
          ],
        },
      };
    }
    return {
      ...responseJson,
      result: contentCheck.value,
    };
  }

  return responseJson;
}

function inspectInboundPayload(
  payload: unknown,
  requestById: Map<string | number, JsonRpcMessage>,
  fallbackRequest: JsonRpcMessage | undefined,
  pipeline: InspectionPipeline,
  sessionId: string,
  identity: IdentityContext,
): unknown {
  if (Array.isArray(payload)) {
    return payload.map((item) => {
      if (!isPlainObject(item)) {
        return item;
      }
      const msg = item as JsonRpcMessage;
      const reqMatch =
        msg.id !== undefined && msg.id !== null ? requestById.get(msg.id) : undefined;
      return inspectInboundMessage(msg, reqMatch, pipeline, sessionId, identity);
    });
  }
  if (isPlainObject(payload)) {
    const msg = payload as JsonRpcMessage;
    const reqMatch =
      msg.id !== undefined && msg.id !== null
        ? (requestById.get(msg.id) ?? fallbackRequest)
        : fallbackRequest;
    return inspectInboundMessage(msg, reqMatch, pipeline, sessionId, identity);
  }
  return payload;
}

function inspectSseStream(
  rawSse: string,
  requestById: Map<string | number, JsonRpcMessage>,
  fallbackRequest: JsonRpcMessage | undefined,
  pipeline: InspectionPipeline,
  sessionId: string,
  identity: IdentityContext,
): string {
  const normalized = rawSse.replace(/\r\n/g, '\n');
  const blocks = normalized.split(/\n\n/);
  const outputBlocks: string[] = [];

  for (const block of blocks) {
    if (block.length === 0) {
      continue;
    }
    const lines = block.split('\n');
    const metaLines: string[] = [];
    const dataLines: string[] = [];

    for (const line of lines) {
      if (line.startsWith('data:')) {
        const value = line.slice(5);
        dataLines.push(value.startsWith(' ') ? value.slice(1) : value);
      } else {
        metaLines.push(line);
      }
    }

    if (dataLines.length === 0) {
      outputBlocks.push(metaLines.join('\n'));
      continue;
    }

    const combinedData = dataLines.join('\n');
    let nextDataLines = dataLines;
    try {
      const parsed: unknown = JSON.parse(combinedData);
      const inspected = inspectInboundPayload(
        parsed,
        requestById,
        fallbackRequest,
        pipeline,
        sessionId,
        identity,
      );
      nextDataLines = [JSON.stringify(inspected)];
    } catch {
      // Non-JSON SSE data payload (e.g. keepalive or endpoint event); preserve unchanged
    }

    const serialized = [
      ...metaLines,
      ...nextDataLines.map((line) => `data: ${line}`),
    ].join('\n');
    outputBlocks.push(serialized);
  }

  return outputBlocks.length > 0 ? `${outputBlocks.join('\n\n')}\n\n` : '';
}

function buildSessionKey(
  req: http.IncomingMessage,
  identity: IdentityContext,
  defaultSessionId: string,
): string {
  if (identity.actor !== undefined || identity.team !== undefined) {
    return `id:${identity.team ?? '-'}:${identity.actor ?? '-'}`;
  }
  const clientIp = req.socket.remoteAddress ?? 'unknown';
  const sessionHeader = getHeaderString(req.headers['mcp-session-id']);
  return sessionHeader !== undefined
    ? `ip:${clientIp}:${sessionHeader}`
    : `ip:${clientIp}:${defaultSessionId}`;
}

/**
 * Starts a Streamable HTTP / JSON-RPC MCP security proxy forwarding requests
 * to a downstream HTTP MCP endpoint while inspecting tools/list, tools/call,
 * and resources/read payloads (including SSE streams and batch arrays).
 */
export async function startHttpProxy(options: HttpProxyOptions): Promise<RunningHttpProxy> {
  const logger = options.logger ?? new StderrLogger('info');
  const host = options.host ?? '127.0.0.1';
  const port = options.port ?? 0;
  const defaultSessionId = options.sessionId ?? crypto.randomUUID();
  const maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
  const upstreamTimeoutMs = options.upstreamTimeoutMs ?? DEFAULT_UPSTREAM_TIMEOUT_MS;
  const { pipeline, targetUrl } = options;

  const identityOptions: ExtractIdentityOptions = {
    trustForwardedHeaders: options.trustForwardedHeaders,
    jwtSecret: options.jwtSecret,
    jwtPublicKey: options.jwtPublicKey,
    allowUnverifiedJwt: options.allowUnverifiedJwt,
  };

  const server = http.createServer(async (req, res) => {
    try {
      let pathname = '/';
      try {
        pathname = new URL(req.url ?? '/', 'http://localhost').pathname;
      } catch {
        pathname = req.url ?? '/';
      }

      if (req.method === 'GET' && pathname === '/health') {
        sendJson(res, 200, { status: 'ok', proxy: 'mcp-guard' });
        return;
      }

      if (req.method !== 'POST') {
        sendJson(res, 405, { error: 'Only POST JSON-RPC requests are supported' });
        return;
      }

      let rawBody: string;
      try {
        rawBody = await readBody(req, maxBodyBytes);
      } catch (err) {
        if (err instanceof PayloadTooLargeError) {
          sendJson(
            res,
            413,
            {
              jsonrpc: '2.0',
              id: null,
              error: { code: -32600, message: err.message },
            },
            { connection: 'close' },
          );
          return;
        }
        throw err;
      }

      let parsedBody: unknown;
      try {
        parsedBody = JSON.parse(rawBody);
      } catch {
        sendJson(res, 400, {
          jsonrpc: '2.0',
          id: null,
          error: { code: -32700, message: 'Parse error: invalid JSON' },
        });
        return;
      }

      const isBatch = Array.isArray(parsedBody);
      if (Array.isArray(parsedBody)) {
        if (parsedBody.length === 0) {
          sendJson(res, 400, {
            jsonrpc: '2.0',
            id: null,
            error: { code: -32600, message: 'Invalid Request: batch array must not be empty' },
          });
          return;
        }
        if (!parsedBody.every((item) => isPlainObject(item))) {
          sendJson(res, 400, {
            jsonrpc: '2.0',
            id: null,
            error: { code: -32600, message: 'Invalid Request: batch items must be JSON-RPC objects' },
          });
          return;
        }
      } else if (!isPlainObject(parsedBody)) {
        sendJson(res, 400, {
          jsonrpc: '2.0',
          id: null,
          error: { code: -32600, message: 'Invalid Request: expected a JSON-RPC object or array' },
        });
        return;
      }

      const messages: JsonRpcMessage[] = isBatch
        ? (parsedBody as JsonRpcMessage[])
        : [parsedBody as JsonRpcMessage];

      const identity = extractIdentityFromHeaders(req.headers, identityOptions);
      const sessionId = buildSessionKey(req, identity, defaultSessionId);
      const rawSessionHeader = getHeaderString(req.headers['mcp-session-id']);

      if (identity.actor !== undefined || identity.team !== undefined || identity.role !== undefined) {
        logger.debug('Extracted HTTP request identity', {
          sessionId,
          method: isBatch ? 'batch' : messages[0]?.method,
          actor: identity.actor,
          team: identity.team,
          role: identity.role,
          roles: identity.roles,
        });
      }

      const outboundMessages: JsonRpcMessage[] = [];
      const localResponses: JsonRpcMessage[] = [];
      const requestById = new Map<string | number, JsonRpcMessage>();

      for (const message of messages) {
        const check = inspectOutboundMessage(message, pipeline, sessionId, identity);
        if (check.action === 'respond') {
          if (!isBatch || 'id' in message) {
            localResponses.push(check.response);
          }
        } else {
          outboundMessages.push(check.message);
          if (check.message.id !== undefined && check.message.id !== null) {
            requestById.set(check.message.id, check.message);
          }
        }
      }

      if (outboundMessages.length === 0) {
        if (isBatch) {
          if (localResponses.length === 0) {
            res.writeHead(204);
            res.end();
            return;
          }
          sendJson(res, 200, localResponses);
          return;
        }
        sendJson(res, 200, localResponses[0]);
        return;
      }

      const forwardHeaders: Record<string, string> = {
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
        ...(options.headers ?? {}),
      };
      if (rawSessionHeader !== undefined) {
        forwardHeaders['mcp-session-id'] = rawSessionHeader;
      }

      const outboundBody = isBatch ? outboundMessages : outboundMessages[0];
      const upstreamRes = await fetch(targetUrl, {
        method: 'POST',
        headers: forwardHeaders,
        body: JSON.stringify(outboundBody),
        signal: AbortSignal.timeout(upstreamTimeoutMs),
      });

      const responseHeaders: Record<string, string> = {};
      const upstreamSessionId = upstreamRes.headers.get('mcp-session-id');
      if (upstreamSessionId) {
        responseHeaders['mcp-session-id'] = upstreamSessionId;
      }

      if (upstreamRes.status === 202 || upstreamRes.status === 204) {
        if (localResponses.length > 0) {
          sendJson(res, 200, isBatch ? localResponses : localResponses[0], responseHeaders);
          return;
        }
        res.writeHead(upstreamRes.status, responseHeaders);
        res.end();
        return;
      }

      const fallbackRequest = !isBatch ? outboundMessages[0] : undefined;
      const contentType = upstreamRes.headers.get('content-type') ?? '';
      if (contentType.includes('text/event-stream')) {
        const rawStream = await readStreamWithLimit(upstreamRes, maxBodyBytes);
        let inspectedStream = inspectSseStream(
          rawStream,
          requestById,
          fallbackRequest,
          pipeline,
          sessionId,
          identity,
        );
        if (localResponses.length > 0) {
          const localEvents = localResponses
            .map((item) => `data: ${JSON.stringify(item)}\n\n`)
            .join('');
          inspectedStream = `${localEvents}${inspectedStream}`;
        }
        res.writeHead(upstreamRes.status, {
          ...responseHeaders,
          'content-type': 'text/event-stream',
        });
        res.end(inspectedStream);
        return;
      }

      const respText = await upstreamRes.text();
      if (respText.trim().length === 0) {
        if (localResponses.length > 0) {
          sendJson(res, 200, isBatch ? localResponses : localResponses[0], responseHeaders);
          return;
        }
        if (contentType) {
          responseHeaders['content-type'] = contentType;
        }
        res.writeHead(upstreamRes.status, responseHeaders);
        res.end();
        return;
      }

      let responseJson: unknown;
      try {
        responseJson = JSON.parse(respText);
      } catch {
        sendJson(
          res,
          502,
          {
            jsonrpc: '2.0',
            id: null,
            error: { code: -32000, message: 'mcp-guard proxy error: invalid JSON from upstream' },
          },
          responseHeaders,
        );
        return;
      }

      const inspected = inspectInboundPayload(
        responseJson,
        requestById,
        fallbackRequest,
        pipeline,
        sessionId,
        identity,
      );

      if (isBatch && localResponses.length > 0) {
        const merged = Array.isArray(inspected)
          ? [...localResponses, ...inspected]
          : [...localResponses, inspected];
        sendJson(res, upstreamRes.status, merged, responseHeaders);
        return;
      }

      sendJson(res, upstreamRes.status, inspected, responseHeaders);
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      logger.error('HTTP proxy request failed', { error: message });
      if (!res.headersSent) {
        sendJson(res, 502, {
          jsonrpc: '2.0',
          id: null,
          error: { code: -32000, message: `mcp-guard proxy error: ${message}` },
        });
      } else {
        res.destroy();
      }
    }
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => resolve());
  });

  const address = server.address();
  const actualPort = typeof address === 'object' && address !== null ? address.port : port;
  const url = `http://${host}:${actualPort}`;
  logger.info('mcp-guard HTTP proxy ready', { url, targetUrl });

  return {
    url,
    port: actualPort,
    close: async () => {
      server.closeAllConnections?.();
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
    },
  };
}
