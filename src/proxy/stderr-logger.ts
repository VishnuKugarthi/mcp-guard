export type LogLevel = 'debug' | 'info' | 'warn' | 'error' | 'silent';

const LEVEL_PRIORITY: Record<LogLevel, number> = {
  debug: 10,
  info: 20,
  warn: 30,
  error: 40,
  silent: 100,
};

const VALID_LOG_LEVELS = Object.keys(LEVEL_PRIORITY) as readonly LogLevel[];

const SENSITIVE_FLAG_PATTERN =
  /^--?(?:api[-_]?key|access[-_]?key|auth[-_]?token|token|bearer|password|passwd|pwd|secret|client[-_]?secret|private[-_]?key|credential(?:s)?|key)$/i;

const SENSITIVE_ENV_ARG_PATTERN =
  /^([A-Za-z0-9_]*(?:API_KEY|ACCESS_KEY|TOKEN|SECRET|PASSWORD|PASSWD|PRIVATE_KEY|CREDENTIAL)[A-Za-z0-9_]*)=(.*)$/i;

/**
 * Redacts values attached to sensitive CLI flags or KEY=VALUE arguments so
 * credentials are never written to stderr diagnostics or audit logs.
 */
export function redactCommandArgs(parts: readonly string[]): string[] {
  const sanitized: string[] = [];
  let redactNext = false;

  for (const part of parts) {
    if (redactNext) {
      sanitized.push('[REDACTED]');
      redactNext = false;
      continue;
    }

    const eqIndex = part.indexOf('=');
    if (eqIndex > 0) {
      const flagOrKey = part.slice(0, eqIndex);
      if (SENSITIVE_FLAG_PATTERN.test(flagOrKey) || SENSITIVE_ENV_ARG_PATTERN.test(part)) {
        sanitized.push(`${flagOrKey}=[REDACTED]`);
        continue;
      }
    }

    if (SENSITIVE_FLAG_PATTERN.test(part)) {
      sanitized.push(part);
      redactNext = true;
      continue;
    }

    sanitized.push(part);
  }

  return sanitized;
}

export function isValidLogLevel(level: string): level is LogLevel {
  return Object.hasOwn(LEVEL_PRIORITY, level);
}

function safeSerializeMeta(meta: Record<string, unknown>): string {
  const ancestors: object[] = [];
  try {
    return JSON.stringify(meta, function (this: unknown, _key: string, value: unknown) {
      if (typeof value === 'bigint') {
        return value.toString();
      }
      if (typeof value === 'object' && value !== null) {
        while (ancestors.length > 0 && ancestors[ancestors.length - 1] !== this) {
          ancestors.pop();
        }
        if (ancestors.includes(value)) {
          return '[Circular]';
        }
        ancestors.push(value);
      }
      return value;
    });
  } catch {
    return '"[Unserializable metadata]"';
  }
}

/**
 * Strict stderr-only logger used by the MCP proxy so stdout stays clean
 * for JSON-RPC framing in stdio transport mode.
 */
export class StderrLogger {
  private readonly minPriority: number;
  private readonly prefix: string;

  constructor(level: LogLevel | (string & {}) = 'info', prefix = '[mcp-guard]') {
    const normalized = typeof level === 'string' ? level.trim().toLowerCase() : '';
    if (!isValidLogLevel(normalized)) {
      throw new Error(
        `Invalid log level "${String(level)}". Expected one of: ${VALID_LOG_LEVELS.join(', ')}.`,
      );
    }
    this.minPriority = LEVEL_PRIORITY[normalized];
    this.prefix = prefix;
  }

  debug(message: string, meta?: Record<string, unknown>): void {
    this.write('debug', message, meta);
  }

  info(message: string, meta?: Record<string, unknown>): void {
    this.write('info', message, meta);
  }

  warn(message: string, meta?: Record<string, unknown>): void {
    this.write('warn', message, meta);
  }

  error(message: string, meta?: Record<string, unknown>): void {
    this.write('error', message, meta);
  }

  private write(level: LogLevel, message: string, meta?: Record<string, unknown>): void {
    if (LEVEL_PRIORITY[level] < this.minPriority) {
      return;
    }
    const ts = new Date().toISOString();
    const metaStr = meta && Object.keys(meta).length > 0 ? ` ${safeSerializeMeta(meta)}` : '';
    process.stderr.write(`${this.prefix} ${ts} ${level.toUpperCase()} ${message}${metaStr}\n`);
  }
}
