import type { McpToolDefinition, ScannerFinding } from '../types.js';

export interface DestructiveScannerOptions {
  extraActions?: string[];
}

const DEFAULT_DESTRUCTIVE_VERBS: readonly string[] = [
  'delete',
  'remove',
  'destroy',
  'purge',
  'wipe',
  'drop',
  'truncate',
  'erase',
  'archive',
  'archived',
  'close',
  'closed',
  'deleted',
  'removed',
  'destroyed',
  'purged',
  'wiped',
  'erased',
  'revoked',
  'deactivated',
  'terminated',
  'terminate',
  'revoke',
  'deactivate',
  'uninstall',
  'nuke',
  'clear_all',
  'delete_all',
  'remove_all',
  'permanently_delete',
  'force_delete',
  'soft_delete',
];

/**
 * Universal argument keys that commonly express an operation or target lifecycle state
 * across multiplexed SaaS MCP tools (without hardcoding any vendor tool names).
 */
const INTENT_KEYS = new Set([
  'action',
  'operation',
  'op',
  'method',
  'command',
  'cmd',
  'event',
  'mode',
  'status',
  'state',
  'lifecycle',
  'transition',
  'verb',
  'intent',
]);

/**
 * Universal boolean flags that indicate archiving, closing, deleting, or purging a resource.
 */
const DESTRUCTIVE_BOOLEAN_KEYS = new Set([
  'closed',
  'close',
  'archived',
  'archive',
  'deleted',
  'delete',
  'destroy',
  'purge',
  'wipe',
  'permanent',
  'permanentdelete',
  'permanentlydelete',
  'forcedelete',
  'harddelete',
  'deactivate',
  'deactivated',
  'revoke',
  'revoked',
]);

const MAX_DEPTH = 32;

function normalizeKey(key: string): string {
  return key.toLowerCase().replace(/[^a-z0-9]/g, '');
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value) as unknown;
  return proto === Object.prototype || proto === null;
}

function buildDestructiveActionSet(extraActions?: string[]): Set<string> {
  const actions = new Set<string>(DEFAULT_DESTRUCTIVE_VERBS);
  if (extraActions) {
    for (const action of extraActions) {
      const normalized = action.trim().toLowerCase();
      if (normalized.length > 0) {
        actions.add(normalized);
      }
    }
  }
  return actions;
}

function matchesDestructiveVerb(rawValue: string, destructiveActions: Set<string>): string | null {
  const normalized = rawValue.trim().toLowerCase().replace(/[\s-]+/g, '_');
  if (normalized.length === 0) {
    return null;
  }
  if (destructiveActions.has(normalized)) {
    return normalized;
  }
  // Handle camelCase or prefixed verbs like "closeBoard", "deleteCard", "board.archive"
  const tokens = rawValue
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((token) => token.length > 0);
  for (const token of tokens) {
    if (destructiveActions.has(token)) {
      return token;
    }
  }
  return null;
}

function isTruthyFlag(value: unknown): boolean {
  if (value === true) {
    return true;
  }
  if (typeof value === 'string') {
    const normalized = value.trim().toLowerCase();
    return normalized === 'true' || normalized === '1' || normalized === 'yes';
  }
  return false;
}

function scanValue(
  value: unknown,
  currentPath: string,
  destructiveActions: Set<string>,
  findings: ScannerFinding[],
  seen: WeakSet<object>,
  depth: number,
): void {
  if (depth > MAX_DEPTH || value === null || value === undefined) {
    return;
  }
  if (typeof value !== 'object') {
    return;
  }
  if (seen.has(value)) {
    return;
  }
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      for (let i = 0; i < value.length; i += 1) {
        scanValue(value[i], `${currentPath}[${i}]`, destructiveActions, findings, seen, depth + 1);
      }
      return;
    }
    if (!isPlainObject(value)) {
      return;
    }

    for (const [key, entry] of Object.entries(value)) {
      const nextPath = currentPath.length > 0 ? `${currentPath}.${key}` : key;
      const normKey = normalizeKey(key);

      if (INTENT_KEYS.has(normKey) && typeof entry === 'string') {
        const matched = matchesDestructiveVerb(entry, destructiveActions);
        if (matched !== null) {
          findings.push({
            ruleId: 'policy:destructive_intent',
            category: 'policy',
            severity: 'HIGH',
            message: `Blocked universal destructive intent "${entry}" (matched "${matched}") in argument "${nextPath}"`,
            path: nextPath,
            matchPreview: entry.slice(0, 48),
          });
        }
      } else if (DESTRUCTIVE_BOOLEAN_KEYS.has(normKey) && isTruthyFlag(entry)) {
        findings.push({
          ruleId: 'policy:destructive_intent',
          category: 'policy',
          severity: 'HIGH',
          message: `Blocked destructive flag "${nextPath}=${String(entry)}"`,
          path: nextPath,
          matchPreview: `${key}=${String(entry)}`,
        });
      }

      if (typeof entry === 'object' && entry !== null) {
        scanValue(entry, nextPath, destructiveActions, findings, seen, depth + 1);
      }
    }
  } finally {
    seen.delete(value);
  }
}

/**
 * Vendor-agnostic scanner that detects destructive actions (delete, archive, close,
 * purge, destroy, etc.) inside tool call arguments across any MCP server.
 */
export function scanDestructiveArgs(
  args: Record<string, unknown>,
  options?: DestructiveScannerOptions,
): ScannerFinding[] {
  const findings: ScannerFinding[] = [];
  const destructiveActions = buildDestructiveActionSet(options?.extraActions);
  scanValue(args, '', destructiveActions, findings, new WeakSet<object>(), 0);
  return findings;
}

function getAnnotations(tool: McpToolDefinition): Record<string, unknown> | undefined {
  const raw = tool['annotations'];
  return isPlainObject(raw) ? raw : undefined;
}

/**
 * Returns true if a tool declares the standard MCP `annotations.destructiveHint: true`.
 */
export function isDestructiveToolAnnotation(tool: McpToolDefinition): boolean {
  const annotations = getAnnotations(tool);
  return annotations?.['destructiveHint'] === true;
}

/**
 * Returns true if a tool declares the standard MCP `annotations.readOnlyHint: false`.
 */
export function isWriteToolAnnotation(tool: McpToolDefinition): boolean {
  const annotations = getAnnotations(tool);
  return annotations?.['readOnlyHint'] === false;
}
