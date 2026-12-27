import type { AuditDecision, ScannerFinding } from '../types.js';
import { findMatchingRule, matchGlob } from './matcher.js';
import { RateLimiter } from './rate-limiter.js';
import { compilePolicyRegex } from './schema.js';
import type { ArgumentConstraint, PolicyAction, PolicyConfig, RolePolicy, ToolRule } from './schema.js';

export interface PolicyEvaluationResult {
  allowed: boolean;
  action: PolicyAction;
  decision: AuditDecision;
  findings: ScannerFinding[];
  matchedRule?: string;
}

interface CompiledArgumentConstraint {
  raw: ArgumentConstraint;
  allow: RegExp[];
  deny: Array<{ source: string; regex: RegExp; trimValue: boolean }>;
  trimAllowValues: boolean;
}

const MAX_DECODE_PASSES = 5;
const MAX_ARG_DEPTH = 32;

const PATH_KEY_PATTERN = /(?:^|[_-])(?:path|file|filepath|filename|dir|directory|uri)(?:$|[_-])/i;
const PATH_KEY_CAMEL_PATTERN = /(?:Path|File|FileName|Filename|Dir|Directory|Uri|URI)(?:$|[A-Z0-9_-])/;
const PATH_TRAVERSAL_ENCODED_PATTERN = /%(?:25)*2e%(?:25)*2e|%(?:25)*00/i;
const PATH_TRAVERSAL_LITERAL_PATTERN = /(?:^|[\\/])\.\.(?:$|[\\/?#])|\0/;
const URL_SCHEME_PATTERN = /^\^https?:\/\//i;
const RAW_USERINFO_PATTERN = /^[a-z][a-z0-9+.-]*:\/\/[^/?#]*@/i;
const DESTRUCTIVE_SQL_PATTERN =
  /\b(?:DROP|DELETE|TRUNCATE|GRANT|REVOKE|ALTER|UPDATE|INSERT|REPLACE|MERGE|CREATE|ATTACH|DETACH|COPY|CALL|EXEC|EXECUTE|PREPARE)\b/i;

function truncatePreview(value: string, maxLength = 80): string {
  if (value.length <= maxLength) {
    return value;
  }
  return `${value.slice(0, maxLength)}...`;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value) as unknown;
  return proto === Object.prototype || proto === null;
}

function isPathLikeKey(key: string): boolean {
  return PATH_KEY_PATTERN.test(key) || PATH_KEY_CAMEL_PATTERN.test(key);
}

function decodePercentSequences(input: string): string {
  try {
    return decodeURIComponent(input);
  } catch {
    return input.replace(/%[0-9a-fA-F]{2}/g, (match) => {
      try {
        return decodeURIComponent(match);
      } catch {
        return match;
      }
    });
  }
}

function decodeIteratively(value: string): { decoded: string; sawTraversal: boolean } {
  let sawTraversal =
    PATH_TRAVERSAL_LITERAL_PATTERN.test(value) || PATH_TRAVERSAL_ENCODED_PATTERN.test(value);
  let decoded = value;

  for (let i = 0; i < MAX_DECODE_PASSES; i += 1) {
    const next = decodePercentSequences(decoded);
    if (next === decoded) {
      break;
    }
    decoded = next;
    if (PATH_TRAVERSAL_LITERAL_PATTERN.test(decoded) || PATH_TRAVERSAL_ENCODED_PATTERN.test(decoded)) {
      sawTraversal = true;
    }
  }

  return { decoded, sawTraversal };
}

function hasPathTraversal(value: string): boolean {
  return decodeIteratively(value).sawTraversal;
}

/**
 * Strips SQL comments and quoted string/identifier bodies while unwrapping
 * MySQL conditional comments (e.g. /*!50000 ... *\/) so hidden statements
 * are exposed to keyword and multi-statement checks.
 */
function normalizeSqlForScanning(sql: string): string {
  let out = '';
  let i = 0;
  let conditionalDepth = 0;

  while (i < sql.length) {
    const ch = sql[i];
    const next = sql[i + 1];

    // Single-quoted string literal
    if (ch === "'") {
      i += 1;
      while (i < sql.length) {
        const sc = sql[i];
        if (sc === '\\') {
          i += 2;
          continue;
        }
        if (sc === "'") {
          if (sql[i + 1] === "'") {
            i += 2;
            continue;
          }
          i += 1;
          break;
        }
        i += 1;
      }
      out += " '' ";
      continue;
    }

    // Double-quoted identifier / string literal
    if (ch === '"') {
      i += 1;
      while (i < sql.length) {
        const dc = sql[i];
        if (dc === '\\') {
          i += 2;
          continue;
        }
        if (dc === '"') {
          if (sql[i + 1] === '"') {
            i += 2;
            continue;
          }
          i += 1;
          break;
        }
        i += 1;
      }
      out += ' "" ';
      continue;
    }

    // Backtick-quoted identifier (MySQL)
    if (ch === '`') {
      i += 1;
      while (i < sql.length) {
        if (sql[i] === '`') {
          if (sql[i + 1] === '`') {
            i += 2;
            continue;
          }
          i += 1;
          break;
        }
        i += 1;
      }
      out += ' `` ';
      continue;
    }

    // MySQL conditional comment: /*!50000 ... */ -> unwrap inner SQL
    if (ch === '/' && next === '*' && sql[i + 2] === '!') {
      i += 3;
      while (i < sql.length) {
        const digit = sql[i];
        if (digit !== undefined && digit >= '0' && digit <= '9') {
          i += 1;
        } else {
          break;
        }
      }
      conditionalDepth += 1;
      out += ' ';
      continue;
    }

    // Closing delimiter of an unwrapped MySQL conditional comment
    if (ch === '*' && next === '/' && conditionalDepth > 0) {
      conditionalDepth -= 1;
      i += 2;
      out += ' ';
      continue;
    }

    // Standard block comment: /* ... */
    if (ch === '/' && next === '*') {
      const end = sql.indexOf('*/', i + 2);
      i = end === -1 ? sql.length : end + 2;
      out += ' ';
      continue;
    }

    // Line comment: -- ...
    if (ch === '-' && next === '-') {
      const nl = sql.indexOf('\n', i + 2);
      const cr = sql.indexOf('\r', i + 2);
      if (nl === -1 && cr === -1) {
        i = sql.length;
      } else if (nl === -1) {
        i = cr + 1;
      } else if (cr === -1) {
        i = nl + 1;
      } else {
        i = Math.min(nl, cr) + 1;
      }
      out += ' ';
      continue;
    }

    // MySQL hash line comment: # ...
    if (ch === '#') {
      const nl = sql.indexOf('\n', i + 1);
      const cr = sql.indexOf('\r', i + 1);
      if (nl === -1 && cr === -1) {
        i = sql.length;
      } else if (nl === -1) {
        i = cr + 1;
      } else if (cr === -1) {
        i = nl + 1;
      } else {
        i = Math.min(nl, cr) + 1;
      }
      out += ' ';
      continue;
    }

    out += ch ?? '';
    i += 1;
  }

  return out;
}

function hasDestructiveSql(value: string): boolean {
  const normalized = normalizeSqlForScanning(value);
  if (DESTRUCTIVE_SQL_PATTERN.test(normalized)) {
    return true;
  }
  // Block multi-statement semicolons outside quoted literals and comments.
  // Allow at most one trailing semicolon at the very end of the query.
  const withoutTrailingSemi = normalized.trim().replace(/;$/, '');
  return withoutTrailingSemi.includes(';');
}

function isAllowedDomain(rawUrl: string, allowedDomains: string[]): boolean {
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.includes('\\')) {
    return false;
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return false;
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return false;
  }

  if (parsed.username !== '' || parsed.password !== '' || RAW_USERINFO_PATTERN.test(trimmed)) {
    return false;
  }

  const hostname = parsed.hostname.toLowerCase().replace(/\.$/, '');
  if (!hostname) {
    return false;
  }

  return allowedDomains.some((entry) => {
    const normalized = entry.trim().toLowerCase().replace(/\.$/, '');
    if (!normalized) {
      return false;
    }
    if (normalized.startsWith('*.')) {
      const suffix = normalized.slice(2);
      if (!suffix) {
        return false;
      }
      return hostname.endsWith(`.${suffix}`) && hostname.length > suffix.length + 1;
    }
    return hostname === normalized;
  });
}

function resolveDotSegments(path: string): string {
  const hasLeadingSlash = path.startsWith('/');
  const hasTrailingSlash = path.endsWith('/') && path.length > 1;
  const segments = path.split('/');
  const stack: string[] = [];

  for (const segment of segments) {
    if (segment === '' || segment === '.') {
      continue;
    }
    if (segment === '..') {
      if (stack.length > 0) {
        stack.pop();
      }
      continue;
    }
    stack.push(segment);
  }

  let result = stack.join('/');
  if (hasLeadingSlash) {
    result = `/${result}`;
  }
  if (hasTrailingSlash && !result.endsWith('/')) {
    result = `${result}/`;
  }
  return result;
}

function normalizeResourceUri(rawUri: string): { normalized: string; hasTraversal: boolean } {
  const trimmed = rawUri.trim();
  const { decoded, sawTraversal } = decodeIteratively(trimmed);
  const slashNormalized = decoded.replace(/\\/g, '/');

  // Split off query and fragment before normalizing slashes and path segments.
  let mainPart = slashNormalized;
  let suffix = '';
  const queryIdx = mainPart.indexOf('?');
  const hashIdx = mainPart.indexOf('#');
  let splitIdx = -1;
  if (queryIdx !== -1 && hashIdx !== -1) {
    splitIdx = Math.min(queryIdx, hashIdx);
  } else if (queryIdx !== -1) {
    splitIdx = queryIdx;
  } else if (hashIdx !== -1) {
    splitIdx = hashIdx;
  }
  if (splitIdx !== -1) {
    suffix = mainPart.slice(splitIdx);
    mainPart = mainPart.slice(0, splitIdx);
  }

  const schemeMatch = /^([a-zA-Z][a-zA-Z0-9+.-]*):(\/\/)?(.*)$/s.exec(mainPart);
  if (!schemeMatch) {
    return {
      normalized: `${resolveDotSegments(mainPart.replace(/\/{2,}/g, '/'))}${suffix}`,
      hasTraversal: sawTraversal,
    };
  }

  const scheme = (schemeMatch[1] ?? '').toLowerCase();
  const hasDoubleSlash = schemeMatch[2] === '//';
  const collapsedRest = (schemeMatch[3] ?? '').replace(/\/{2,}/g, '/');

  if (!hasDoubleSlash) {
    return {
      normalized: `${scheme}:${resolveDotSegments(collapsedRest)}${suffix}`,
      hasTraversal: sawTraversal,
    };
  }

  if (collapsedRest.startsWith('/')) {
    return {
      normalized: `${scheme}://${resolveDotSegments(collapsedRest)}${suffix}`,
      hasTraversal: sawTraversal,
    };
  }

  const firstSlash = collapsedRest.indexOf('/');
  if (firstSlash === -1) {
    const authority = scheme === 'file' && collapsedRest.toLowerCase() === 'localhost' ? '' : collapsedRest;
    return {
      normalized: `${scheme}://${authority}${suffix}`,
      hasTraversal: sawTraversal,
    };
  }

  let authority = collapsedRest.slice(0, firstSlash);
  const pathPart = collapsedRest.slice(firstSlash);
  if (scheme === 'file' && authority.toLowerCase() === 'localhost') {
    authority = '';
  }

  return {
    normalized: `${scheme}://${authority}${resolveDotSegments(pathPart)}${suffix}`,
    hasTraversal: sawTraversal,
  };
}

function normalizeResourcePattern(pattern: string): string {
  return pattern.trim().replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:/, (scheme) => scheme.toLowerCase());
}

function normalizeCallerRoles(role?: string | string[]): string[] {
  if (role === undefined) {
    return [];
  }
  const list = Array.isArray(role) ? role : [role];
  return list.map((r) => r.trim()).filter((r) => r.length > 0);
}

function compileConstraint(constraint: ArgumentConstraint): CompiledArgumentConstraint {
  const hasAllowedDomains = Boolean(constraint.allowedDomains && constraint.allowedDomains.length > 0);

  const allow = (constraint.allow ?? []).map((pattern) => {
    const isUrlScheme = URL_SCHEME_PATTERN.test(pattern);
    const flags = constraint.caseInsensitive || isUrlScheme ? 'i' : '';
    return compilePolicyRegex(pattern, flags);
  });

  const deny = (constraint.deny ?? []).map((pattern) => {
    const isUrlScheme = URL_SCHEME_PATTERN.test(pattern);
    const flags = constraint.caseInsensitive || isUrlScheme ? 'i' : '';
    return {
      source: pattern,
      regex: compilePolicyRegex(pattern, flags),
      trimValue: hasAllowedDomains || isUrlScheme,
    };
  });

  return {
    raw: constraint,
    allow,
    deny,
    trimAllowValues: hasAllowedDomains || (constraint.allow ?? []).some((p) => URL_SCHEME_PATTERN.test(p)),
  };
}

function evaluateStringConstraint(
  argPath: string,
  argValue: string,
  compiled: CompiledArgumentConstraint,
  toolName: string
): ScannerFinding[] {
  const findings: ScannerFinding[] = [];
  const preview = truncatePreview(argValue);
  const constraint = compiled.raw;

  if (constraint.blockPathTraversal && hasPathTraversal(argValue)) {
    findings.push({
      ruleId: 'policy:path_traversal',
      category: 'policy',
      severity: 'HIGH',
      message: `Blocked path traversal attempt in argument "${argPath}" for tool "${toolName}"`,
      path: argPath,
      matchPreview: preview,
    });
  }

  if (constraint.blockDestructiveSql && hasDestructiveSql(argValue)) {
    findings.push({
      ruleId: 'policy:destructive_sql',
      category: 'policy',
      severity: 'CRITICAL',
      message: `Blocked destructive SQL statement in argument "${argPath}" for tool "${toolName}"`,
      path: argPath,
      matchPreview: preview,
    });
  }

  if (constraint.allowedDomains && constraint.allowedDomains.length > 0) {
    if (!isAllowedDomain(argValue, constraint.allowedDomains)) {
      findings.push({
        ruleId: 'policy:domain_not_allowed',
        category: 'policy',
        severity: 'HIGH',
        message: `Blocked URL to disallowed domain in argument "${argPath}" for tool "${toolName}"`,
        path: argPath,
        matchPreview: preview,
      });
    }
  }

  if (compiled.allow.length > 0) {
    const candidate = compiled.trimAllowValues ? argValue.trim() : argValue;
    const matchesAny = compiled.allow.some((regex) => regex.test(candidate));
    if (!matchesAny) {
      findings.push({
        ruleId: 'policy:argument_allowlist_mismatch',
        category: 'policy',
        severity: 'HIGH',
        message: `Argument "${argPath}" for tool "${toolName}" did not match any allowed pattern`,
        path: argPath,
        matchPreview: preview,
      });
    }
  }

  if (compiled.deny.length > 0) {
    for (const entry of compiled.deny) {
      const candidate = entry.trimValue ? argValue.trim() : argValue;
      if (entry.regex.test(candidate)) {
        findings.push({
          ruleId: 'policy:argument_denylist_match',
          category: 'policy',
          severity: 'HIGH',
          message: `Argument "${argPath}" for tool "${toolName}" matched denied pattern "${entry.source}"`,
          path: argPath,
          matchPreview: preview,
        });
        break;
      }
    }
  }

  return findings;
}

export class PolicyEngine {
  private readonly config: PolicyConfig;
  private readonly rateLimiter: RateLimiter;
  private readonly compiledRuleArgs: Map<ToolRule, Map<string, CompiledArgumentConstraint>>;

  constructor(config: PolicyConfig, rateLimiter: RateLimiter = new RateLimiter()) {
    this.config = config;
    this.rateLimiter = rateLimiter;
    this.compiledRuleArgs = new Map();

    for (const rule of config.rules) {
      if (!rule.arguments) {
        continue;
      }
      const argMap = new Map<string, CompiledArgumentConstraint>();
      for (const [argName, constraint] of Object.entries(rule.arguments)) {
        argMap.set(argName, compileConstraint(constraint));
      }
      this.compiledRuleArgs.set(rule, argMap);
    }
  }

  public getConfig(): PolicyConfig {
    return this.config;
  }

  public getRateLimiter(): RateLimiter {
    return this.rateLimiter;
  }

  private getEffectiveRateLimits(rule?: ToolRule): {
    maxCallsPerMinute?: number;
    maxCallsPerSession?: number;
  } {
    return {
      maxCallsPerMinute: rule?.maxCallsPerMinute ?? this.config.rateLimits?.maxCallsPerMinute,
      maxCallsPerSession: rule?.maxCallsPerSession ?? this.config.rateLimits?.maxCallsPerSession,
    };
  }

  private evaluateRolePolicies(
    toolName: string,
    roleInput: string | string[],
    callerRoles: string[],
    matchedRule?: string
  ): PolicyEvaluationResult | undefined {
    const rolesConfig = this.config.roles;
    if (rolesConfig === undefined) {
      return undefined;
    }

    const definedRoles: Array<{ name: string; policy: RolePolicy }> = [];
    for (const roleName of callerRoles) {
      if (Object.prototype.hasOwnProperty.call(rolesConfig, roleName)) {
        const policy = rolesConfig[roleName];
        if (policy !== undefined) {
          definedRoles.push({ name: roleName, policy });
        }
      }
    }

    // Fail closed if caller provided role(s) and none exist in configured roles.
    if (definedRoles.length === 0) {
      const display = Array.isArray(roleInput) ? roleInput.join(', ') : roleInput;
      return {
        allowed: false,
        action: 'deny',
        decision: 'DENY',
        matchedRule,
        findings: [
          {
            ruleId: 'policy:role_denied',
            category: 'policy',
            severity: 'HIGH',
            message: `Unknown or unconfigured role "${display}" denied access to tool "${toolName}"`,
          },
        ],
      };
    }

    // Explicit deny on any matching role overrides allow.
    for (const { name, policy } of definedRoles) {
      const denyPatterns = policy.deny ?? [];
      const matchedDeny = denyPatterns.find((pattern) => matchGlob(pattern, toolName));
      if (matchedDeny !== undefined) {
        return {
          allowed: false,
          action: 'deny',
          decision: 'DENY',
          matchedRule,
          findings: [
            {
              ruleId: 'policy:role_denied',
              category: 'policy',
              severity: 'HIGH',
              message: `Role "${name}" is denied access to tool "${toolName}" by pattern "${matchedDeny}"`,
            },
          ],
        };
      }
    }

    let allowedByAnyRole = false;
    for (const { policy } of definedRoles) {
      if (policy.allow !== undefined) {
        // Explicit allow: [] denies all tools even if defaultAction is unset or allow.
        if (policy.allow.length > 0 && policy.allow.some((pattern) => matchGlob(pattern, toolName))) {
          allowedByAnyRole = true;
          break;
        }
      } else if (policy.defaultAction !== 'deny') {
        allowedByAnyRole = true;
        break;
      }
    }

    if (!allowedByAnyRole) {
      const names = definedRoles.map((r) => r.name).join(', ');
      return {
        allowed: false,
        action: 'deny',
        decision: 'DENY',
        matchedRule,
        findings: [
          {
            ruleId: 'policy:role_denied',
            category: 'policy',
            severity: 'HIGH',
            message: `Role "${names}" is not allowed to access tool "${toolName}"`,
          },
        ],
      };
    }

    return undefined;
  }

  private inspectArgsRecursive(
    value: unknown,
    currentKey: string,
    currentPath: string,
    toolName: string,
    ruleArgs: Map<string, CompiledArgumentConstraint> | undefined,
    activeConstraints: CompiledArgumentConstraint[],
    inheritedBlockPathTraversal: boolean | undefined,
    findings: ScannerFinding[],
    seen: WeakSet<object>,
    depth: number
  ): void {
    if (depth > MAX_ARG_DEPTH) {
      return;
    }

    const ownConstraint = ruleArgs?.get(currentKey);
    const nextConstraints =
      ownConstraint !== undefined && !activeConstraints.includes(ownConstraint)
        ? [...activeConstraints, ownConstraint]
        : activeConstraints;

    const effectiveBlockPathTraversal =
      ownConstraint?.raw.blockPathTraversal !== undefined
        ? ownConstraint.raw.blockPathTraversal
        : inheritedBlockPathTraversal;

    if (typeof value === 'string') {
      let pathTraversalAlreadyChecked = false;
      for (const compiled of nextConstraints) {
        if (compiled.raw.blockPathTraversal === true) {
          pathTraversalAlreadyChecked = true;
        }
        findings.push(...evaluateStringConstraint(currentPath, value, compiled, toolName));
      }

      if (
        !pathTraversalAlreadyChecked &&
        effectiveBlockPathTraversal !== false &&
        isPathLikeKey(currentKey) &&
        hasPathTraversal(value)
      ) {
        findings.push({
          ruleId: 'policy:path_traversal',
          category: 'policy',
          severity: 'HIGH',
          message: `Blocked path traversal attempt in argument "${currentPath}" for tool "${toolName}"`,
          path: currentPath,
          matchPreview: truncatePreview(value),
        });
      }
      return;
    }

    if (Array.isArray(value)) {
      if (seen.has(value)) {
        return;
      }
      seen.add(value);
      try {
        for (let i = 0; i < value.length; i += 1) {
          this.inspectArgsRecursive(
            value[i],
            currentKey,
            `${currentPath}[${i}]`,
            toolName,
            ruleArgs,
            nextConstraints,
            effectiveBlockPathTraversal,
            findings,
            seen,
            depth + 1
          );
        }
      } finally {
        seen.delete(value);
      }
      return;
    }

    if (isPlainRecord(value)) {
      if (seen.has(value)) {
        return;
      }
      seen.add(value);
      try {
        for (const key of Object.keys(value)) {
          this.inspectArgsRecursive(
            value[key],
            key,
            currentPath ? `${currentPath}.${key}` : key,
            toolName,
            ruleArgs,
            nextConstraints,
            effectiveBlockPathTraversal,
            findings,
            seen,
            depth + 1
          );
        }
      } finally {
        seen.delete(value);
      }
    }
  }

  public evaluateToolCall(
    toolName: string,
    args: Record<string, unknown>,
    sessionId: string,
    role?: string | string[]
  ): PolicyEvaluationResult {
    const rule = findMatchingRule(this.config.rules, toolName);
    const matchedRule = rule?.tool;
    const callerRoles = normalizeCallerRoles(role);

    // 1. Check rate limits first without consuming quota on denied calls.
    const limits = this.getEffectiveRateLimits(rule);
    const hasRateLimit =
      limits.maxCallsPerMinute !== undefined || limits.maxCallsPerSession !== undefined;
    if (hasRateLimit) {
      const rateCheck = this.rateLimiter.check(sessionId, toolName, limits);
      if (!rateCheck.allowed) {
        return {
          allowed: false,
          action: 'deny',
          decision: 'DENY',
          matchedRule,
          findings: [
            {
              ruleId: 'policy:rate_limit_exceeded',
              category: 'policy',
              severity: 'HIGH',
              message: rateCheck.message ?? `Rate limit exceeded for tool "${toolName}"`,
            },
          ],
        };
      }
    }

    // 2. Check role-level policy when role is provided and roles are configured.
    if (role !== undefined && this.config.roles !== undefined) {
      const roleDeny = this.evaluateRolePolicies(toolName, role, callerRoles, matchedRule);
      if (roleDeny !== undefined) {
        return roleDeny;
      }
    }

    // 3. Check optional role scoping on the matched tool rule.
    if (rule?.roles !== undefined && rule.roles.length > 0) {
      const allowedRoles = rule.roles;
      const hasAllowedRole = callerRoles.some((r) => allowedRoles.includes(r));
      if (!hasAllowedRole) {
        return {
          allowed: false,
          action: 'deny',
          decision: 'DENY',
          matchedRule,
          findings: [
            {
              ruleId: 'policy:role_denied',
              category: 'policy',
              severity: 'HIGH',
              message:
                callerRoles.length === 0
                  ? `Tool "${toolName}" requires one of roles [${allowedRoles.join(', ')}] (none provided)`
                  : `Role "${callerRoles.join(', ')}" is not permitted to invoke tool "${toolName}" (allowed: ${allowedRoles.join(', ')})`,
            },
          ],
        };
      }
    }

    // 4. Check RBAC action (matched rule or default posture).
    const effectiveAction: PolicyAction = rule?.action ?? this.config.defaultAction;
    if (effectiveAction === 'deny') {
      return {
        allowed: false,
        action: 'deny',
        decision: 'DENY',
        matchedRule,
        findings: [
          {
            ruleId: 'policy:tool_denied',
            category: 'policy',
            severity: 'HIGH',
            message: matchedRule
              ? `Tool "${toolName}" denied by rule "${matchedRule}"`
              : `Tool "${toolName}" denied by defaultAction policy`,
          },
        ],
      };
    }

    // 5. Recursively evaluate explicit argument constraints and default path traversal guardrails.
    const findings: ScannerFinding[] = [];
    const ruleArgs = rule ? this.compiledRuleArgs.get(rule) : undefined;
    const seen = new WeakSet<object>();

    for (const argName of Object.keys(args)) {
      this.inspectArgsRecursive(
        args[argName],
        argName,
        argName,
        toolName,
        ruleArgs,
        [],
        undefined,
        findings,
        seen,
        0
      );
    }

    if (findings.length > 0) {
      return {
        allowed: false,
        action: 'deny',
        decision: 'DENY',
        matchedRule,
        findings,
      };
    }

    if (hasRateLimit) {
      this.rateLimiter.record(sessionId, toolName);
    }

    if (effectiveAction === 'redact') {
      return {
        allowed: true,
        action: 'redact',
        decision: 'REDACTED',
        matchedRule,
        findings: [],
      };
    }

    return {
      allowed: true,
      action: 'allow',
      decision: 'ALLOW',
      matchedRule,
      findings: [],
    };
  }

  public evaluateResourceRead(uri: string): PolicyEvaluationResult {
    const { normalized, hasTraversal } = normalizeResourceUri(uri);
    const preview = truncatePreview(uri);

    if (hasTraversal) {
      return {
        allowed: false,
        action: 'deny',
        decision: 'DENY',
        findings: [
          {
            ruleId: 'policy:resource_path_traversal',
            category: 'policy',
            severity: 'HIGH',
            message: `Blocked path traversal attempt in resource URI "${preview}"`,
            path: 'uri',
            matchPreview: preview,
          },
        ],
      };
    }

    const resources = this.config.resources;
    const denyPatterns = resources?.deny ?? [];
    for (const pattern of denyPatterns) {
      if (matchGlob(normalizeResourcePattern(pattern), normalized)) {
        return {
          allowed: false,
          action: 'deny',
          decision: 'DENY',
          matchedRule: pattern,
          findings: [
            {
              ruleId: 'policy:resource_denied',
              category: 'policy',
              severity: 'HIGH',
              message: `Resource URI "${preview}" denied by pattern "${pattern}"`,
              path: 'uri',
              matchPreview: preview,
            },
          ],
        };
      }
    }

    const allowPatterns = resources?.allow;
    if (allowPatterns && allowPatterns.length > 0) {
      const matchedAllow = allowPatterns.find((pattern) =>
        matchGlob(normalizeResourcePattern(pattern), normalized)
      );
      if (matchedAllow !== undefined) {
        return {
          allowed: true,
          action: 'allow',
          decision: 'ALLOW',
          matchedRule: matchedAllow,
          findings: [],
        };
      }
      return {
        allowed: false,
        action: 'deny',
        decision: 'DENY',
        findings: [
          {
            ruleId: 'policy:resource_not_allowed',
            category: 'policy',
            severity: 'HIGH',
            message: `Resource URI "${preview}" did not match any allowed resource pattern`,
            path: 'uri',
            matchPreview: preview,
          },
        ],
      };
    }

    const fallback = resources?.defaultAction ?? this.config.defaultAction;
    if (fallback === 'deny') {
      return {
        allowed: false,
        action: 'deny',
        decision: 'DENY',
        findings: [
          {
            ruleId: 'policy:resource_default_deny',
            category: 'policy',
            severity: 'MEDIUM',
            message: `Resource URI "${preview}" denied by defaultAction policy`,
            path: 'uri',
            matchPreview: preview,
          },
        ],
      };
    }

    return {
      allowed: true,
      action: 'allow',
      decision: 'ALLOW',
      findings: [],
    };
  }
}
