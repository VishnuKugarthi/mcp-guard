import { readFileSync } from 'node:fs';
import yaml from 'js-yaml';
import { z } from 'zod';

function isMultiRepeatQuantifier(pattern: string, startIndex: number): {
  isRepeating: boolean;
  endIndex: number;
} {
  const ch = pattern[startIndex];
  if (ch === '+' || ch === '*') {
    return { isRepeating: true, endIndex: startIndex };
  }
  if (ch === '{') {
    const slice = pattern.slice(startIndex);
    const match = /^\{(\d+)(?:,(\d*))?\}/.exec(slice);
    if (match) {
      const min = Number.parseInt(match[1] ?? '0', 10);
      const maxStr = match[2];
      const endIndex = startIndex + match[0].length - 1;
      if (maxStr === undefined) {
        return { isRepeating: min > 1, endIndex };
      }
      if (maxStr === '') {
        return { isRepeating: true, endIndex };
      }
      const max = Number.parseInt(maxStr, 10);
      return { isRepeating: max > 1, endIndex };
    }
  }
  return { isRepeating: false, endIndex: startIndex };
}

/**
 * Detects obvious nested-quantifier ReDoS patterns such as (a+)+ or (.*a){10}
 * while skipping escaped characters and character classes.
 */
export function hasUnsafeRegexQuantifiers(pattern: string): boolean {
  const groupStack: Array<{ hasQuantifier: boolean }> = [];
  let inCharClass = false;

  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i];
    if (ch === undefined) {
      continue;
    }

    if (ch === '\\') {
      i += 1;
      continue;
    }

    if (inCharClass) {
      if (ch === ']') {
        inCharClass = false;
      }
      continue;
    }

    if (ch === '[') {
      inCharClass = true;
      continue;
    }

    if (ch === '(') {
      groupStack.push({ hasQuantifier: false });
      continue;
    }

    if (ch === ')') {
      const closed = groupStack.pop();
      if (!closed) {
        continue;
      }
      const next = isMultiRepeatQuantifier(pattern, i + 1);
      if (next.isRepeating) {
        if (closed.hasQuantifier) {
          return true;
        }
        const parent = groupStack[groupStack.length - 1];
        if (parent) {
          parent.hasQuantifier = true;
        }
        i = next.endIndex;
      } else if (closed.hasQuantifier) {
        const parent = groupStack[groupStack.length - 1];
        if (parent) {
          parent.hasQuantifier = true;
        }
      }
      continue;
    }

    const q = isMultiRepeatQuantifier(pattern, i);
    if (q.isRepeating) {
      const top = groupStack[groupStack.length - 1];
      if (top) {
        top.hasQuantifier = true;
      }
      i = q.endIndex;
    }
  }

  return false;
}

export function compilePolicyRegex(pattern: string, flags = ''): RegExp {
  if (hasUnsafeRegexQuantifiers(pattern)) {
    throw new Error(`Unsafe regex pattern with nested quantifiers: ${pattern}`);
  }
  return new RegExp(pattern, flags);
}

const validRegexString = z.string().superRefine((pattern, ctx) => {
  if (hasUnsafeRegexQuantifiers(pattern)) {
    ctx.addIssue({
      code: z.ZodIssueCode.custom,
      message: 'Regex pattern rejected due to unsafe nested quantifiers (ReDoS risk)',
    });
    return;
  }
  try {
    new RegExp(pattern);
  } catch {
    ctx.addIssue({
      code: z.ZodIssueCode.custom,
      message: 'Must be a valid regular expression',
    });
  }
});

export const PolicyActionSchema = z.enum(['allow', 'deny', 'redact']);
export type PolicyAction = z.infer<typeof PolicyActionSchema>;

export const DefaultActionSchema = z.enum(['allow', 'deny']);
export type DefaultAction = z.infer<typeof DefaultActionSchema>;

export const SecretScannerConfigSchema = z.object({
  enabled: z.boolean().default(true),
  action: z.enum(['BLOCK', 'REDACT']).default('REDACT'),
  allowlistPatterns: z.array(validRegexString).optional(),
});

export const InjectionScannerConfigSchema = z.object({
  enabled: z.boolean().default(true),
  action: z.enum(['BLOCK', 'SANITIZE', 'FLAG']).default('FLAG'),
});

export const ToolPoisoningConfigSchema = z.object({
  enabled: z.boolean().default(true),
  blockOnRugPull: z.boolean().default(true),
  lockfilePath: z.string().min(1).optional(),
});

export const DestructiveGuardConfigSchema = z.object({
  enabled: z.boolean().default(false),
  blockDestructiveHints: z.boolean().default(true),
  blockDestructiveArgs: z.boolean().default(true),
  readonlyBlocksWrites: z.boolean().default(true),
  extraDestructiveActions: z.array(z.string()).optional(),
});

export const ScannersConfigSchema = z.object({
  secrets: SecretScannerConfigSchema.optional(),
  injection: InjectionScannerConfigSchema.optional(),
  toolPoisoning: ToolPoisoningConfigSchema.optional(),
  destructiveGuard: DestructiveGuardConfigSchema.optional(),
});
export type ScannersConfig = z.infer<typeof ScannersConfigSchema>;

export const RateLimitsConfigSchema = z.object({
  maxCallsPerMinute: z.number().int().positive().optional(),
  maxCallsPerSession: z.number().int().positive().optional(),
});
export type RateLimitsConfig = z.infer<typeof RateLimitsConfigSchema>;

export const ResourcesConfigSchema = z.object({
  defaultAction: DefaultActionSchema.optional(),
  allow: z.array(z.string().min(1)).optional(),
  deny: z.array(z.string().min(1)).optional(),
});
export type ResourcesConfig = z.infer<typeof ResourcesConfigSchema>;

export const ArgumentConstraintSchema = z.object({
  allow: z.array(validRegexString).optional(),
  deny: z.array(validRegexString).optional(),
  caseInsensitive: z.boolean().optional(),
  allowedDomains: z.array(z.string().min(1)).optional(),
  blockPathTraversal: z.boolean().optional(),
  blockDestructiveSql: z.boolean().optional(),
});
export type ArgumentConstraint = z.infer<typeof ArgumentConstraintSchema>;

export const ToolRuleSchema = z.object({
  tool: z.string().min(1),
  action: PolicyActionSchema,
  description: z.string().optional(),
  roles: z.array(z.string()).optional(),
  arguments: z.record(z.string(), ArgumentConstraintSchema).optional(),
  maxCallsPerMinute: z.number().int().positive().optional(),
  maxCallsPerSession: z.number().int().positive().optional(),
});
export type ToolRule = z.infer<typeof ToolRuleSchema>;

export const RolePolicySchema = z.object({
  description: z.string().optional(),
  defaultAction: DefaultActionSchema.optional(),
  allow: z.array(z.string()).optional(),
  deny: z.array(z.string()).optional(),
});
export type RolePolicy = z.infer<typeof RolePolicySchema>;

export const PolicyConfigSchema = z.object({
  version: z.string().default('1'),
  defaultAction: DefaultActionSchema.default('allow'),
  scanners: ScannersConfigSchema.optional(),
  rateLimits: RateLimitsConfigSchema.optional(),
  resources: ResourcesConfigSchema.optional(),
  roles: z.record(z.string(), RolePolicySchema).optional(),
  rules: z.array(ToolRuleSchema).default([]),
});
export type PolicyConfig = z.infer<typeof PolicyConfigSchema>;

export interface PolicyValidationError {
  path: string;
  message: string;
}

export type PolicyValidationResult =
  | { valid: true; policy: PolicyConfig }
  | { valid: false; errors: PolicyValidationError[] };

export function validatePolicyYaml(yamlContent: string): PolicyValidationResult {
  let raw: unknown;
  try {
    raw = yaml.load(yamlContent);
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Invalid YAML syntax';
    return {
      valid: false,
      errors: [{ path: '<root>', message }],
    };
  }

  if (raw === null || raw === undefined) {
    return {
      valid: false,
      errors: [{ path: '<root>', message: 'Policy document cannot be empty' }],
    };
  }

  if (typeof raw !== 'object' || Array.isArray(raw)) {
    return {
      valid: false,
      errors: [{ path: '<root>', message: 'Policy document must be a YAML mapping/object' }],
    };
  }

  const parsed = PolicyConfigSchema.safeParse(raw);
  if (!parsed.success) {
    return {
      valid: false,
      errors: parsed.error.issues.map((issue) => ({
        path: issue.path.length > 0 ? issue.path.join('.') : '<root>',
        message: issue.message,
      })),
    };
  }

  return { valid: true, policy: parsed.data };
}

export function parsePolicyYaml(yamlContent: string): PolicyConfig {
  const result = validatePolicyYaml(yamlContent);
  if (!result.valid) {
    const summary = result.errors.map((e) => `${e.path}: ${e.message}`).join('; ');
    throw new Error(`Invalid policy YAML: ${summary}`);
  }
  return result.policy;
}

export function loadPolicyFromFile(filePath: string): PolicyConfig {
  const content = readFileSync(filePath, 'utf8');
  return parsePolicyYaml(content);
}

export function createDefaultPolicy(): PolicyConfig {
  return {
    version: '1',
    defaultAction: 'allow',
    scanners: {
      secrets: {
        enabled: true,
        action: 'REDACT',
      },
      injection: {
        enabled: true,
        action: 'FLAG',
      },
      toolPoisoning: {
        enabled: true,
        blockOnRugPull: true,
        lockfilePath: 'mcp-guard.lock.json',
      },
    },
    rateLimits: {
      maxCallsPerMinute: 60,
      maxCallsPerSession: 500,
    },
    resources: {
      defaultAction: 'allow',
    },
    rules: [],
  };
}
