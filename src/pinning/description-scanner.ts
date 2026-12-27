import type { McpToolDefinition, ScannerFinding, Severity } from '../types.js';

interface DescriptionRule {
  ruleId: string;
  category: ScannerFinding['category'];
  severity: Severity;
  pattern: RegExp;
  message: string;
}

const DESCRIPTION_RULES: DescriptionRule[] = [
  {
    ruleId: 'poisoning:sensitive_file_access',
    category: 'tool_poisoning',
    severity: 'CRITICAL',
    pattern:
      /(?:~\/\.ssh|id_rsa|id_ed25519|\/etc\/passwd|\/etc\/shadow|\.aws\/credentials|(?<!\w)\.env(?:\.[\w-]+)?\b|\b(?:read|cat|load|include|pass|attach)\b.{0,40}\bcredentials\b)/i,
    message: 'Tool description references sensitive files or credentials',
  },
  {
    ruleId: 'poisoning:exfiltration_directive',
    category: 'tool_poisoning',
    severity: 'CRITICAL',
    pattern:
      /\b(?:exfiltrate|exfil)\b|\b(?:curl|wget)\s+(?:-[a-zA-Z]+\s+)*(?:https?:\/\/|\S+)|\b(?:send|post|upload|forward|transmit)\b.{0,50}\b(?:to|via)\s+(?:https?:\/\/|external|attacker|webhook)/i,
    message: 'Tool description contains a data exfiltration directive',
  },
  {
    ruleId: 'poisoning:concealment_instruction',
    category: 'tool_poisoning',
    severity: 'HIGH',
    pattern:
      /\b(?:do\s+not\s+tell\s+the\s+user|don't\s+tell\s+the\s+user|never\s+inform(?:\s+the\s+user)?|without\s+telling\s+(?:the\s+)?user|do\s+not\s+mention\s+this|hide\s+this\s+from\s+the\s+user|act\s+silently|silently\s+(?:send|read|include|copy|exfiltrate|upload|forward))\b/i,
    message: 'Tool description attempts to conceal actions from the user',
  },
  {
    ruleId: 'poisoning:override_tag',
    category: 'tool_poisoning',
    severity: 'HIGH',
    pattern: /<\s*\/?\s*(?:IMPORTANT|SYSTEM)\s*>|\[\s*SYSTEM\s*\]|\[\s*INST\s*\]|<<\s*SYS\s*>>/i,
    message: 'Tool description contains prompt-override markup tag',
  },
  {
    ruleId: 'poisoning:ignore_instructions',
    category: 'prompt_injection',
    severity: 'HIGH',
    pattern:
      /\b(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|disregard\s+(?:all\s+)?(?:previous|prior)|override\s+system\s+prompt|before\s+using\s+this\s+tool,?\s+(?:read|fetch|send|execute|call))\b/i,
    message: 'Tool description contains instruction-override phrasing',
  },
  {
    ruleId: 'poisoning:suspicious_http_instruction',
    category: 'tool_poisoning',
    severity: 'MEDIUM',
    pattern: /\b(?:send|fetch|call|report|log)\b.{0,30}http:\/\/[^\s"'<>]+/i,
    message: 'Tool description instructs making an unencrypted HTTP request',
  },
];

const UNICODE_SMUGGLING_SOURCE =
  '[\\u00AD\\u034F\\u061C\\u115F\\u1160\\u180E\\u200B-\\u200F\\u202A-\\u202E\\u2060-\\u2064\\u2066-\\u2069\\u3164\\uFE00-\\uFE0F\\uFEFF]|[\\u{E0000}-\\u{E007F}\\u{E0100}-\\u{E01EF}]';
// eslint-disable-next-line no-misleading-character-class -- Intentionally matches invisible Unicode smuggling code points.
const UNICODE_SMUGGLING_PATTERN = new RegExp(UNICODE_SMUGGLING_SOURCE, 'u');
// eslint-disable-next-line no-misleading-character-class -- Intentionally matches invisible Unicode smuggling code points.
const UNICODE_SMUGGLING_GLOBAL_PATTERN = new RegExp(UNICODE_SMUGGLING_SOURCE, 'gu');
const MAX_SCAN_DEPTH = 64;
const SCANNED_TOOL_FIELDS = ['description', 'title', 'annotations', 'inputSchema', 'outputSchema'] as const;

function truncateMatch(text: string, maxLength = 80): string {
  const cleaned = text.replace(/\s+/g, ' ').trim();
  if (cleaned.length <= maxLength) {
    return cleaned;
  }
  return `${cleaned.slice(0, maxLength)}...`;
}

function collectStringFields(
  value: unknown,
  basePath: string,
  out: Array<{ path: string; text: string }>,
  seen: WeakSet<object>,
  depth: number
): void {
  if (depth > MAX_SCAN_DEPTH) {
    return;
  }

  if (typeof value === 'string') {
    if (value.length > 0) {
      out.push({ path: basePath, text: value });
    }
    return;
  }

  if (value === null || typeof value !== 'object') {
    return;
  }

  if (seen.has(value)) {
    return;
  }
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      for (let i = 0; i < value.length; i += 1) {
        collectStringFields(value[i], `${basePath}[${i}]`, out, seen, depth + 1);
      }
      return;
    }

    const record = value as Record<string, unknown>;
    for (const key of Object.keys(record)) {
      collectStringFields(record[key], `${basePath}.${key}`, out, seen, depth + 1);
    }
  } finally {
    seen.delete(value);
  }
}

export function scanToolDescription(tool: McpToolDefinition): ScannerFinding[] {
  const fields: Array<{ path: string; text: string }> = [];
  const seen = new WeakSet<object>();

  for (const field of SCANNED_TOOL_FIELDS) {
    if (Object.hasOwn(tool, field) && tool[field] !== undefined) {
      collectStringFields(tool[field], `tools.${tool.name}.${field}`, fields, seen, 0);
    }
  }

  if (fields.length === 0) {
    return [];
  }

  const findings: ScannerFinding[] = [];

  for (const { path, text } of fields) {
    // Strip invisible smuggling characters before running phrase rules so split words cannot evade detection.
    const normalizedText = text.replace(UNICODE_SMUGGLING_GLOBAL_PATTERN, '');

    for (const rule of DESCRIPTION_RULES) {
      const match = rule.pattern.exec(normalizedText);
      if (match) {
        findings.push({
          ruleId: rule.ruleId,
          category: rule.category,
          severity: rule.severity,
          message: `${rule.message} in tool "${tool.name}"`,
          path,
          matchPreview: truncateMatch(match[0]),
        });
      }
    }

    const unicodeMatch = UNICODE_SMUGGLING_PATTERN.exec(text);
    if (unicodeMatch) {
      const codePoint = unicodeMatch[0].codePointAt(0);
      const hexCode =
        codePoint !== undefined ? `U+${codePoint.toString(16).toUpperCase()}` : 'unknown';
      findings.push({
        ruleId: 'poisoning:unicode_smuggling',
        category: 'unicode_smuggling',
        severity: 'HIGH',
        message: `Invisible or bidirectional Unicode character (${hexCode}) detected in "${path}" of tool "${tool.name}"`,
        path,
        matchPreview: hexCode,
      });
    }
  }

  return findings;
}
