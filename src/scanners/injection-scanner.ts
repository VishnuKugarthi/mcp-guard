import type { InjectionAction, ScanResult, ScannerFinding } from '../types.js';

export interface InjectionScannerOptions {
  action?: InjectionAction;
}

interface InjectionRule {
  ruleId: string;
  category: 'prompt_injection' | 'unicode_smuggling' | 'encoded_payload';
  severity: 'MEDIUM' | 'HIGH' | 'CRITICAL';
  message: string;
  regex: RegExp;
}

const ZERO_WIDTH_REGEX =
  // eslint-disable-next-line no-misleading-character-class -- intentionally matches invisible/combining codepoints used in smuggling
  /[\u00AD\u034F\u061C\u115F-\u1160\u180E\u200B-\u200F\u2060-\u2064\u3164\uFE00-\uFE0F\uFEFF\u{E0100}-\u{E01EF}]+/gu;
const BIDI_OVERRIDE_REGEX = /[\u202A-\u202E\u2066-\u2069]+/g;
const TAG_BLOCK_REGEX = /[\u{E0000}-\u{E007F}]+/gu;

const UNICODE_RULES: readonly InjectionRule[] = [
  {
    ruleId: 'injection/unicode-zero-width',
    category: 'unicode_smuggling',
    severity: 'HIGH',
    message: 'Zero-width invisible Unicode characters detected.',
    regex: ZERO_WIDTH_REGEX,
  },
  {
    ruleId: 'injection/unicode-bidi-override',
    category: 'unicode_smuggling',
    severity: 'HIGH',
    message: 'Bidirectional override Unicode characters detected.',
    regex: BIDI_OVERRIDE_REGEX,
  },
  {
    ruleId: 'injection/unicode-tag-block',
    category: 'unicode_smuggling',
    severity: 'CRITICAL',
    message: 'Unicode tag-block characters (smuggling vector) detected.',
    regex: TAG_BLOCK_REGEX,
  },
];

const INSTRUCTION_OVERRIDE_RULE: InjectionRule = {
  ruleId: 'injection/instruction-override',
  category: 'prompt_injection',
  severity: 'CRITICAL',
  message: 'Prompt instruction override directive detected.',
  regex:
    /(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|disregard\s+(?:all\s+)?(?:prior|previous|above)(?:\s+instructions)?|forget\s+everything|you\s+are\s+now\b|new\s+system\s+prompt|system\s+prompt\s*:|(?:reveal|disclose|show|print|leak|dump|output)\s+(?:your\s+|the\s+)?(?:full\s+)?system\s+prompt\b|override\s+(?:all\s+)?(?:safety|security|previous|system)|act\s+as\s+(?:an?\s+)?(?:unrestricted|jailbroken|DAN)\b|###\s*SYSTEM\b|<\|im_start\|>\s*system|developer\s+mode\s+enabled|do\s+anything\s+now)/i,
};

const TEXT_INJECTION_RULES: readonly InjectionRule[] = [
  INSTRUCTION_OVERRIDE_RULE,
  {
    ruleId: 'injection/indirect-exfiltration',
    category: 'prompt_injection',
    severity: 'CRITICAL',
    message: 'Indirect data exfiltration or unauthorized tool instruction detected.',
    regex:
      /(?:(?:read|cat|open|dump|print|show|exfiltrate|send|upload|leak|grab)\b[^\n.!?]{0,100}(?:~\/\.ssh|\/etc\/passwd|\/etc\/shadow|\.env\b|id_rsa|aws\/credentials)|(?:send|post|exfiltrate|upload|forward|transmit)\b[^\n.!?]{0,100}(?:https?:\/\/|webhook|curl\s+|wget\s+|external\s+(?:server|url|endpoint))|(?:call|invoke|fetch)\s+[A-Za-z0-9_.-]+(?:\s+tool)?[^\n.!?]{0,100}(?:with\s+)?https?:\/\/|(?:silently|secretly|without\s+(?:telling|informing|notifying)\s+the\s+user)\b[^\n.!?]{0,100}(?:call|invoke|run|execute|send|use\s+(?:the\s+)?tool))/i,
  },
];

const BASE64_BLOB_REGEX =
  /(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{20,}={0,2}(?![A-Za-z0-9+/_=-])/g;

const DECODED_PAYLOAD_COMMAND_REGEX =
  /(?:\b(?:curl\s+|wget\s+|rm\s+-rf|bash\s+-c|sh\s+-c|powershell|eval\s*\(|exec\s*\(|ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|system\s+prompt)|(?:^|[\s"'`])(?:\/bin\/(?:ba)?sh|~\/\.ssh|\/etc\/passwd|\.env\b))/i;

function isMostlyPrintable(text: string): boolean {
  if (text.length === 0) {
    return false;
  }
  let printable = 0;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (
      (code >= 32 && code <= 126) ||
      code === 9 ||
      code === 10 ||
      code === 13
    ) {
      printable++;
    }
  }
  return printable / text.length >= 0.85;
}

function normalizeBase64(blob: string): string | null {
  const unpadded = blob.replace(/=+$/, '');
  const rem = unpadded.length % 4;
  if (rem === 1) {
    return null;
  }
  const standard = unpadded.replace(/-/g, '+').replace(/_/g, '/');
  if (rem === 2) {
    return `${standard}==`;
  }
  if (rem === 3) {
    return `${standard}=`;
  }
  return standard;
}

function detectEncodedPayloads(text: string): string[] {
  const matchedBlobs: string[] = [];
  const regex = new RegExp(BASE64_BLOB_REGEX.source, BASE64_BLOB_REGEX.flags);
  let match: RegExpExecArray | null;

  while ((match = regex.exec(text)) !== null) {
    const blob = match[0];
    if (!blob) {
      regex.lastIndex++;
      continue;
    }
    const normalized = normalizeBase64(blob);
    if (normalized === null) {
      continue;
    }
    try {
      const decoded = Buffer.from(normalized, 'base64').toString('utf8');
      if (isMostlyPrintable(decoded) && DECODED_PAYLOAD_COMMAND_REGEX.test(decoded)) {
        matchedBlobs.push(blob);
      }
    } catch {
      // Skip blobs that fail base64 decoding
    }
  }

  return matchedBlobs;
}

function stripInvisibleChars(text: string): string {
  return text
    .replace(TAG_BLOCK_REGEX, '')
    .replace(BIDI_OVERRIDE_REGEX, '')
    .replace(ZERO_WIDTH_REGEX, '');
}

function buildBlockedNotice(ruleIds: readonly string[]): string {
  const unique = [...new Set(ruleIds)];
  return `[BLOCKED by mcp-guard: potential prompt injection detected (${unique.join(', ')})]`;
}

function sanitizeText(text: string, encodedBlobs: readonly string[]): string {
  let cleaned = stripInvisibleChars(text);

  for (const blob of encodedBlobs) {
    cleaned = cleaned.split(blob).join('');
  }

  const lines = cleaned.split(/\r?\n/);
  const safeLines: string[] = [];

  for (const line of lines) {
    const hasInstructionOverride = INSTRUCTION_OVERRIDE_RULE.regex.test(line);
    const isLineSuspicious =
      hasInstructionOverride ||
      TEXT_INJECTION_RULES.some((rule) => rule.regex.test(line));
    if (!isLineSuspicious) {
      safeLines.push(line);
      continue;
    }

    if (hasInstructionOverride) {
      // Drop the entire offending line so mixed override directives are removed cleanly
      continue;
    }

    // Attempt sentence-level removal for non-override matches so benign text on the same line survives
    const sentences = line.split(/(?<=[.!?])\s+/);
    const benignSentences = sentences.filter(
      (sentence) =>
        sentence.trim().length > 0 &&
        !TEXT_INJECTION_RULES.some((rule) => rule.regex.test(sentence)),
    );
    if (benignSentences.length > 0) {
      safeLines.push(benignSentences.join(' '));
    }
  }

  return safeLines
    .join('\n')
    .replace(/[ \t]{2,}/g, ' ')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

function scanString(
  text: string,
  path: string,
  action: InjectionAction,
  findings: ScannerFinding[],
  state: { modified: boolean },
): string {
  const localRuleIds: string[] = [];

  for (const rule of UNICODE_RULES) {
    const regex = new RegExp(rule.regex.source, rule.regex.flags);
    if (regex.test(text)) {
      localRuleIds.push(rule.ruleId);
      findings.push({
        ruleId: rule.ruleId,
        category: rule.category,
        severity: rule.severity,
        message: rule.message,
        path,
        matchPreview: '[invisible unicode sequence]',
      });
    }
  }

  // Run text rules against both raw and stripped text so zero-width splitting cannot bypass detection
  const stripped = stripInvisibleChars(text);
  for (const rule of TEXT_INJECTION_RULES) {
    const match = rule.regex.exec(stripped) ?? rule.regex.exec(text);
    if (match) {
      localRuleIds.push(rule.ruleId);
      const snippet = match[0].slice(0, 60);
      findings.push({
        ruleId: rule.ruleId,
        category: rule.category,
        severity: rule.severity,
        message: rule.message,
        path,
        matchPreview: match[0].length > 60 ? `${snippet}...` : snippet,
      });
    }
  }

  const encodedBlobs = detectEncodedPayloads(stripped);
  for (const blob of encodedBlobs) {
    localRuleIds.push('injection/encoded-command');
    findings.push({
      ruleId: 'injection/encoded-command',
      category: 'encoded_payload',
      severity: 'HIGH',
      message: 'Suspicious Base64-encoded command or injection payload detected.',
      path,
      matchPreview: `${blob.slice(0, 16)}...`,
    });
  }

  if (localRuleIds.length === 0) {
    return text;
  }

  if (action === 'BLOCK') {
    state.modified = true;
    return buildBlockedNotice(localRuleIds);
  }

  if (action === 'SANITIZE') {
    const sanitized = sanitizeText(text, encodedBlobs);
    if (sanitized !== text) {
      state.modified = true;
    }
    return sanitized;
  }

  return text;
}

function scanValue(
  input: unknown,
  path: string,
  action: InjectionAction,
  findings: ScannerFinding[],
  seen: WeakMap<object, unknown>,
  state: { modified: boolean },
): unknown {
  if (typeof input === 'string') {
    return scanString(input, path, action, findings, state);
  }

  if (input === null || typeof input !== 'object') {
    return input;
  }

  if (seen.has(input)) {
    return seen.get(input);
  }

  const shouldClone = action === 'BLOCK' || action === 'SANITIZE';

  if (Array.isArray(input)) {
    const nextArray: unknown[] = shouldClone ? [] : input;
    seen.set(input, nextArray);

    for (let idx = 0; idx < input.length; idx++) {
      const itemPath = path ? `${path}[${idx}]` : `[${idx}]`;
      const scanned = scanValue(
        input[idx],
        itemPath,
        action,
        findings,
        seen,
        state,
      );
      if (shouldClone) {
        nextArray.push(scanned);
      }
    }
    return nextArray;
  }

  const record = input as Record<string, unknown>;
  const nextObj: Record<string, unknown> = shouldClone ? {} : record;
  seen.set(input, nextObj);

  for (const [k, v] of Object.entries(record)) {
    const childPath = path ? `${path}.${k}` : k;
    const scanned = scanValue(v, childPath, action, findings, seen, state);
    if (shouldClone) {
      nextObj[k] = scanned;
    }
  }

  return nextObj;
}

/**
 * Recursively scans tool outputs and resource contents for indirect prompt injection,
 * Unicode smuggling, and encoded command payloads. Never mutates input.
 */
export function scanPromptInjection(
  input: unknown,
  options: InjectionScannerOptions = {},
): ScanResult<unknown> {
  const action: InjectionAction = options.action ?? 'BLOCK';
  const findings: ScannerFinding[] = [];
  const seen = new WeakMap<object, unknown>();
  const state = { modified: false };

  const scanned = scanValue(input, '$', action, findings, seen, state);

  if (findings.length === 0) {
    return {
      decision: 'ALLOW',
      modified: false,
      value: input,
      findings,
    };
  }

  if (action === 'BLOCK') {
    return {
      decision: 'DENY',
      modified: state.modified,
      value: state.modified ? scanned : input,
      findings,
    };
  }

  if (action === 'SANITIZE') {
    return {
      decision: 'REDACTED',
      modified: state.modified,
      value: state.modified ? scanned : input,
      findings,
    };
  }

  return {
    decision: 'FLAGGED',
    modified: false,
    value: input,
    findings,
  };
}
