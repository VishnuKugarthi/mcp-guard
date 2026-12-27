import type { ScanResult, ScannerFinding, SecretAction } from '../types.js';

export const REDACTION_PLACEHOLDER = '[REDACTED_SECRET]';

export interface SecretScannerOptions {
  action?: SecretAction;
  allowlistPatterns?: string[];
  entropyThreshold?: number;
}

interface PatternRule {
  ruleId: string;
  category: 'secret' | 'pii';
  severity: 'MEDIUM' | 'HIGH' | 'CRITICAL';
  message: string;
  regex: RegExp;
  validator?: (match: string) => boolean;
}

const DEFAULT_ENTROPY_THRESHOLD = 4.2;
const HEX_ENTROPY_THRESHOLD = 3.5;
const MIN_HIGH_ENTROPY_LENGTH = 24;
const HEX_SECRET_REGEX = /^[a-fA-F0-9]{32,}$/;

const SUSPICIOUS_KEY_REGEX =
  /(?:token|secret|password|passwd|pwd|api[-_]?key|auth(?:orization)?|credential|access[-_]?key|client[-_]?secret)/i;

/**
 * Validates an International Bank Account Number (IBAN) using the ISO 13616 mod-97 check.
 */
export function isValidIban(candidate: string): boolean {
  const normalized = candidate.replace(/[\s-]+/g, '').toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(normalized)) {
    return false;
  }

  const rearranged = normalized.slice(4) + normalized.slice(0, 4);
  let remainder = 0;

  for (let i = 0; i < rearranged.length; i++) {
    const code = rearranged.charCodeAt(i);
    if (code >= 48 && code <= 57) {
      remainder = (remainder * 10 + (code - 48)) % 97;
    } else if (code >= 65 && code <= 90) {
      const value = code - 55;
      remainder = (remainder * 100 + value) % 97;
    } else {
      return false;
    }
  }

  return remainder === 1;
}

/**
 * Calculates the Shannon entropy (bits per character) of a string.
 */
export function calculateShannonEntropy(value: string): number {
  if (value.length === 0) {
    return 0;
  }

  const counts = new Map<string, number>();
  for (let i = 0; i < value.length; i++) {
    const ch = value[i];
    if (ch !== undefined) {
      counts.set(ch, (counts.get(ch) ?? 0) + 1);
    }
  }

  let entropy = 0;
  const len = value.length;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }

  return entropy;
}

/**
 * Masks a matched secret or PII value so raw sensitive data is never emitted in findings.
 */
export function maskPreview(value: string): string {
  const trimmed = value.trim();
  if (trimmed.length <= 4) {
    return '[REDACTED]';
  }
  return `${trimmed.slice(0, 4)}...`;
}

const PATTERN_RULES: readonly PatternRule[] = [
  {
    ruleId: 'secret/private-key',
    category: 'secret',
    severity: 'CRITICAL',
    message: 'Private cryptographic key material detected.',
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----/g,
  },
  {
    ruleId: 'secret/anthropic-key',
    category: 'secret',
    severity: 'CRITICAL',
    message: 'Anthropic API key detected.',
    regex: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g,
  },
  {
    ruleId: 'secret/openai-key',
    category: 'secret',
    severity: 'CRITICAL',
    message: 'OpenAI API key detected.',
    regex: /\bsk-(?!ant-)(?:proj-)?[A-Za-z0-9_-]{20,}\b/g,
  },
  {
    ruleId: 'secret/aws-access-key',
    category: 'secret',
    severity: 'CRITICAL',
    message: 'AWS access key identifier detected.',
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  },
  {
    ruleId: 'secret/github-token',
    category: 'secret',
    severity: 'CRITICAL',
    message: 'GitHub personal access token detected.',
    regex: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b/g,
  },
  {
    ruleId: 'secret/jwt',
    category: 'secret',
    severity: 'HIGH',
    message: 'JSON Web Token (JWT) detected.',
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  },
  {
    ruleId: 'pii/eu-iban',
    category: 'pii',
    severity: 'HIGH',
    message: 'Valid IBAN account identifier detected.',
    regex: /\b[A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]{4}){2,7}(?:[ -]?[A-Z0-9]{1,4})?\b/gi,
    validator: isValidIban,
  },
  {
    ruleId: 'pii/ssn',
    category: 'pii',
    severity: 'HIGH',
    message: 'US Social Security Number (SSN) detected.',
    regex: /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g,
  },
  {
    ruleId: 'pii/email',
    category: 'pii',
    severity: 'MEDIUM',
    message: 'Email address detected.',
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
  },
];

function compileAllowlist(patterns?: string[]): RegExp[] {
  if (!patterns || patterns.length === 0) {
    return [];
  }
  const compiled: RegExp[] = [];
  for (const pattern of patterns) {
    try {
      compiled.push(new RegExp(pattern, 'i'));
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      throw new Error(`Invalid allowlist regex pattern "${pattern}": ${detail}`, {
        cause: err,
      });
    }
  }
  return compiled;
}

function isAllowlisted(value: string, allowlist: readonly RegExp[]): boolean {
  for (const regex of allowlist) {
    if (regex.test(value)) {
      return true;
    }
  }
  return false;
}

interface RedactionSpan {
  start: number;
  end: number;
}

function mergeSpans(spans: readonly RedactionSpan[]): RedactionSpan[] {
  if (spans.length <= 1) {
    return [...spans];
  }
  const sorted = [...spans].sort((a, b) => a.start - b.start || b.end - a.end);
  const first = sorted[0];
  if (!first) {
    return [];
  }
  const merged: RedactionSpan[] = [{ start: first.start, end: first.end }];
  for (let i = 1; i < sorted.length; i++) {
    const curr = sorted[i];
    const last = merged[merged.length - 1];
    if (!curr || !last) {
      continue;
    }
    if (curr.start < last.end) {
      if (curr.end > last.end) {
        last.end = curr.end;
      }
    } else {
      merged.push({ start: curr.start, end: curr.end });
    }
  }
  return merged;
}

function getUnmatchedSegments(
  length: number,
  covered: readonly RedactionSpan[],
): RedactionSpan[] {
  const segments: RedactionSpan[] = [];
  let cursor = 0;
  for (const span of covered) {
    if (span.start > cursor) {
      segments.push({ start: cursor, end: span.start });
    }
    if (span.end > cursor) {
      cursor = span.end;
    }
  }
  if (cursor < length) {
    segments.push({ start: cursor, end: length });
  }
  return segments;
}

function trimEdgeDelimiters(
  token: string,
  offset: number,
): { value: string; start: number; end: number } {
  let left = 0;
  let right = token.length;
  const delim = /[,;:"'()[\]{}]/;
  while (left < right) {
    const ch = token[left];
    if (ch !== undefined && delim.test(ch)) {
      left++;
    } else {
      break;
    }
  }
  while (right > left) {
    const ch = token[right - 1];
    if (ch !== undefined && delim.test(ch)) {
      right--;
    } else {
      break;
    }
  }
  return {
    value: token.slice(left, right),
    start: offset + left,
    end: offset + right,
  };
}

function scanString(
  text: string,
  path: string,
  keyName: string | undefined,
  action: SecretAction,
  allowlist: readonly RegExp[],
  entropyThreshold: number,
  findings: ScannerFinding[],
  state: { modified: boolean },
): string {
  const rawSpans: RedactionSpan[] = [];

  for (const rule of PATTERN_RULES) {
    const regex = new RegExp(rule.regex.source, rule.regex.flags);
    let match: RegExpExecArray | null;

    while ((match = regex.exec(text)) !== null) {
      const raw = match[0];
      if (!raw) {
        regex.lastIndex++;
        continue;
      }
      if (isAllowlisted(raw, allowlist)) {
        continue;
      }
      if (rule.validator && !rule.validator(raw)) {
        continue;
      }

      const start = match.index;
      const end = start + raw.length;
      const contained = rawSpans.some(
        (existing) => start >= existing.start && end <= existing.end,
      );
      if (contained) {
        continue;
      }

      rawSpans.push({ start, end });
      findings.push({
        ruleId: rule.ruleId,
        category: rule.category,
        severity: rule.severity,
        message: rule.message,
        path,
        matchPreview: maskPreview(raw),
      });
    }
  }

  const patternMerged = mergeSpans(rawSpans);

  if (keyName !== undefined && SUSPICIOUS_KEY_REGEX.test(keyName)) {
    const unmatched = getUnmatchedSegments(text.length, patternMerged);
    for (const seg of unmatched) {
      const segmentText = text.slice(seg.start, seg.end);
      const tokenRegex = /\S+/g;
      let tokenMatch: RegExpExecArray | null;

      while ((tokenMatch = tokenRegex.exec(segmentText)) !== null) {
        const rawToken = tokenMatch[0];
        if (!rawToken) {
          tokenRegex.lastIndex++;
          continue;
        }

        let candidate = rawToken;
        let candidateOffset = seg.start + tokenMatch.index;
        const eqMatch = /^([A-Za-z0-9_.-]{1,32}=)(.+)$/.exec(rawToken);
        if (
          eqMatch &&
          eqMatch[1] !== undefined &&
          eqMatch[2] !== undefined &&
          eqMatch[2].length >= MIN_HIGH_ENTROPY_LENGTH &&
          !eqMatch[2].startsWith('=')
        ) {
          candidate = eqMatch[2];
          candidateOffset += eqMatch[1].length;
        }

        const trimmed = trimEdgeDelimiters(candidate, candidateOffset);
        if (
          trimmed.value.length < MIN_HIGH_ENTROPY_LENGTH ||
          isAllowlisted(trimmed.value, allowlist) ||
          trimmed.value === REDACTION_PLACEHOLDER
        ) {
          continue;
        }

        const entropy = calculateShannonEntropy(trimmed.value);
        const effectiveThreshold = HEX_SECRET_REGEX.test(trimmed.value)
          ? Math.min(entropyThreshold, HEX_ENTROPY_THRESHOLD)
          : entropyThreshold;

        if (entropy >= effectiveThreshold) {
          rawSpans.push({ start: trimmed.start, end: trimmed.end });
          findings.push({
            ruleId: 'secret/high-entropy',
            category: 'secret',
            severity: 'HIGH',
            message: `High-entropy secret value detected (entropy ${entropy.toFixed(2)}).`,
            path,
            matchPreview: maskPreview(trimmed.value),
          });
        }
      }
    }
  }

  if (action !== 'REDACT' || rawSpans.length === 0) {
    return text;
  }

  const merged = mergeSpans(rawSpans);
  let out = '';
  let cursor = 0;
  for (const span of merged) {
    out += text.slice(cursor, span.start) + REDACTION_PLACEHOLDER;
    cursor = span.end;
  }
  out += text.slice(cursor);

  if (out !== text) {
    state.modified = true;
  }
  return out;
}

function scanValue(
  input: unknown,
  path: string,
  keyName: string | undefined,
  action: SecretAction,
  allowlist: readonly RegExp[],
  entropyThreshold: number,
  findings: ScannerFinding[],
  seen: WeakMap<object, unknown>,
  state: { modified: boolean },
): unknown {
  if (typeof input === 'string') {
    return scanString(
      input,
      path,
      keyName,
      action,
      allowlist,
      entropyThreshold,
      findings,
      state,
    );
  }

  if (input === null || typeof input !== 'object') {
    return input;
  }

  if (seen.has(input)) {
    return seen.get(input);
  }

  const shouldClone = action === 'REDACT';

  if (Array.isArray(input)) {
    const nextArray: unknown[] = shouldClone ? [] : input;
    seen.set(input, nextArray);

    for (let idx = 0; idx < input.length; idx++) {
      const itemPath = path ? `${path}[${idx}]` : `[${idx}]`;
      const scanned = scanValue(
        input[idx],
        itemPath,
        keyName,
        action,
        allowlist,
        entropyThreshold,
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
    const scanned = scanValue(
      v,
      childPath,
      k,
      action,
      allowlist,
      entropyThreshold,
      findings,
      seen,
      state,
    );
    if (shouldClone) {
      nextObj[k] = scanned;
    }
  }

  return nextObj;
}

/**
 * Recursively scans strings, objects, and arrays for secrets and PII.
 * Never mutates the input object or array.
 */
export function scanSecrets(
  input: unknown,
  options: SecretScannerOptions = {},
): ScanResult<unknown> {
  const action: SecretAction = options.action ?? 'BLOCK';
  const entropyThreshold = options.entropyThreshold ?? DEFAULT_ENTROPY_THRESHOLD;
  const allowlist = compileAllowlist(options.allowlistPatterns);
  const findings: ScannerFinding[] = [];
  const seen = new WeakMap<object, unknown>();
  const state = { modified: false };

  const scanned = scanValue(
    input,
    '$',
    undefined,
    action,
    allowlist,
    entropyThreshold,
    findings,
    seen,
    state,
  );

  if (findings.length === 0) {
    return {
      decision: 'ALLOW',
      modified: false,
      value: input,
      findings,
    };
  }

  if (action === 'REDACT') {
    return {
      decision: 'REDACTED',
      modified: state.modified,
      value: state.modified ? scanned : input,
      findings,
    };
  }

  return {
    decision: 'DENY',
    modified: false,
    value: input,
    findings,
  };
}
