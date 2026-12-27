import type { ToolRule } from './schema.js';

function isWildcardPattern(pattern: string): boolean {
  return pattern.includes('*') || pattern.includes('?');
}

function getLiteralPrefixLength(pattern: string): number {
  let len = 0;
  while (len < pattern.length) {
    const ch = pattern[len];
    if (ch === '*' || ch === '?') {
      break;
    }
    len += 1;
  }
  return len;
}

function getLiteralCharCount(pattern: string): number {
  let count = 0;
  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i];
    if (ch !== '*' && ch !== '?') {
      count += 1;
    }
  }
  return count;
}

/**
 * Iterative wildcard glob matcher where `*` matches zero or more of any
 * character (including line terminators) and `?` matches any single character.
 * Avoids RegExp compilation and catastrophic backtracking.
 */
export function matchGlob(pattern: string, value: string): boolean {
  let pIdx = 0;
  let vIdx = 0;
  let starIdx = -1;
  let matchIdx = 0;

  while (vIdx < value.length) {
    const pChar = pattern[pIdx];
    if (pIdx < pattern.length && (pChar === '?' || pChar === value[vIdx])) {
      pIdx += 1;
      vIdx += 1;
    } else if (pIdx < pattern.length && pChar === '*') {
      starIdx = pIdx;
      matchIdx = vIdx;
      pIdx += 1;
    } else if (starIdx !== -1) {
      pIdx = starIdx + 1;
      matchIdx += 1;
      vIdx = matchIdx;
    } else {
      return false;
    }
  }

  while (pIdx < pattern.length && pattern[pIdx] === '*') {
    pIdx += 1;
  }

  return pIdx === pattern.length;
}

export function findMatchingRule(rules: ToolRule[], toolName: string): ToolRule | undefined {
  let bestWildcard: ToolRule | undefined;
  let bestPrefixLen = -1;
  let bestLiteralCount = -1;

  for (const rule of rules) {
    if (!isWildcardPattern(rule.tool)) {
      if (rule.tool === toolName) {
        return rule;
      }
      continue;
    }

    if (!matchGlob(rule.tool, toolName)) {
      continue;
    }

    const prefixLen = getLiteralPrefixLength(rule.tool);
    const literalCount = getLiteralCharCount(rule.tool);

    if (bestWildcard === undefined) {
      bestWildcard = rule;
      bestPrefixLen = prefixLen;
      bestLiteralCount = literalCount;
      continue;
    }

    // Deny overrides allow/redact among overlapping wildcard matches.
    if (rule.action === 'deny' && bestWildcard.action !== 'deny') {
      bestWildcard = rule;
      bestPrefixLen = prefixLen;
      bestLiteralCount = literalCount;
      continue;
    }
    if (rule.action !== 'deny' && bestWildcard.action === 'deny') {
      continue;
    }

    // Higher specificity (longest literal prefix, then total literal chars) wins; ties keep first match.
    if (
      prefixLen > bestPrefixLen ||
      (prefixLen === bestPrefixLen && literalCount > bestLiteralCount)
    ) {
      bestWildcard = rule;
      bestPrefixLen = prefixLen;
      bestLiteralCount = literalCount;
    }
  }

  return bestWildcard;
}
