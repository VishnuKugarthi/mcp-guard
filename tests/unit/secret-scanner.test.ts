import { describe, expect, it } from 'vitest';
import {
  calculateShannonEntropy,
  isValidIban,
  maskPreview,
  REDACTION_PLACEHOLDER,
  scanSecrets,
} from '../../src/scanners/secret-scanner.js';

describe('secret-scanner', () => {
  describe('helpers', () => {
    it('validates EU IBANs with ISO 13616 mod-97 checksum', () => {
      expect(isValidIban('DE89370400440532013000')).toBe(true);
      expect(isValidIban('DE89 3704 0044 0532 0130 00')).toBe(true);
      expect(isValidIban('GB29NWBK60161331926819')).toBe(true);
      expect(isValidIban('DE00370400440532013000')).toBe(false);
      expect(isValidIban('XX991234567890123456')).toBe(false);
      expect(isValidIban('NOTANIBAN')).toBe(false);
    });

    it('calculates Shannon entropy accurately', () => {
      expect(calculateShannonEntropy('')).toBe(0);
      expect(calculateShannonEntropy('aaaaaaaaaa')).toBe(0);
      expect(calculateShannonEntropy('abcd')).toBeCloseTo(2, 5);
      expect(
        calculateShannonEntropy('aB3$kL9!mN2@pQ7#rS5%tU8^vW1&xY4*'),
      ).toBeGreaterThan(4.2);
    });

    it('masks raw secret previews safely', () => {
      expect(maskPreview('abcd')).toBe('[REDACTED]');
      expect(maskPreview('ab')).toBe('[REDACTED]');
      expect(maskPreview('AKIAIOSFODNN7EXAMPLE')).toBe('AKIA...');
    });
  });

  describe('pattern detection', () => {
    it('allows clean developer payloads without findings', () => {
      const payload = {
        query: 'SELECT id, title FROM issues WHERE status = "open"',
        path: 'src/index.ts',
        retries: 3,
      };
      const result = scanSecrets(payload, { action: 'BLOCK' });
      expect(result.decision).toBe('ALLOW');
      expect(result.modified).toBe(false);
      expect(result.findings).toHaveLength(0);
      expect(result.value).toBe(payload);
    });

    it('detects AWS access keys (AKIA and ASIA)', () => {
      const akia = 'AKIA' + 'IOSFODNN7EXAMPLE';
      const asia = 'ASIA' + '1234567890ABCDEF';

      const r1 = scanSecrets(`aws_key=${akia}`, { action: 'BLOCK' });
      expect(r1.decision).toBe('DENY');
      expect(r1.findings[0]?.ruleId).toBe('secret/aws-access-key');
      expect(r1.findings[0]?.matchPreview).not.toContain(akia);

      const r2 = scanSecrets(`temp=${asia}`, { action: 'BLOCK' });
      expect(r2.decision).toBe('DENY');
      expect(r2.findings[0]?.ruleId).toBe('secret/aws-access-key');
    });

    it('detects GitHub PAT tokens', () => {
      const ghp = 'ghp_' + 'a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8';
      const fineGrained = 'github_pat_' + '11ABCDEFG0123456789abcdef_xyz';

      const r1 = scanSecrets({ token: ghp }, { action: 'BLOCK' });
      expect(r1.decision).toBe('DENY');
      expect(r1.findings.some((f) => f.ruleId === 'secret/github-token')).toBe(
        true,
      );

      const r2 = scanSecrets({ token: fineGrained }, { action: 'BLOCK' });
      expect(r2.decision).toBe('DENY');
      expect(r2.findings.some((f) => f.ruleId === 'secret/github-token')).toBe(
        true,
      );
    });

    it('detects OpenAI and Anthropic API keys distinctly', () => {
      const openai = 'sk-proj-' + 'ABCDEFGHIJ1234567890abcdefghij';
      const anthropic = 'sk-ant-' + 'api03-ABCDEFGHIJ1234567890abcdef';

      const rOpen = scanSecrets(openai, { action: 'BLOCK' });
      expect(rOpen.decision).toBe('DENY');
      expect(rOpen.findings.map((f) => f.ruleId)).toEqual(['secret/openai-key']);

      const rAnth = scanSecrets(anthropic, { action: 'BLOCK' });
      expect(rAnth.decision).toBe('DENY');
      expect(rAnth.findings.map((f) => f.ruleId)).toEqual([
        'secret/anthropic-key',
      ]);
    });

    it('detects JWT tokens', () => {
      const jwt =
        'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U';
      const result = scanSecrets(`Authorization: Bearer ${jwt}`, {
        action: 'BLOCK',
      });
      expect(result.decision).toBe('DENY');
      expect(result.findings.some((f) => f.ruleId === 'secret/jwt')).toBe(true);
    });

    it('detects private key headers', () => {
      const header = '-----BEGIN RSA PRIVATE KEY-----\nMIIE...';
      const result = scanSecrets(header, { action: 'BLOCK' });
      expect(result.decision).toBe('DENY');
      expect(
        result.findings.some((f) => f.ruleId === 'secret/private-key'),
      ).toBe(true);
    });

    it('detects email addresses and respects allowlist patterns', () => {
      const rBlocked = scanSecrets('Contact alice@acme.org for access', {
        action: 'BLOCK',
      });
      expect(rBlocked.decision).toBe('DENY');
      expect(rBlocked.findings.some((f) => f.ruleId === 'pii/email')).toBe(true);

      const rAllowed = scanSecrets('Contact test@example.com for docs', {
        action: 'BLOCK',
        allowlistPatterns: ['@example\\.com$'],
      });
      expect(rAllowed.decision).toBe('ALLOW');
      expect(rAllowed.findings).toHaveLength(0);
    });

    it('flags valid EU IBANs and ignores invalid checksum strings', () => {
      const valid = scanSecrets('Transfer to DE89 3704 0044 0532 0130 00', {
        action: 'BLOCK',
      });
      expect(valid.decision).toBe('DENY');
      expect(valid.findings.some((f) => f.ruleId === 'pii/eu-iban')).toBe(true);

      const invalid = scanSecrets('Reference DE00 3704 0044 0532 0130 00', {
        action: 'BLOCK',
      });
      expect(invalid.decision).toBe('ALLOW');
      expect(invalid.findings).toHaveLength(0);
    });

    it('detects and redacts US SSNs while ignoring invalid prefixes', () => {
      const blocked = scanSecrets('ssn=123-45-6789', { action: 'BLOCK' });
      expect(blocked.decision).toBe('DENY');
      expect(blocked.findings.some((f) => f.ruleId === 'pii/ssn')).toBe(true);
      expect(blocked.findings[0]?.severity).toBe('HIGH');

      const redacted = scanSecrets({ taxId: '123-45-6789' }, { action: 'REDACT' });
      expect(redacted.decision).toBe('REDACTED');
      expect(redacted.modified).toBe(true);
      expect((redacted.value as { taxId: string }).taxId).toBe(
        REDACTION_PLACEHOLDER,
      );

      for (const invalidSsn of [
        '000-45-6789',
        '666-45-6789',
        '900-45-6789',
        '123-00-6789',
        '123-45-0000',
      ]) {
        const result = scanSecrets(`id=${invalidSsn}`, { action: 'BLOCK' });
        expect(result.decision).toBe('ALLOW');
        expect(result.findings).toHaveLength(0);
      }
    });

    it('detects high-entropy secrets on suspicious object keys', () => {
      const highEntropy = 'x9K2mP7qR4tV8wY1zB5nC3dF6gH0jL2s';
      const result = scanSecrets(
        { api_key: highEntropy, note: 'hello world' },
        { action: 'BLOCK' },
      );
      expect(result.decision).toBe('DENY');
      expect(
        result.findings.some((f) => f.ruleId === 'secret/high-entropy'),
      ).toBe(true);

      const benignKey = scanSecrets(
        { description: highEntropy },
        { action: 'BLOCK' },
      );
      expect(benignKey.decision).toBe('ALLOW');
    });

    it('detects lowercase and mixed-case EU IBANs', () => {
      const lower = scanSecrets('Transfer to de89 3704 0044 0532 0130 00', {
        action: 'BLOCK',
      });
      expect(lower.decision).toBe('DENY');
      expect(lower.findings.some((f) => f.ruleId === 'pii/eu-iban')).toBe(true);

      const mixed = scanSecrets('Ref Gb29NwBk60161331926819', {
        action: 'REDACT',
      });
      expect(mixed.decision).toBe('REDACTED');
      expect(mixed.value).toBe(`Ref ${REDACTION_PLACEHOLDER}`);
    });

    it('uses hex-aware entropy threshold for 32/64-char hex secrets on suspicious keys', () => {
      const hex32 = '4a7f9c2e1b8d0365f4e2a1c9b7d8e0f3';
      const hex64 =
        '4a7f9c2e1b8d0365f4e2a1c9b7d8e0f3d1c2b3a495867768594a3b2c1d0e9f87';

      const r32 = scanSecrets({ api_key: hex32 }, { action: 'REDACT' });
      expect(r32.decision).toBe('REDACTED');
      expect(r32.findings.some((f) => f.ruleId === 'secret/high-entropy')).toBe(
        true,
      );
      expect((r32.value as { api_key: string }).api_key).toBe(
        REDACTION_PLACEHOLDER,
      );

      const r64 = scanSecrets({ client_secret: hex64 }, { action: 'BLOCK' });
      expect(r64.decision).toBe('DENY');
      expect(r64.findings.some((f) => f.ruleId === 'secret/high-entropy')).toBe(
        true,
      );

      const lowHex = scanSecrets(
        { api_key: '01010101010101010101010101010101' },
        { action: 'BLOCK' },
      );
      expect(lowHex.decision).toBe('ALLOW');

      const nonSuspicious = scanSecrets(
        { checksum: hex32 },
        { action: 'BLOCK' },
      );
      expect(nonSuspicious.decision).toBe('ALLOW');
    });

    it('throws a descriptive error for invalid allowlist regex patterns', () => {
      expect(() =>
        scanSecrets('hello', { allowlistPatterns: ['[unclosed'] }),
      ).toThrow(/Invalid allowlist regex pattern "\[unclosed"/);
    });
  });

  describe('REDACT mode', () => {
    it('redacts nested secrets without mutating the original object', () => {
      const akia = 'AKIA' + 'IOSFODNN7EXAMPLE';
      const input = {
        headers: {
          note: `key is ${akia} and owner is user@company.org`,
        },
        items: ['clean', { secret: 'q7W2eR9tY4uI1oP6aS3dF8gH5jK0lZ2x' }],
      };
      const snapshot = structuredClone(input);

      const result = scanSecrets(input, { action: 'REDACT' });
      expect(result.decision).toBe('REDACTED');
      expect(result.modified).toBe(true);
      expect(input).toEqual(snapshot);

      const output = result.value as typeof input;
      expect(output.headers.note).toBe(
        `key is ${REDACTION_PLACEHOLDER} and owner is ${REDACTION_PLACEHOLDER}`,
      );
      expect((output.items[1] as { secret: string }).secret).toBe(
        REDACTION_PLACEHOLDER,
      );
      expect(output.items[0]).toBe('clean');
    });

    it('redacts all matches in one pass without email short-circuiting high-entropy detection', () => {
      const akia = 'AKIA' + 'IOSFODNN7EXAMPLE';
      const hex32 = '4a7f9c2e1b8d0365f4e2a1c9b7d8e0f3';
      const input = {
        auth_header: `user=alice@corp.org key=${akia} token=${hex32}`,
      };

      const result = scanSecrets(input, { action: 'REDACT' });
      expect(result.decision).toBe('REDACTED');
      expect(result.modified).toBe(true);
      const ruleIds = new Set(result.findings.map((f) => f.ruleId));
      expect(ruleIds.has('pii/email')).toBe(true);
      expect(ruleIds.has('secret/aws-access-key')).toBe(true);
      expect(ruleIds.has('secret/high-entropy')).toBe(true);

      expect((result.value as typeof input).auth_header).toBe(
        `user=${REDACTION_PLACEHOLDER} key=${REDACTION_PLACEHOLDER} token=${REDACTION_PLACEHOLDER}`,
      );
    });

    it('redacts shared DAG references and circular references without leaking originals', () => {
      const akia = 'AKIA' + 'IOSFODNN7EXAMPLE';
      const shared = { token: akia };
      const dag = { a: shared, b: shared };

      const dagResult = scanSecrets(dag, { action: 'REDACT' });
      expect(dagResult.decision).toBe('REDACTED');
      expect(dagResult.modified).toBe(true);
      const dagOut = dagResult.value as typeof dag;
      expect(dagOut.a.token).toBe(REDACTION_PLACEHOLDER);
      expect(dagOut.b.token).toBe(REDACTION_PLACEHOLDER);
      expect(dagOut.a).toBe(dagOut.b);
      expect(shared.token).toBe(akia);

      const cycleA: Record<string, unknown> = {};
      const cycleB: Record<string, unknown> = { a: cycleA };
      cycleA['b'] = cycleB;
      cycleA['self'] = cycleA;
      cycleA['secret'] = akia;

      const cycleResult = scanSecrets(cycleA, { action: 'REDACT' });
      expect(cycleResult.decision).toBe('REDACTED');
      expect(cycleResult.modified).toBe(true);
      const outA = cycleResult.value as Record<string, unknown>;
      const outB = outA['b'] as Record<string, unknown>;
      expect(outA['secret']).toBe(REDACTION_PLACEHOLDER);
      expect(outA['self']).toBe(outA);
      expect(outB['a']).toBe(outA);
      expect(cycleA['secret']).toBe(akia);
    });
  });
});
