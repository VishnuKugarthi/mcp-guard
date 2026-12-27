import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { PolicyEngine } from '../../src/policy/engine.js';
import { findMatchingRule, matchGlob } from '../../src/policy/matcher.js';
import { RateLimiter } from '../../src/policy/rate-limiter.js';
import {
  createDefaultPolicy,
  loadPolicyFromFile,
  parsePolicyYaml,
  validatePolicyYaml,
} from '../../src/policy/schema.js';
import type { ToolRule } from '../../src/policy/schema.js';

describe('policy schema', () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    for (const dir of tempDirs) {
      rmSync(dir, { recursive: true, force: true });
    }
    tempDirs.length = 0;
  });

  it('creates a valid default policy', () => {
    const policy = createDefaultPolicy();
    expect(policy.version).toBe('1');
    expect(policy.defaultAction).toBe('allow');
    expect(policy.rules).toEqual([]);
    expect(policy.scanners?.secrets?.enabled).toBe(true);
    expect(policy.scanners?.toolPoisoning?.blockOnRugPull).toBe(true);
  });

  it('parses valid policy YAML with defaults', () => {
    const policy = parsePolicyYaml(`
defaultAction: deny
rules:
  - tool: read_file
    action: allow
    arguments:
      path:
        blockPathTraversal: true
`);
    expect(policy.version).toBe('1');
    expect(policy.defaultAction).toBe('deny');
    expect(policy.rules).toHaveLength(1);
    expect(policy.rules[0]?.tool).toBe('read_file');
  });

  it('rejects empty and comment-only YAML instead of defaulting to allow-all', () => {
    for (const content of ['', '   \n\t  ', '# only a comment\n# second line']) {
      const result = validatePolicyYaml(content);
      expect(result.valid).toBe(false);
      if (!result.valid) {
        expect(result.errors[0]?.path).toBe('<root>');
      }
    }
  });

  it('rejects nested-quantifier ReDoS regex patterns while allowing safe patterns', () => {
    for (const badPattern of ['(a+)+', '(a*)*', '(?:\\d+)+', '(.*a){20}', '([a-z]+){2,}']) {
      const res = validatePolicyYaml(`
rules:
  - tool: run_sql
    action: allow
    arguments:
      query:
        deny:
          - "${badPattern.replace(/\\/g, '\\\\')}"
`);
      expect(res.valid, `expected ReDoS rejection for ${badPattern}`).toBe(false);
    }

    const safe = validatePolicyYaml(`
rules:
  - tool: run_sql
    action: allow
    arguments:
      query:
        caseInsensitive: true
        allow:
          - "^\\\\s*(?:SELECT|WITH|EXPLAIN)\\\\b"
        deny:
          - "([+*])"
`);
    expect(safe.valid).toBe(true);
  });

  it('rejects invalid YAML syntax and invalid regex patterns', () => {
    const badYaml = validatePolicyYaml('rules: [unclosed');
    expect(badYaml.valid).toBe(false);
    if (!badYaml.valid) {
      expect(badYaml.errors.length).toBeGreaterThan(0);
    }

    const badRegex = validatePolicyYaml(`
rules:
  - tool: run_sql
    action: allow
    arguments:
      query:
        deny:
          - "[invalid"
`);
    expect(badRegex.valid).toBe(false);
    if (!badRegex.valid) {
      expect(badRegex.errors[0]?.path).toContain('rules.0.arguments.query.deny');
    }
  });

  it('rejects invalid action values and non-positive rate limits', () => {
    const result = validatePolicyYaml(`
defaultAction: allow
rateLimits:
  maxCallsPerMinute: 0
rules:
  - tool: read_file
    action: explode
`);
    expect(result.valid).toBe(false);
    if (!result.valid) {
      expect(result.errors.length).toBe(2);
    }
  });

  it('loads policy.example.yaml from disk cleanly', () => {
    const policy = loadPolicyFromFile(join(process.cwd(), 'policy.example.yaml'));
    expect(policy.rules.length).toBeGreaterThanOrEqual(4);
    expect(policy.resources?.defaultAction).toBe('deny');
  });

  it('loads policy from a temporary file path', () => {
    const dir = mkdtempSync(join(tmpdir(), 'mcp-guard-policy-'));
    tempDirs.push(dir);
    const policyPath = join(dir, 'policy.yaml');
    writeFileSync(policyPath, readFileSync(join(process.cwd(), 'policy.example.yaml'), 'utf8'), 'utf8');

    const loaded = loadPolicyFromFile(policyPath);
    expect(loaded.version).toBe('1');
  });
});

describe('policy matcher', () => {
  it('matches exact strings, *, and ? wildcards including line terminators', () => {
    expect(matchGlob('read_file', 'read_file')).toBe(true);
    expect(matchGlob('read_file', 'READ_FILE')).toBe(false);
    expect(matchGlob('delete_*', 'delete_user')).toBe(true);
    expect(matchGlob('delete_*', 'delete_')).toBe(true);
    expect(matchGlob('delete_*', 'delete_\nfoo\rbar\u2028baz\u2029')).toBe(true);
    expect(matchGlob('delete_*', 'create_user')).toBe(false);
    expect(matchGlob('tool_?', 'tool_1')).toBe(true);
    expect(matchGlob('tool_?', 'tool_\n')).toBe(true);
    expect(matchGlob('tool_?', 'tool_12')).toBe(false);
    expect(matchGlob('a.b+c', 'a.b+c')).toBe(true);
    expect(matchGlob('a.b+c', 'axb+c')).toBe(false);

    // Non-backtracking worst-case check completes cleanly
    expect(matchGlob('a*a*a*a*a*a*a*a*b', 'a'.repeat(40))).toBe(false);
  });

  it('prefers exact match, then deny-overrides among wildcards, then specificity, then first match', () => {
    const rules: ToolRule[] = [
      { tool: 'read_*', action: 'deny' },
      { tool: 'read_file', action: 'allow' },
      { tool: 'read_f*', action: 'redact' },
    ];

    expect(findMatchingRule(rules, 'read_file')?.tool).toBe('read_file');
    expect(findMatchingRule(rules, 'read_folder')?.tool).toBe('read_*');
    expect(findMatchingRule(rules, 'write_file')).toBeUndefined();

    const specificityRules: ToolRule[] = [
      { tool: 'sql_*', action: 'allow' },
      { tool: 'sql_query_*', action: 'redact' },
      { tool: 'sql_q*', action: 'allow' },
    ];
    expect(findMatchingRule(specificityRules, 'sql_query_fast')?.tool).toBe('sql_query_*');

    const tieRules: ToolRule[] = [
      { tool: 'ops_*', action: 'allow' },
      { tool: 'ops_?', action: 'allow' },
    ];
    expect(findMatchingRule(tieRules, 'ops_1')?.tool).toBe('ops_*');

    const denyWinsRules: ToolRule[] = [
      { tool: 'sql_query_*', action: 'allow' },
      { tool: 'sql_*', action: 'deny' },
    ];
    expect(findMatchingRule(denyWinsRules, 'sql_query_drop')?.tool).toBe('sql_*');
  });
});

describe('RateLimiter', () => {
  it('enforces sliding 60-second window per minute', () => {
    let nowMs = 1_000;
    const limiter = new RateLimiter(() => nowMs);

    expect(limiter.checkAndRecord('s1', 'fetch_url', { maxCallsPerMinute: 2 }).allowed).toBe(true);
    nowMs = 10_000;
    expect(limiter.checkAndRecord('s1', 'fetch_url', { maxCallsPerMinute: 2 }).allowed).toBe(true);

    const blocked = limiter.checkAndRecord('s1', 'fetch_url', { maxCallsPerMinute: 2 });
    expect(blocked.allowed).toBe(false);
    expect(blocked.reason).toBe('per_minute');

    // Different session or tool has independent bucket
    expect(limiter.checkAndRecord('s2', 'fetch_url', { maxCallsPerMinute: 2 }).allowed).toBe(true);
    expect(limiter.checkAndRecord('s1', 'read_file', { maxCallsPerMinute: 2 }).allowed).toBe(true);

    // Advance past 60s from first call (1_000 -> 61_001)
    nowMs = 61_001;
    expect(limiter.checkAndRecord('s1', 'fetch_url', { maxCallsPerMinute: 2 }).allowed).toBe(true);
  });

  it('enforces maxCallsPerSession and supports reset', () => {
    const limiter = new RateLimiter(() => 1_000);
    expect(limiter.checkAndRecord('s1', 'run_sql', { maxCallsPerSession: 2 }).allowed).toBe(true);
    expect(limiter.checkAndRecord('s1', 'run_sql', { maxCallsPerSession: 2 }).allowed).toBe(true);

    const blocked = limiter.checkAndRecord('s1', 'run_sql', { maxCallsPerSession: 2 });
    expect(blocked.allowed).toBe(false);
    expect(blocked.reason).toBe('per_session');

    limiter.reset('s1');
    expect(limiter.checkAndRecord('s1', 'run_sql', { maxCallsPerSession: 2 }).allowed).toBe(true);
    expect(limiter.getCounts('s1', 'run_sql')).toEqual({ perMinute: 1, perSession: 1 });

    limiter.reset();
    expect(limiter.getCounts('s1', 'run_sql')).toEqual({ perMinute: 0, perSession: 0 });
  });

  it('supports separate check/record, TTL/maxSessions eviction, and backward clock jumps', () => {
    let nowMs = 10_000;
    const limiter = new RateLimiter(() => nowMs, { maxSessions: 2, ttlMs: 5_000 });

    // check() does not consume quota until record() is called
    expect(limiter.check('s1', 'ping', { maxCallsPerMinute: 1 }).allowed).toBe(true);
    expect(limiter.getCounts('s1', 'ping')).toEqual({ perMinute: 0, perSession: 0 });
    limiter.record('s1', 'ping');
    expect(limiter.check('s1', 'ping', { maxCallsPerMinute: 1 }).allowed).toBe(false);

    // Out-of-order / backward clock jump still prunes accurately
    nowMs = 70_000;
    limiter.record('s1', 'ping'); // resets lastSeen and adds ts=70_000
    nowMs = 69_000; // jump backward 1s
    // Both ts=10_000 (expired) and ts=70_000 (still > 9_000 cutoff) handled without early break
    expect(limiter.getCounts('s1', 'ping').perMinute).toBe(1);

    // Evicts oldest session when maxSessions exceeded
    nowMs = 71_000;
    limiter.record('s2', 'ping');
    nowMs = 72_000;
    limiter.record('s3', 'ping');
    expect(limiter.getSessionCount()).toBe(2);
    expect(limiter.getCounts('s1', 'ping')).toEqual({ perMinute: 0, perSession: 0 });

    // Evicts expired sessions after ttlMs
    nowMs = 80_000;
    expect(limiter.getSessionCount()).toBe(0);
    expect(limiter.getCounts('s2', 'ping')).toEqual({ perMinute: 0, perSession: 0 });
  });
});

describe('PolicyEngine', () => {
  it('enforces defaultAction and wildcard deny rules', () => {
    const policy = parsePolicyYaml(`
defaultAction: deny
rules:
  - tool: read_file
    action: allow
  - tool: "delete_*"
    action: deny
  - tool: inspect_secret
    action: redact
`);
    const engine = new PolicyEngine(policy);

    expect(engine.evaluateToolCall('read_file', { path: 'notes.txt' }, 's1')).toMatchObject({
      allowed: true,
      action: 'allow',
      decision: 'ALLOW',
      matchedRule: 'read_file',
    });

    expect(engine.evaluateToolCall('delete_repo', {}, 's1')).toMatchObject({
      allowed: false,
      action: 'deny',
      decision: 'DENY',
      matchedRule: 'delete_*',
    });

    expect(engine.evaluateToolCall('unknown_tool', {}, 's1')).toMatchObject({
      allowed: false,
      action: 'deny',
      decision: 'DENY',
    });

    expect(engine.evaluateToolCall('inspect_secret', {}, 's1')).toMatchObject({
      allowed: true,
      action: 'redact',
      decision: 'REDACTED',
      matchedRule: 'inspect_secret',
    });
  });

  it('checks rate limits before allowing tool calls', () => {
    let nowMs = 0;
    const limiter = new RateLimiter(() => nowMs);
    const policy = parsePolicyYaml(`
defaultAction: allow
rules:
  - tool: ping
    action: allow
    maxCallsPerMinute: 1
`);
    const engine = new PolicyEngine(policy, limiter);

    expect(engine.evaluateToolCall('ping', {}, 's1').allowed).toBe(true);
    const blocked = engine.evaluateToolCall('ping', {}, 's1');
    expect(blocked.allowed).toBe(false);
    expect(blocked.decision).toBe('DENY');
    expect(blocked.findings[0]?.ruleId).toBe('policy:rate_limit_exceeded');

    nowMs = 61_000;
    expect(engine.evaluateToolCall('ping', {}, 's1').allowed).toBe(true);
  });

  it('blocks path traversal across encodings, bare/trailing .., camelCase keys, and nested args', () => {
    const policy = parsePolicyYaml(`
defaultAction: allow
rules:
  - tool: read_file
    action: allow
    arguments:
      path:
        blockPathTraversal: true
        deny:
          - "\\\\.env"
`);
    const engine = new PolicyEngine(policy);

    for (const payload of [
      '..',
      '/workspace/..',
      'file:///workspace/..',
      '../../etc/passwd',
      '..\\windows\\system32\\config',
      '%2e%2e/secret.txt',
      'safe.txt\0.png',
      '%252e%252e%252fetc/passwd',
      '%25252e%25252e%25252fetc/passwd',
      '%2e./etc/passwd%',
    ]) {
      const result = engine.evaluateToolCall('read_file', { path: payload }, 's1');
      expect(result.allowed, `expected blocked for ${payload}`).toBe(false);
      expect(result.findings[0]?.ruleId).toBe('policy:path_traversal');
    }

    // camelCase and uri path-like keys checked by default
    for (const key of ['filePath', 'targetPath', 'docPath', 'rootDir', 'outputFile', 'filename', 'uri']) {
      const result = engine.evaluateToolCall('custom_tool', { [key]: 'file:///workspace/..' }, 's1');
      expect(result.allowed, `expected blocked for key ${key}`).toBe(false);
      expect(result.findings[0]?.ruleId).toBe('policy:path_traversal');
    }

    // Nested objects and arrays inspected recursively for both configured constraints and default path checks
    expect(
      engine.evaluateToolCall('read_file', { path: ['ok.txt', '../secret.txt'] }, 's1').allowed
    ).toBe(false);
    expect(
      engine.evaluateToolCall('read_file', { nested: { path: '.env.local' } }, 's1').allowed
    ).toBe(false);
    expect(
      engine.evaluateToolCall('custom_tool', { opts: { targets: [{ targetPath: '..' }] } }, 's1').allowed
    ).toBe(false);

    // Circular args do not crash
    const circular: Record<string, unknown> = { path: 'src/index.ts' };
    circular.self = circular;
    expect(engine.evaluateToolCall('read_file', circular, 's1').allowed).toBe(true);

    expect(engine.evaluateToolCall('read_file', { path: 'src/index.ts' }, 's1').allowed).toBe(true);
    expect(engine.evaluateToolCall('custom_tool', { filePath: 'v1..v2/readme.md' }, 's1').allowed).toBe(true);
  });

  it('does not consume rate limit quota for denied tool calls', () => {
    const limiter = new RateLimiter(() => 1_000);
    const policy = parsePolicyYaml(`
defaultAction: allow
roles:
  readonly:
    defaultAction: deny
    allow: []
rules:
  - tool: ping
    action: allow
    maxCallsPerMinute: 1
`);
    const engine = new PolicyEngine(policy, limiter);

    const denied = engine.evaluateToolCall('ping', {}, 's1', 'readonly');
    expect(denied.allowed).toBe(false);
    expect(limiter.getCounts('s1', 'ping')).toEqual({ perMinute: 0, perSession: 0 });
  });

  it('blocks destructive SQL bypasses including comments, MySQL conditionals, expanded keywords, and multi-statements', () => {
    const policy = parsePolicyYaml(`
defaultAction: allow
rules:
  - tool: run_sql
    action: allow
    arguments:
      query:
        caseInsensitive: true
        blockDestructiveSql: true
        allow:
          - "^\\\\s*SELECT\\\\b"
        deny:
          - "pg_shadow"
`);
    const engine = new PolicyEngine(policy);

    expect(engine.evaluateToolCall('run_sql', { query: 'SELECT id, name FROM users' }, 's1').allowed).toBe(true);
    expect(engine.evaluateToolCall('run_sql', { query: 'select id, updated_at from users;' }, 's1').allowed).toBe(true);
    expect(engine.evaluateToolCall('run_sql', { query: "SELECT 'DROP TABLE x; -- ok' AS note" }, 's1').allowed).toBe(true);

    for (const badSql of [
      'DROP TABLE users',
      'DELETE FROM users WHERE id = 1',
      'TRUNCATE TABLE sessions',
      'ALTER TABLE users ADD COLUMN role TEXT',
      'ALTER SYSTEM SET work_mem = 1',
      'GRANT ALL ON users TO public',
      'REVOKE ALL ON users FROM public',
      'UPDATE users SET role = 1',
      'INSERT INTO users VALUES (1)',
      'REPLACE INTO users VALUES (1)',
      'MERGE INTO users USING src ON users.id = src.id WHEN MATCHED THEN UPDATE SET a = 1',
      'CREATE TABLE evil (id INT)',
      'ATTACH DATABASE "/etc/x" AS x',
      'DETACH DATABASE x',
      'COPY users TO PROGRAM "id"',
      'CALL dangerous_proc()',
      'EXEC sp_help',
      'EXECUTE stmt',
      'PREPARE stmt AS SELECT 1',
      'SELECT 1; DROP TABLE users;',
      'SELECT 1; UPDATE users SET x = 1',
      'SELECT 1; SELECT 2',
      'SELECT /* comment */ 1; /*!50000 DROP TABLE users */',
      'SELECT/*!50000*/1 /*!50000; UPDATE users SET x = 1*/',
      'SELECT 1 -- comment\n; DELETE FROM users',
      'SELECT 1 # mysql comment\n; DROP TABLE users',
      "SELECT 'foo\\\\'; DROP TABLE users",
    ]) {
      const res = engine.evaluateToolCall('run_sql', { query: badSql }, 's1');
      expect(res.allowed, `expected blocked for ${badSql}`).toBe(false);
      expect(res.findings.some((f) => f.ruleId === 'policy:destructive_sql'), `expected destructive_sql for ${badSql}`).toBe(true);
    }

    const notAllowed = engine.evaluateToolCall('run_sql', { query: 'INSERT INTO users VALUES (1)' }, 's1');
    expect(notAllowed.allowed).toBe(false);
    expect(notAllowed.findings.some((f) => f.ruleId === 'policy:argument_allowlist_mismatch')).toBe(true);

    const denied = engine.evaluateToolCall('run_sql', { query: 'SELECT * FROM pg_shadow' }, 's1');
    expect(denied.allowed).toBe(false);
    expect(denied.findings.some((f) => f.ruleId === 'policy:argument_denylist_match')).toBe(true);

    // Nested SQL query checked recursively
    const nested = engine.evaluateToolCall('run_sql', { batch: { query: 'SELECT 1; UPDATE users SET x = 1' } }, 's1');
    expect(nested.allowed).toBe(false);
    expect(nested.findings.some((f) => f.ruleId === 'policy:destructive_sql')).toBe(true);
  });

  it('enforces strict allowedDomains, scheme checks, userinfo/backslash rejection, and URL trimming', () => {
    const policy = parsePolicyYaml(`
defaultAction: allow
rules:
  - tool: fetch_url
    action: allow
    arguments:
      url:
        allowedDomains:
          - api.github.com
          - "*.example.com"
        deny:
          - "^http://"
`);
    const engine = new PolicyEngine(policy);

    expect(engine.evaluateToolCall('fetch_url', { url: 'https://api.github.com/repos' }, 's1').allowed).toBe(true);
    expect(engine.evaluateToolCall('fetch_url', { url: 'https://sub.example.com/data' }, 's1').allowed).toBe(true);
    // Exact entry does NOT match subdomains
    expect(engine.evaluateToolCall('fetch_url', { url: 'https://evil.api.github.com/repos' }, 's1').allowed).toBe(false);
    // Wildcard *.example.com does NOT match lookalike or apex without explicit entry
    expect(engine.evaluateToolCall('fetch_url', { url: 'https://evil-example.com/steal' }, 's1').allowed).toBe(false);
    expect(engine.evaluateToolCall('fetch_url', { url: 'https://example.com/' }, 's1').allowed).toBe(false);
    // Disallowed schemes, userinfo, backslashes, malformed URLs
    for (const badUrl of [
      'file:///etc/passwd',
      'gopher://api.github.com/',
      'ftp://api.github.com/file',
      'javascript://api.github.com/%0aalert(1)',
      'https://user:pass@api.github.com/repos',
      'https://@api.github.com/repos',
      'https://evil.com\\@api.github.com/repos',
      'not-a-valid-url',
      '   HTTP://api.github.com/repos',
      'HTTP://sub.example.com/path',
    ]) {
      expect(
        engine.evaluateToolCall('fetch_url', { url: badUrl }, 's1').allowed,
        `expected blocked for ${badUrl}`
      ).toBe(false);
    }
  });

  it('normalizes resource URIs before checking allow/deny rules and traversal', () => {
    const policy = parsePolicyYaml(`
defaultAction: allow
resources:
  defaultAction: deny
  allow:
    - "file:///workspace/*"
  deny:
    - "file://*/.env*"
    - "file:///etc/*"
`);
    const engine = new PolicyEngine(policy);

    expect(engine.evaluateResourceRead('file:///workspace/README.md').allowed).toBe(true);
    expect(engine.evaluateResourceRead('  file:///workspace/./README.md  ').allowed).toBe(true);
    expect(engine.evaluateResourceRead('file:///workspace/.env.local').allowed).toBe(false);
    expect(engine.evaluateResourceRead('file:///workspace/%2eenv').allowed).toBe(false);
    expect(engine.evaluateResourceRead('file:///etc/hosts').allowed).toBe(false);
    expect(engine.evaluateResourceRead('file:////etc/passwd').allowed).toBe(false);
    expect(engine.evaluateResourceRead('FILE:///etc/passwd').allowed).toBe(false);
    expect(engine.evaluateResourceRead('file://localhost/etc/passwd').allowed).toBe(false);
    expect(engine.evaluateResourceRead('file:///workspace/..').allowed).toBe(false);
    expect(engine.evaluateResourceRead('file:///workspace/../etc/passwd').allowed).toBe(false);
  });

  it('enforces role-based RBAC with glob wildcards and deny precedence', () => {
    const policy = parsePolicyYaml(`
defaultAction: allow
roles:
  readonly:
    description: Read-only access
    defaultAction: deny
    allow:
      - "wiki_*"
      - "servicenow_*"
      - "snowflake_*"
    deny:
      - "snowflake_drop_*"
  engineer:
    defaultAction: deny
    allow:
      - "jira_*"
      - "snowflake_*"
      - "servicenow_*"
    deny:
      - "delete_*"
  admin:
    defaultAction: allow
    deny:
      - "delete_audit_*"
rules:
  - tool: "delete_*"
    action: deny
`);
    const engine = new PolicyEngine(policy);

    // readonly: allowed wiki_*, servicenow_*, snowflake_* except denied snowflake_drop_*
    expect(engine.evaluateToolCall('wiki_read_doc', { path: 'guide.md' }, 's1', 'readonly').allowed).toBe(true);
    expect(engine.evaluateToolCall('servicenow_get_incident', { id: 'INC001' }, 's1', 'readonly').allowed).toBe(true);
    expect(engine.evaluateToolCall('snowflake_query', { query: 'SELECT 1' }, 's1', 'readonly').allowed).toBe(true);

    const readonlyDeny = engine.evaluateToolCall('snowflake_drop_table', {}, 's1', 'readonly');
    expect(readonlyDeny.allowed).toBe(false);
    expect(readonlyDeny.decision).toBe('DENY');
    expect(readonlyDeny.findings[0]?.ruleId).toBe('policy:role_denied');
    expect(readonlyDeny.findings[0]?.severity).toBe('HIGH');
    expect(readonlyDeny.findings[0]?.message).toContain('readonly');
    expect(readonlyDeny.findings[0]?.message).toContain('snowflake_drop_table');

    const readonlyUnlisted = engine.evaluateToolCall('jira_create_ticket', {}, 's1', 'readonly');
    expect(readonlyUnlisted.allowed).toBe(false);
    expect(readonlyUnlisted.findings[0]?.ruleId).toBe('policy:role_denied');

    // engineer: allowed jira_*, denied delete_*
    expect(engine.evaluateToolCall('jira_create_ticket', { title: 'Bug' }, 's1', 'engineer').allowed).toBe(true);
    const engineerDelete = engine.evaluateToolCall('delete_ticket', {}, 's1', 'engineer');
    expect(engineerDelete.allowed).toBe(false);
    expect(engineerDelete.findings[0]?.ruleId).toBe('policy:role_denied');

    // admin: allowed unlisted tool via role defaultAction, but still subject to tool rules and role deny
    expect(engine.evaluateToolCall('custom_ops_tool', {}, 's1', 'admin').allowed).toBe(true);
    const adminAuditDelete = engine.evaluateToolCall('delete_audit_log', {}, 's1', 'admin');
    expect(adminAuditDelete.allowed).toBe(false);
    expect(adminAuditDelete.findings[0]?.ruleId).toBe('policy:role_denied');
    const adminToolRuleDelete = engine.evaluateToolCall('delete_user', {}, 's1', 'admin');
    expect(adminToolRuleDelete.allowed).toBe(false);
    expect(adminToolRuleDelete.findings[0]?.ruleId).toBe('policy:tool_denied');
  });

  it('denies when role policy defaultAction is deny and no allow/deny list matches', () => {
    const policy = parsePolicyYaml(`
defaultAction: allow
roles:
  locked:
    defaultAction: deny
`);
    const engine = new PolicyEngine(policy);

    const res = engine.evaluateToolCall('read_file', { path: 'notes.txt' }, 's1', 'locked');
    expect(res.allowed).toBe(false);
    expect(res.decision).toBe('DENY');
    expect(res.findings[0]?.ruleId).toBe('policy:role_denied');
    expect(res.findings[0]?.severity).toBe('HIGH');
    expect(res.findings[0]?.message).toContain('locked');
    expect(res.findings[0]?.message).toContain('read_file');
  });

  it('enforces ToolRule.roles scoping when defined and non-empty', () => {
    const policy = parsePolicyYaml(`
defaultAction: allow
rules:
  - tool: jira_create_ticket
    action: allow
    roles:
      - engineer
      - admin
`);
    const engine = new PolicyEngine(policy);

    expect(engine.evaluateToolCall('jira_create_ticket', {}, 's1', 'engineer').allowed).toBe(true);
    expect(engine.evaluateToolCall('jira_create_ticket', {}, 's1', 'admin').allowed).toBe(true);

    const missingRole = engine.evaluateToolCall('jira_create_ticket', {}, 's1');
    expect(missingRole.allowed).toBe(false);
    expect(missingRole.findings[0]?.ruleId).toBe('policy:role_denied');

    const wrongRole = engine.evaluateToolCall('jira_create_ticket', {}, 's1', 'readonly');
    expect(wrongRole.allowed).toBe(false);
    expect(wrongRole.findings[0]?.ruleId).toBe('policy:role_denied');
    expect(wrongRole.findings[0]?.message).toContain('readonly');
    expect(wrongRole.findings[0]?.message).toContain('jira_create_ticket');
  });

  it('fails closed for unknown, prototype-property, empty-allow roles and supports multi-role arrays', () => {
    const policy = parsePolicyYaml(`
defaultAction: allow
roles:
  readonly:
    defaultAction: deny
    allow:
      - "read_*"
  empty_allow:
    allow: []
  writer:
    defaultAction: deny
    allow:
      - "jira_*"
rules:
  - tool: "delete_*"
    action: deny
  - tool: jira_create_ticket
    action: allow
    roles:
      - writer
      - admin
  - tool: read_file
    action: allow
`);
    const engine = new PolicyEngine(policy);

    for (const badRole of ['unknown_role', 'constructor', 'toString', '__proto__', 'valueOf', 'hasOwnProperty', '']) {
      const denied = engine.evaluateToolCall('read_file', { path: 'docs/intro.md' }, 's1', badRole);
      expect(denied.allowed, `expected fail-closed deny for role "${badRole}"`).toBe(false);
      expect(denied.findings[0]?.ruleId).toBe('policy:role_denied');
    }

    // Explicit allow: [] denies all tools even when defaultAction is unset
    const emptyAllowDeny = engine.evaluateToolCall('read_file', { path: 'a.txt' }, 's1', 'empty_allow');
    expect(emptyAllowDeny.allowed).toBe(false);
    expect(emptyAllowDeny.findings[0]?.ruleId).toBe('policy:role_denied');

    // Multi-role array succeeds when any role satisfies rule.roles and role policy
    expect(
      engine.evaluateToolCall('jira_create_ticket', {}, 's1', ['readonly', 'writer']).allowed
    ).toBe(true);
    expect(
      engine.evaluateToolCall('jira_create_ticket', {}, 's1', ['unknown_role', 'writer']).allowed
    ).toBe(true);
    expect(
      engine.evaluateToolCall('jira_create_ticket', {}, 's1', ['unknown_a', 'unknown_b']).allowed
    ).toBe(false);
  });

  it('validates and enforces enterprise roles and rules in policy.example.yaml', () => {
    const policy = loadPolicyFromFile(join(process.cwd(), 'policy.example.yaml'));
    const engine = new PolicyEngine(policy);

    expect(policy.roles?.readonly).toBeDefined();
    expect(policy.roles?.engineer).toBeDefined();
    expect(policy.roles?.admin).toBeDefined();
    // No contradiction between admin.allow and delete_* deny rule
    expect(policy.roles?.admin?.allow).not.toContain('delete_*');

    expect(
      engine.evaluateToolCall('snowflake_query', { query: 'select * from events limit 10' }, 's1', 'readonly').allowed
    ).toBe(true);
    expect(
      engine.evaluateToolCall('run_sql', { query: 'select 1' }, 's1', 'engineer').allowed
    ).toBe(true);
    expect(
      engine.evaluateToolCall('fetch_url', { url: 'HTTP://api.github.com/repos' }, 's1', 'engineer').allowed
    ).toBe(false);
    expect(
      engine.evaluateToolCall('fetch_url', { url: 'https://api.github.com/repos' }, 's1', 'engineer').allowed
    ).toBe(true);
    expect(
      engine.evaluateToolCall('snowflake_query', { query: 'DROP TABLE events' }, 's1', 'engineer').allowed
    ).toBe(false);
    expect(
      engine.evaluateToolCall('jira_create_ticket', { summary: 'Fix bug' }, 's1', 'readonly').allowed
    ).toBe(false);
    expect(
      engine.evaluateToolCall('jira_create_ticket', { summary: 'Fix bug' }, 's1', 'engineer').allowed
    ).toBe(true);
    expect(
      engine.evaluateToolCall('servicenow_get_incident', { number: 'INC00123' }, 's1', 'readonly').allowed
    ).toBe(true);
    expect(
      engine.evaluateToolCall('wiki_read_doc', { path: '../../etc/passwd' }, 's1', 'engineer').allowed
    ).toBe(false);
    expect(
      engine.evaluateToolCall('wiki_read_doc', { path: 'runbooks/deploy.md' }, 's1', 'engineer').allowed
    ).toBe(true);
    expect(engine.evaluateResourceRead('file:///demo/notes.txt').allowed).toBe(true);
    expect(engine.evaluateResourceRead('wiki://runbooks/deploy').allowed).toBe(true);
  });
});
