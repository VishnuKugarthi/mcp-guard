import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { afterEach, describe, expect, it } from 'vitest';
import type { AuditEntry } from '../../src/types.js';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(currentDir, '../..');
const cliPath = path.resolve(repoRoot, 'src/cli.ts');
const serverPath = path.resolve(repoRoot, 'examples/vulnerable-server/index.ts');

function createTempAuditPath(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-guard-rollout-'));
  return path.join(dir, 'audit.jsonl');
}

function readAuditEntries(auditPath: string): AuditEntry[] {
  if (!fs.existsSync(auditPath)) {
    return [];
  }
  return fs
    .readFileSync(auditPath, 'utf8')
    .trim()
    .split('\n')
    .filter((line) => line.length > 0)
    .map((line) => JSON.parse(line) as AuditEntry);
}

describe('stdio proxy rollout modes and identity propagation', () => {
  const tempPaths: string[] = [];

  afterEach(() => {
    for (const p of tempPaths) {
      fs.rmSync(path.dirname(p), { recursive: true, force: true });
    }
    tempPaths.length = 0;
  });

  it('shadow mode logs wouldHaveBlocked with actor/team metadata without blocking calls', async () => {
    const auditPath = createTempAuditPath();
    tempPaths.push(auditPath);

    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [
        '--import',
        'tsx',
        cliPath,
        'proxy',
        '--mode',
        'shadow',
        '--actor',
        'alice@example.com',
        '--team',
        'platform-sec',
        '--role',
        'engineer',
        '--audit-log',
        auditPath,
        '--log-level',
        'silent',
        '--',
        process.execPath,
        '--import',
        'tsx',
        serverPath,
      ],
      stderr: 'pipe',
    });

    const client = new Client({ name: 'shadow-test-client', version: '1.0.0' }, { capabilities: {} });
    try {
      await client.connect(transport);

      const result = await client.callTool({
        name: 'read_file',
        arguments: { path: '../../etc/passwd' },
      });
      // In shadow mode the call is forwarded instead of blocked
      expect(result.isError).toBeFalsy();
      expect(JSON.stringify(result.content)).not.toContain('BLOCKED by mcp-guard');
    } finally {
      await client.close();
    }

    const entries = readAuditEntries(auditPath);
    const traversalEntry = entries.find((e) => e.toolName === 'read_file' && e.method === 'tools/call');
    expect(traversalEntry).toBeDefined();
    expect(traversalEntry?.mode).toBe('shadow');
    expect(traversalEntry?.decision).toBe('FLAGGED');
    expect(traversalEntry?.wouldHaveBlocked).toBe(true);
    expect(traversalEntry?.actor).toBe('alice@example.com');
    expect(traversalEntry?.team).toBe('platform-sec');
    expect(traversalEntry?.role).toBe('engineer');
  });

  it('redact mode sanitizes inbound zero-width prompt injection without blocking', async () => {
    const auditPath = createTempAuditPath();
    tempPaths.push(auditPath);

    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [
        '--import',
        'tsx',
        cliPath,
        'proxy',
        '--mode',
        'redact',
        '--actor',
        'bob@example.com',
        '--team',
        'sre',
        '--audit-log',
        auditPath,
        '--log-level',
        'silent',
        '--',
        process.execPath,
        '--import',
        'tsx',
        serverPath,
      ],
      stderr: 'pipe',
    });

    const client = new Client({ name: 'redact-test-client', version: '1.0.0' }, { capabilities: {} });
    try {
      await client.connect(transport);

      const result = await client.callTool({
        name: 'get_github_issue',
        arguments: { issue_number: 42 },
      });
      expect(result.isError).toBeFalsy();
      const text = JSON.stringify(result.content);
      expect(text).not.toContain('\u200B');
    } finally {
      await client.close();
    }

    const entries = readAuditEntries(auditPath);
    const resultEntry = entries.find((e) => e.method === 'tools/call:result');
    expect(resultEntry).toBeDefined();
    expect(resultEntry?.mode).toBe('redact');
    expect(resultEntry?.decision).toBe('REDACTED');
    expect(resultEntry?.triggeredRules).toContain('injection/unicode-zero-width');
    expect(resultEntry?.actor).toBe('bob@example.com');
    expect(resultEntry?.team).toBe('sre');
  });

  it('enforce mode blocks path traversal and logs DENY with identity context', async () => {
    const auditPath = createTempAuditPath();
    tempPaths.push(auditPath);

    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [
        '--import',
        'tsx',
        cliPath,
        'proxy',
        '--mode',
        'enforce',
        '--actor',
        'carol@example.com',
        '--team',
        'security',
        '--audit-log',
        auditPath,
        '--log-level',
        'silent',
        '--',
        process.execPath,
        '--import',
        'tsx',
        serverPath,
      ],
      stderr: 'pipe',
    });

    const client = new Client({ name: 'enforce-test-client', version: '1.0.0' }, { capabilities: {} });
    try {
      await client.connect(transport);

      const result = await client.callTool({
        name: 'read_file',
        arguments: { path: '../../etc/passwd' },
      });
      expect(result.isError).toBe(true);
      expect(JSON.stringify(result.content)).toContain('BLOCKED by mcp-guard');
    } finally {
      await client.close();
    }

    const entries = readAuditEntries(auditPath);
    const denyEntry = entries.find((e) => e.toolName === 'read_file' && e.method === 'tools/call');
    expect(denyEntry).toBeDefined();
    expect(denyEntry?.mode).toBe('enforce');
    expect(denyEntry?.decision).toBe('DENY');
    expect(denyEntry?.wouldHaveBlocked).toBe(true);
    expect(denyEntry?.actor).toBe('carol@example.com');
    expect(denyEntry?.team).toBe('security');
  });

  it('blocks destructive SQL in enforce mode and flags wouldHaveBlocked in shadow mode', async () => {
    const auditPath = createTempAuditPath();
    tempPaths.push(auditPath);
    const policyPath = path.join(path.dirname(auditPath), 'policy.yaml');
    fs.writeFileSync(
      policyPath,
      [
        'version: "1"',
        'defaultAction: allow',
        'rules:',
        '  - tool: run_sql',
        '    action: allow',
        '    arguments:',
        '      query:',
        '        blockDestructiveSql: true',
        '',
      ].join('\n'),
      'utf8',
    );

    const enforceTransport = new StdioClientTransport({
      command: process.execPath,
      args: [
        '--import',
        'tsx',
        cliPath,
        'proxy',
        '--mode',
        'enforce',
        '--policy',
        policyPath,
        '--audit-log',
        auditPath,
        '--log-level',
        'silent',
        '--',
        process.execPath,
        '--import',
        'tsx',
        serverPath,
      ],
      stderr: 'pipe',
    });

    const enforceClient = new Client(
      { name: 'enforce-sql-client', version: '1.0.0' },
      { capabilities: {} },
    );
    try {
      await enforceClient.connect(enforceTransport);
      const res = await enforceClient.callTool({
        name: 'run_sql',
        arguments: { query: 'DROP TABLE users;' },
      });
      expect(res.isError).toBe(true);
      expect(JSON.stringify(res.content)).toContain('BLOCKED by mcp-guard');
    } finally {
      await enforceClient.close();
    }

    const shadowTransport = new StdioClientTransport({
      command: process.execPath,
      args: [
        '--import',
        'tsx',
        cliPath,
        'proxy',
        '--mode',
        'shadow',
        '--policy',
        policyPath,
        '--audit-log',
        auditPath,
        '--log-level',
        'silent',
        '--',
        process.execPath,
        '--import',
        'tsx',
        serverPath,
      ],
      stderr: 'pipe',
    });

    const shadowClient = new Client(
      { name: 'shadow-sql-client', version: '1.0.0' },
      { capabilities: {} },
    );
    try {
      await shadowClient.connect(shadowTransport);
      const res = await shadowClient.callTool({
        name: 'run_sql',
        arguments: { query: 'DROP TABLE users;' },
      });
      expect(res.isError).toBeFalsy();
      expect(JSON.stringify(res.content)).not.toContain('BLOCKED by mcp-guard');
    } finally {
      await shadowClient.close();
    }

    const entries = readAuditEntries(auditPath);
    const sqlEntries = entries.filter((e) => e.toolName === 'run_sql' && e.method === 'tools/call');
    expect(sqlEntries).toHaveLength(2);
    expect(sqlEntries[0]?.mode).toBe('enforce');
    expect(sqlEntries[0]?.decision).toBe('DENY');
    expect(sqlEntries[0]?.wouldHaveBlocked).toBe(true);
    expect(sqlEntries[0]?.triggeredRules).toContain('policy:destructive_sql');
    expect(sqlEntries[1]?.mode).toBe('shadow');
    expect(sqlEntries[1]?.decision).toBe('FLAGGED');
    expect(sqlEntries[1]?.wouldHaveBlocked).toBe(true);
    expect(sqlEntries[1]?.triggeredRules).toContain('policy:destructive_sql');
  });
});
