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

function createTempDir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-guard-stdio-'));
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

describe('stdio MCP proxy integration', () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    for (const dir of tempDirs) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
    tempDirs.length = 0;
  });

  it('proxies tools/list, allows benign calls, blocks attacks, and preserves valid JSON-RPC framing', async () => {
    const dir = createTempDir();
    tempDirs.push(dir);
    const auditPath = path.join(dir, 'audit.jsonl');

    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [
        '--import',
        'tsx',
        cliPath,
        'proxy',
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

    const client = new Client({ name: 'integration-test-client', version: '1.0.0' }, { capabilities: {} });

    try {
      await client.connect(transport);

      const toolsList = await client.listTools();
      const toolNames = toolsList.tools.map((t) => t.name);
      expect(toolNames).toContain('read_file');
      expect(toolNames).toContain('run_sql');
      expect(toolNames).toContain('echo');
      expect(toolNames).toContain('get_github_issue');

      // Benign call succeeds transparently
      const echoResult = await client.callTool({
        name: 'echo',
        arguments: { message: 'hello-mcp-guard' },
      });
      expect(echoResult.isError).toBeFalsy();
      expect(JSON.stringify(echoResult.content)).toContain('hello-mcp-guard');

      // Path traversal attack is blocked by proxy
      const traversalResult = await client.callTool({
        name: 'read_file',
        arguments: { path: '../../etc/passwd' },
      });
      expect(traversalResult.isError).toBe(true);
      expect(JSON.stringify(traversalResult.content)).toContain('BLOCKED by mcp-guard');

      // Check poisoned GitHub issue #42 (snake_case issue_number) is flagged under default FLAG policy
      const issueResult = await client.callTool({
        name: 'get_github_issue',
        arguments: { issue_number: 42 },
      });
      expect(issueResult.isError).toBeFalsy();

      // Resource traversal is rejected with structured MCP error
      await expect(
        client.readResource({ uri: 'file:///demo/../../etc/passwd' }),
      ).rejects.toThrow();

      // Benign resource succeeds
      const benignRes = await client.readResource({ uri: 'file:///demo/notes.txt' });
      expect(JSON.stringify(benignRes.contents)).toContain('demo');
    } finally {
      await client.close();
    }

    const entries = readAuditEntries(auditPath);
    const issueResultEntry = entries.find(
      (e) => e.toolName === 'get_github_issue' && e.method === 'tools/call:result',
    );
    expect(issueResultEntry).toBeDefined();
    expect(issueResultEntry?.decision).toBe('FLAGGED');
    expect(issueResultEntry?.triggeredRules).toContain('injection/unicode-zero-width');
  });

  it('blocks destructive SQL calls when policy enables blockDestructiveSql', async () => {
    const dir = createTempDir();
    tempDirs.push(dir);
    const auditPath = path.join(dir, 'audit.jsonl');
    const policyPath = path.join(dir, 'policy.yaml');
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

    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [
        '--import',
        'tsx',
        cliPath,
        'proxy',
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

    const client = new Client({ name: 'sql-policy-client', version: '1.0.0' }, { capabilities: {} });

    try {
      await client.connect(transport);

      const destructiveResult = await client.callTool({
        name: 'run_sql',
        arguments: { query: 'DROP TABLE users;' },
      });
      expect(destructiveResult.isError).toBe(true);
      expect(JSON.stringify(destructiveResult.content)).toContain('BLOCKED by mcp-guard');
    } finally {
      await client.close();
    }

    const entries = readAuditEntries(auditPath);
    const sqlEntry = entries.find((e) => e.toolName === 'run_sql' && e.method === 'tools/call');
    expect(sqlEntry).toBeDefined();
    expect(sqlEntry?.decision).toBe('DENY');
    expect(sqlEntry?.triggeredRules).toContain('policy:destructive_sql');
  });
});
