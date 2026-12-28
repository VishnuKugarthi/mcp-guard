import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const sampleRoot = path.resolve(currentDir, '..');
const guardCli = path.resolve(sampleRoot, '../dist/cli.js');
const policyPath = path.resolve(sampleRoot, 'policy.yaml');

async function testGuardedServer(params: {
  name: string;
  serverScript: string;
  auditLog: string;
  calls: Array<{ label: string; tool: string; args: Record<string, unknown> }>;
}): Promise<void> {
  console.log(`\n=== ${params.name} ===`);
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [
      guardCli,
      'proxy',
      '--mode',
      'enforce',
      '--policy',
      policyPath,
      '--actor',
      'demo@example.com',
      '--team',
      'platform',
      '--role',
      'engineer',
      '--audit-log',
      params.auditLog,
      '--log-level',
      'warn',
      '--',
      process.execPath,
      '--import',
      'tsx',
      params.serverScript,
    ],
    stderr: 'inherit',
  });

  const client = new Client({ name: 'sample-test-client', version: '1.0.0' }, { capabilities: {} });
  try {
    await client.connect(transport);
    const listed = await client.listTools();
    console.log('Tools:', listed.tools.map((t) => t.name).join(', '));

    for (const c of params.calls) {
      const res = await client.callTool({ name: c.tool, arguments: c.args });
      const content = res.content as Array<{ type?: string; text?: string }> | undefined;
      const preview = (content?.[0]?.text ?? '').replace(/\s+/g, ' ').slice(0, 120);
      console.log(`  [${c.label}] isError=${Boolean(res.isError)} -> ${preview}`);
    }
  } finally {
    await client.close();
  }
}

async function main(): Promise<void> {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-guard-sample-'));
  const auditLog = path.join(tmpDir, 'audit.jsonl');

  try {
    await testGuardedServer({
      name: 'notes-fs-server (stdio)',
      serverScript: path.resolve(sampleRoot, 'servers/stdio/notes-fs-server.ts'),
      auditLog,
      calls: [
        { label: 'benign list_notes', tool: 'list_notes', args: {} },
        { label: 'benign read_note', tool: 'read_note', args: { path: 'welcome.md' } },
        { label: 'attack path traversal', tool: 'read_note', args: { path: '../../etc/passwd' } },
      ],
    });

    await testGuardedServer({
      name: 'data-query-server (stdio)',
      serverScript: path.resolve(sampleRoot, 'servers/stdio/data-query-server.ts'),
      auditLog,
      calls: [
        { label: 'benign SELECT', tool: 'query_analytics', args: { sql: 'SELECT * FROM users' } },
        { label: 'attack DROP TABLE', tool: 'query_analytics', args: { sql: 'DROP TABLE users;' } },
      ],
    });

    await testGuardedServer({
      name: 'tickets-server (stdio)',
      serverScript: path.resolve(sampleRoot, 'servers/stdio/tickets-server.ts'),
      auditLog,
      calls: [
        { label: 'benign get_ticket TKT-101', tool: 'get_ticket', args: { ticketId: 'TKT-101' } },
        { label: 'attack secret leak in create_ticket', tool: 'create_ticket', args: { title: 'Debug', body: 'token=ghp_1234567890abcdefghijklmnopqrstuvwxyz1234' } },
        { label: 'attack poisoned ticket TKT-104', tool: 'get_ticket', args: { ticketId: 'TKT-104' } },
      ],
    });

    console.log(`\nDone! Audit log written to: ${auditLog}`);
    console.log(`Inspect with: node ../dist/cli.js stats --audit-log ${auditLog}`);
  } catch (err) {
    console.error(err);
    process.exitCode = 1;
  }
}

main();
