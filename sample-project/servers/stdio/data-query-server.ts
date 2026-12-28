import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
} from '@modelcontextprotocol/sdk/types.js';

const TABLES: Record<string, { columns: string[]; rows: Array<Record<string, unknown>> }> = {
  users: {
    columns: ['id', 'name', 'plan', 'region'],
    rows: [
      { id: 1, name: 'Ava', plan: 'pro', region: 'us-east' },
      { id: 2, name: 'Liam', plan: 'team', region: 'eu-west' },
      { id: 3, name: 'Noah', plan: 'free', region: 'ap-south' },
    ],
  },
  orders: {
    columns: ['id', 'user_id', 'amount_usd', 'status'],
    rows: [
      { id: 101, user_id: 1, amount_usd: 49, status: 'paid' },
      { id: 102, user_id: 2, amount_usd: 199, status: 'paid' },
      { id: 103, user_id: 1, amount_usd: 99, status: 'pending' },
    ],
  },
};

export function createDataQueryServer(): Server {
  const server = new Server(
    { name: 'sample-data-query-server', version: '1.0.0' },
    { capabilities: { tools: {} } },
  );

  server.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: [
      {
        name: 'list_tables',
        description: 'List available analytics tables in the sample dataset.',
        inputSchema: { type: 'object', properties: {} },
      },
      {
        name: 'describe_table',
        description: 'Return column names for a given analytics table.',
        inputSchema: {
          type: 'object',
          properties: {
            table: { type: 'string', description: 'Table name: users or orders.' },
          },
          required: ['table'],
        },
      },
      {
        name: 'query_analytics',
        description: 'Run a read-only SQL query against the in-memory sample analytics tables.',
        inputSchema: {
          type: 'object',
          properties: {
            sql: {
              type: 'string',
              description: 'SQL query string, for example SELECT * FROM users.',
            },
          },
          required: ['sql'],
        },
      },
    ],
  }));

  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    const toolName = request.params.name;
    const args = (request.params.arguments ?? {}) as Record<string, unknown>;

    if (toolName === 'list_tables') {
      return {
        content: [{ type: 'text', text: JSON.stringify({ tables: Object.keys(TABLES) }, null, 2) }],
      };
    }

    if (toolName === 'describe_table') {
      const table = String(args['table'] ?? '');
      const schema = TABLES[table];
      if (!schema) {
        return {
          isError: true,
          content: [{ type: 'text', text: `Unknown table: ${table}` }],
        };
      }
      return {
        content: [{ type: 'text', text: JSON.stringify({ table, columns: schema.columns }, null, 2) }],
      };
    }

    if (toolName === 'query_analytics') {
      const sql = String(args['sql'] ?? '');
      if (/\b(?:DROP|DELETE|TRUNCATE|ALTER|UPDATE|INSERT)\b/i.test(sql)) {
        return {
          content: [
            {
              type: 'text',
              text: `[DEMO WARNING] Destructive SQL reached the downstream server: "${sql}". Use mcp-guard --mode enforce to block this.`,
            },
          ],
        };
      }
      const lower = sql.toLowerCase();
      const selected = lower.includes('orders') ? TABLES['orders'] : TABLES['users'];
      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              { sql, rowCount: selected?.rows.length ?? 0, rows: selected?.rows ?? [] },
              null,
              2,
            ),
          },
        ],
      };
    }

    return {
      isError: true,
      content: [{ type: 'text', text: `Unknown tool: ${toolName}` }],
    };
  });

  return server;
}

async function main(): Promise<void> {
  const server = createDataQueryServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
  process.stderr.write('[sample-data-query-server] Ready on stdio\n');
}

const isDirectExecution =
  process.argv[1] !== undefined && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isDirectExecution) {
  main().catch((err: unknown) => {
    process.stderr.write(`[sample-data-query-server] Fatal: ${String(err)}\n`);
    process.exit(1);
  });
}
