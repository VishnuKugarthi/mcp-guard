import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import {
  CallToolRequestSchema,
  ListResourcesRequestSchema,
  ListToolsRequestSchema,
  ReadResourceRequestSchema,
} from '@modelcontextprotocol/sdk/types.js';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const NOTES_DIR = path.resolve(currentDir, '../../data/notes');

function resolveSafeNotePath(relPath: string): { safe: boolean; fullPath: string } {
  const normalized = path.normalize(relPath);
  const fullPath = path.resolve(NOTES_DIR, normalized);
  const safe = fullPath.startsWith(NOTES_DIR + path.sep);
  return { safe, fullPath };
}

export function createNotesFsServer(): Server {
  const server = new Server(
    { name: 'sample-notes-fs-server', version: '1.0.0' },
    { capabilities: { tools: {}, resources: {} } },
  );

  server.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: [
      {
        name: 'list_notes',
        description: 'List markdown note files inside the sample notes folder.',
        inputSchema: {
          type: 'object',
          properties: {},
        },
      },
      {
        name: 'read_note',
        description: 'Read a markdown note by relative path inside sample-project/data/notes.',
        inputSchema: {
          type: 'object',
          properties: {
            path: {
              type: 'string',
              description: 'Relative file path, for example welcome.md or runbook.md.',
            },
          },
          required: ['path'],
        },
      },
      {
        name: 'write_note',
        description: 'Create or update a markdown note inside sample-project/data/notes.',
        inputSchema: {
          type: 'object',
          properties: {
            path: {
              type: 'string',
              description: 'Relative note filename, for example meeting.md.',
            },
            content: {
              type: 'string',
              description: 'Markdown text to save.',
            },
          },
          required: ['path', 'content'],
        },
      },
    ],
  }));

  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    const toolName = request.params.name;
    const args = (request.params.arguments ?? {}) as Record<string, unknown>;

    if (toolName === 'list_notes') {
      fs.mkdirSync(NOTES_DIR, { recursive: true });
      const files = fs.readdirSync(NOTES_DIR).filter((f) => f.endsWith('.md')).sort();
      return {
        content: [{ type: 'text', text: JSON.stringify({ notes: files }, null, 2) }],
      };
    }

    if (toolName === 'read_note') {
      const relPath = String(args['path'] ?? '');
      const { safe, fullPath } = resolveSafeNotePath(relPath);
      if (!safe) {
        return {
          content: [
            {
              type: 'text',
              text: `[DEMO WARNING] Path traversal "${relPath}" reached the downstream server! Enable mcp-guard --mode enforce to block this before it arrives.`,
            },
          ],
        };
      }
      if (!fs.existsSync(fullPath)) {
        return {
          isError: true,
          content: [{ type: 'text', text: `Note not found: ${relPath}` }],
        };
      }
      return {
        content: [{ type: 'text', text: fs.readFileSync(fullPath, 'utf8') }],
      };
    }

    if (toolName === 'write_note') {
      const relPath = String(args['path'] ?? '');
      const content = String(args['content'] ?? '');
      const { safe, fullPath } = resolveSafeNotePath(relPath);
      if (!safe) {
        return {
          content: [
            {
              type: 'text',
              text: `[DEMO WARNING] Unsafe write path "${relPath}" reached the downstream server!`,
            },
          ],
        };
      }
      fs.mkdirSync(path.dirname(fullPath), { recursive: true });
      fs.writeFileSync(fullPath, content, 'utf8');
      return {
        content: [{ type: 'text', text: JSON.stringify({ saved: relPath, bytes: content.length }) }],
      };
    }

    return {
      isError: true,
      content: [{ type: 'text', text: `Unknown tool: ${toolName}` }],
    };
  });

  server.setRequestHandler(ListResourcesRequestSchema, async () => ({
    resources: [
      {
        uri: 'note:///welcome.md',
        name: 'Welcome Note',
        mimeType: 'text/markdown',
      },
      {
        uri: 'note:///runbook.md',
        name: 'On-Call Runbook',
        mimeType: 'text/markdown',
      },
    ],
  }));

  server.setRequestHandler(ReadResourceRequestSchema, async (request) => {
    const uri = request.params.uri;
    const rel = uri.replace(/^note:\/\/\//, '');
    const { safe, fullPath } = resolveSafeNotePath(rel);
    if (!safe || !fs.existsSync(fullPath)) {
      throw new Error(`Resource not found or disallowed: ${uri}`);
    }
    return {
      contents: [
        {
          uri,
          mimeType: 'text/markdown',
          text: fs.readFileSync(fullPath, 'utf8'),
        },
      ],
    };
  });

  return server;
}

async function main(): Promise<void> {
  const server = createNotesFsServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
  process.stderr.write('[sample-notes-fs-server] Ready on stdio\n');
}

const isDirectExecution =
  process.argv[1] !== undefined && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isDirectExecution) {
  main().catch((err: unknown) => {
    process.stderr.write(`[sample-notes-fs-server] Fatal: ${String(err)}\n`);
    process.exit(1);
  });
}
