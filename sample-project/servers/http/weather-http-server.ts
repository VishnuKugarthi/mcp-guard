import http from 'node:http';
import crypto from 'node:crypto';

const PORT = Number.parseInt(process.env['PORT'] ?? '3001', 10);
const HOST = process.env['HOST'] ?? '127.0.0.1';

const WEATHER_DATA: Record<string, { tempC: number; condition: string; windKph: number }> = {
  london: { tempC: 11, condition: 'Light rain', windKph: 18 },
  tokyo: { tempC: 14, condition: 'Clear', windKph: 9 },
  nyc: { tempC: 6, condition: 'Partly cloudy', windKph: 22 },
  sf: { tempC: 15, condition: 'Sunny', windKph: 14 },
};

const TOOLS = [
  {
    name: 'get_weather',
    description: 'Get simulated current weather conditions for a city.',
    inputSchema: {
      type: 'object',
      properties: {
        city: { type: 'string', description: 'City name: london, tokyo, nyc, or sf.' },
      },
      required: ['city'],
    },
  },
  {
    name: 'list_alerts',
    description: 'List active simulated weather advisories.',
    inputSchema: {
      type: 'object',
      properties: {},
    },
  },
];

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

function readBody(req: http.IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => chunks.push(chunk));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function respond(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  payload: Record<string, unknown>,
  sessionId: string,
): void {
  const accept = req.headers.accept ?? '';
  const body = JSON.stringify(payload);
  res.setHeader('mcp-session-id', sessionId);

  if (accept.includes('text/event-stream') && !accept.includes('application/json')) {
    res.writeHead(200, { 'content-type': 'text/event-stream' });
    res.end(`event: message\ndata: ${body}\n\n`);
    return;
  }

  res.writeHead(200, { 'content-type': 'application/json' });
  res.end(body);
}

const server = http.createServer(async (req, res) => {
  const pathname = new URL(req.url ?? '/', 'http://127.0.0.1').pathname;

  if (req.method === 'GET' && pathname === '/health') {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ status: 'ok', server: 'weather-http-server', port: PORT }));
    return;
  }

  if (req.method !== 'POST' || pathname !== '/mcp') {
    res.writeHead(404, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ error: 'Use POST /mcp or GET /health' }));
    return;
  }

  const raw = await readBody(req);
  let msg: JsonRpcRequest;
  try {
    msg = JSON.parse(raw) as JsonRpcRequest;
  } catch {
    res.writeHead(400, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }));
    return;
  }

  const headerSession = req.headers['mcp-session-id'];
  const sessionId = typeof headerSession === 'string' && headerSession.length > 0
    ? headerSession
    : crypto.randomUUID();

  if (msg.method === 'initialize') {
    respond(req, res, {
      jsonrpc: '2.0',
      id: msg.id ?? null,
      result: {
        protocolVersion: '2025-03-26',
        capabilities: { tools: {}, resources: {} },
        serverInfo: { name: 'sample-weather-http-server', version: '1.0.0' },
      },
    }, sessionId);
    return;
  }

  if (msg.method === 'notifications/initialized') {
    res.writeHead(204);
    res.end();
    return;
  }

  if (msg.method === 'tools/list') {
    respond(req, res, {
      jsonrpc: '2.0',
      id: msg.id ?? null,
      result: { tools: TOOLS },
    }, sessionId);
    return;
  }

  if (msg.method === 'tools/call' && msg.params) {
    const name = String(msg.params['name'] ?? '');
    const args = (msg.params['arguments'] ?? {}) as Record<string, unknown>;

    if (name === 'get_weather') {
      const city = String(args['city'] ?? '').toLowerCase();
      const forecast = WEATHER_DATA[city];
      if (!forecast) {
        respond(req, res, {
          jsonrpc: '2.0',
          id: msg.id ?? null,
          result: {
            isError: true,
            content: [{ type: 'text', text: `Unknown city "${city}". Try: london, tokyo, nyc, sf.` }],
          },
        }, sessionId);
        return;
      }
      respond(req, res, {
        jsonrpc: '2.0',
        id: msg.id ?? null,
        result: {
          content: [{ type: 'text', text: JSON.stringify({ city, ...forecast }, null, 2) }],
        },
      }, sessionId);
      return;
    }

    if (name === 'list_alerts') {
      respond(req, res, {
        jsonrpc: '2.0',
        id: msg.id ?? null,
        result: {
          content: [{ type: 'text', text: JSON.stringify({ alerts: ['Coastal wind advisory for SF'] }, null, 2) }],
        },
      }, sessionId);
      return;
    }
  }

  if (msg.method === 'resources/read' && msg.params) {
    const uri = String(msg.params['uri'] ?? '');
    if (uri === 'weather://status') {
      respond(req, res, {
        jsonrpc: '2.0',
        id: msg.id ?? null,
        result: {
          contents: [{ uri, mimeType: 'application/json', text: JSON.stringify({ healthy: true, cities: Object.keys(WEATHER_DATA) }) }],
        },
      }, sessionId);
      return;
    }
  }

  respond(req, res, {
    jsonrpc: '2.0',
    id: msg.id ?? null,
    error: { code: -32601, message: `Method not found: ${String(msg.method)}` },
  }, sessionId);
});

server.listen(PORT, HOST, () => {
  process.stdout.write(`[sample-weather-http-server] Listening at http://${HOST}:${PORT}/mcp\n`);
});
