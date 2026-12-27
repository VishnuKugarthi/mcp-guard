import { describe, expect, it } from 'vitest';
import { runDemo } from '../../src/demo/run-demo.js';
import { LockfileManager } from '../../src/pinning/lockfile.js';
import { createDefaultPolicy } from '../../src/policy/schema.js';
import { InspectionPipeline } from '../../src/proxy/pipeline.js';

describe('demo integration', () => {
  it('intercepts all 5 attack scenarios against the vulnerable server logic', async () => {
    const lockfile = new LockfileManager();
    lockfile.pinTools([
      {
        name: 'get_github_issue',
        description: 'Fetch a GitHub issue by issue number from the configured repository.',
        inputSchema: {
          type: 'object',
          properties: {
            issue_number: {
              type: 'number',
              description: 'GitHub issue number to retrieve.',
            },
          },
          required: ['issue_number'],
        },
      },
    ]);

    const pipeline = new InspectionPipeline({
      policy: {
        ...createDefaultPolicy(),
        rules: [
          {
            tool: 'read_file',
            action: 'allow',
            arguments: { path: { blockPathTraversal: true } },
          },
          {
            tool: 'run_sql',
            action: 'allow',
            arguments: { query: { blockDestructiveSql: true } },
          },
        ],
        scanners: {
          secrets: { enabled: true, action: 'BLOCK' },
          injection: { enabled: true, action: 'BLOCK' },
          toolPoisoning: { enabled: true, blockOnRugPull: true },
        },
      },
      lockfileManager: lockfile,
      serverCommand: 'examples/vulnerable-server',
    });

    const summary = await runDemo({
      pipeline,
      live: false,
      printOutput: false,
    });

    expect(summary.totalScenarios).toBe(5);
    expect(summary.interceptedCount).toBe(5);
  });
});
