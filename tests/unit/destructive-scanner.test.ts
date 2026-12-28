import { describe, expect, it } from 'vitest';
import { createDefaultPolicy } from '../../src/policy/schema.js';
import { InspectionPipeline } from '../../src/proxy/pipeline.js';
import {
  isDestructiveToolAnnotation,
  isWriteToolAnnotation,
  scanDestructiveArgs,
} from '../../src/scanners/destructive-scanner.js';

describe('vendor-agnostic destructive scanner', () => {
  it('catches multiplexed Trello-style archive/close calls with zero vendor tool config', () => {
    expect(scanDestructiveArgs({ boardId: 'abc123', closed: true }).length).toBeGreaterThan(0);
    expect(scanDestructiveArgs({ action: 'archive', id: '1' })[0]?.ruleId).toBe(
      'policy:destructive_intent',
    );
    expect(scanDestructiveArgs({ operation: 'deleteBoard' })[0]?.ruleId).toBe(
      'policy:destructive_intent',
    );
    expect(scanDestructiveArgs({ op: 'purge', target: 'cache' })[0]?.ruleId).toBe(
      'policy:destructive_intent',
    );
    expect(scanDestructiveArgs({ payload: { state: 'archived' } })[0]?.path).toBe('payload.state');
    expect(scanDestructiveArgs({ options: { permanentDelete: true } })[0]?.path).toBe(
      'options.permanentDelete',
    );
  });

  it('allows benign create, read, and list calls without false positives', () => {
    expect(scanDestructiveArgs({ name: 'mcp-guard', closed: false })).toEqual([]);
    expect(scanDestructiveArgs({ action: 'create', title: 'New card' })).toEqual([]);
    expect(scanDestructiveArgs({ city: 'tokyo' })).toEqual([]);
    expect(scanDestructiveArgs({ sql: 'SELECT * FROM users' })).toEqual([]);
    expect(scanDestructiveArgs({ title: 'How to delete old logs safely' })).toEqual([]);
  });

  it('handles circular references safely', () => {
    const obj: Record<string, unknown> = { action: 'create' };
    obj['self'] = obj;
    expect(scanDestructiveArgs(obj)).toEqual([]);
  });

  it('supports extraDestructiveActions', () => {
    expect(
      scanDestructiveArgs({ action: 'freeze_account' }, { extraActions: ['freeze'] })[0]?.ruleId,
    ).toBe('policy:destructive_intent');
  });

  it('reads standard MCP annotations', () => {
    expect(
      isDestructiveToolAnnotation({
        name: 'custom_tool',
        inputSchema: { type: 'object' },
        annotations: { destructiveHint: true },
      }),
    ).toBe(true);
    expect(
      isWriteToolAnnotation({
        name: 'custom_writer',
        inputSchema: { type: 'object' },
        annotations: { readOnlyHint: false },
      }),
    ).toBe(true);
  });

  it('blocks destructive calls and readonly writes globally inside InspectionPipeline', () => {
    const policy = {
      ...createDefaultPolicy(),
      scanners: {
        destructiveGuard: {
          enabled: true,
          blockDestructiveHints: true,
          blockDestructiveArgs: true,
          readonlyBlocksWrites: true,
        },
      },
    };
    const pipeline = new InspectionPipeline({ policy });
    pipeline.inspectToolList([
      {
        name: 'any_vendor_board_tool',
        description: 'Manages boards.',
        inputSchema: { type: 'object' },
        annotations: { readOnlyHint: false },
      },
      {
        name: 'any_vendor_nuke_tool',
        description: 'Removes workspace data.',
        inputSchema: { type: 'object' },
        annotations: { destructiveHint: true },
      },
    ]);

    // Benign create passes for engineer
    expect(
      pipeline.inspectToolCallArgs(
        'any_vendor_board_tool',
        { name: 'mcp-guard', action: 'create' },
        's1',
        { role: 'engineer' },
      ).decision,
    ).toBe('ALLOW');

    // Archiving/closing is blocked globally without mentioning the tool name in policy.yaml
    expect(
      pipeline.inspectToolCallArgs(
        'any_vendor_board_tool',
        { id: '123', closed: true },
        's1',
        { role: 'engineer' },
      ).decision,
    ).toBe('DENY');

    // Tool declaring MCP destructiveHint=true is blocked globally
    expect(
      pipeline.inspectToolCallArgs('any_vendor_nuke_tool', {}, 's1', { role: 'engineer' }).decision,
    ).toBe('DENY');

    // Non-readOnly tool is blocked automatically for readonly role
    expect(
      pipeline.inspectToolCallArgs(
        'any_vendor_board_tool',
        { name: 'mcp-guard' },
        's1',
        { role: 'readonly' },
      ).decision,
    ).toBe('DENY');
  });
});
