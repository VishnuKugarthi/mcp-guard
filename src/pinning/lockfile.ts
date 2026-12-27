import { createHash, randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { z } from 'zod';
import type { McpToolDefinition, ScannerFinding } from '../types.js';
import { scanToolDescription } from './description-scanner.js';

export const LockfileToolEntrySchema = z.object({
  hash: z.string().min(1),
  descriptionHash: z.string().min(1),
  schemaHash: z.string().min(1),
  pinnedAt: z.string().min(1),
  descriptionPreview: z.string(),
});
export type LockfileToolEntry = z.infer<typeof LockfileToolEntrySchema>;

export const LockfileSchema = z.object({
  version: z.literal('1'),
  updatedAt: z.string().min(1),
  tools: z.record(z.string(), LockfileToolEntrySchema),
});
export type LockfileData = z.infer<typeof LockfileSchema>;

export interface ModifiedToolReport {
  toolName: string;
  expectedHash: string;
  actualHash: string;
  descriptionChanged: boolean;
  schemaChanged: boolean;
}

export interface ToolVerificationResult {
  ok: boolean;
  unpinned: McpToolDefinition[];
  modified: ModifiedToolReport[];
  added: McpToolDefinition[];
  findings: ScannerFinding[];
  unpinnedFindings: ScannerFinding[];
}

const MAX_SORT_DEPTH = 64;

function createToolMap(): Record<string, LockfileToolEntry> {
  return Object.create(null) as Record<string, LockfileToolEntry>;
}

function cloneToolMap(source: Record<string, LockfileToolEntry>): Record<string, LockfileToolEntry> {
  const target = createToolMap();
  for (const key of Object.keys(source)) {
    const entry = source[key];
    if (entry !== undefined) {
      target[key] = entry;
    }
  }
  return target;
}

function sortValueRecursively(
  value: unknown,
  seen: WeakSet<object> = new WeakSet(),
  depth = 0
): unknown {
  if (depth > MAX_SORT_DEPTH) {
    return '[MaxDepth]';
  }

  if (Array.isArray(value)) {
    if (seen.has(value)) {
      return '[Circular]';
    }
    seen.add(value);
    try {
      return value.map((item) => sortValueRecursively(item, seen, depth + 1));
    } finally {
      seen.delete(value);
    }
  }

  if (value !== null && typeof value === 'object') {
    if (seen.has(value)) {
      return '[Circular]';
    }
    seen.add(value);
    try {
      const record = value as Record<string, unknown>;
      const sorted = Object.create(null) as Record<string, unknown>;
      const keys = Object.keys(record).sort();
      for (const key of keys) {
        const entry = record[key];
        if (entry !== undefined) {
          sorted[key] = sortValueRecursively(entry, seen, depth + 1);
        }
      }
      return sorted;
    } finally {
      seen.delete(value);
    }
  }

  return value;
}

export function canonicalSerialize(value: unknown): string {
  return JSON.stringify(sortValueRecursively(value));
}

export function computeCanonicalHash(value: unknown): string {
  return createHash('sha256').update(canonicalSerialize(value), 'utf8').digest('hex');
}

export function computeToolHash(tool: McpToolDefinition): string {
  const payload = Object.create(null) as Record<string, unknown>;
  payload.name = tool.name;
  payload.description = tool.description ?? '';
  payload.inputSchema = tool.inputSchema;

  if (Object.hasOwn(tool, 'title') && tool.title !== undefined) {
    payload.title = tool.title;
  }
  if (Object.hasOwn(tool, 'outputSchema') && tool.outputSchema !== undefined) {
    payload.outputSchema = tool.outputSchema;
  }
  if (Object.hasOwn(tool, 'annotations') && tool.annotations !== undefined) {
    payload.annotations = tool.annotations;
  }
  if (Object.hasOwn(tool, '_meta') && tool._meta !== undefined) {
    payload._meta = tool._meta;
  }

  return computeCanonicalHash(payload);
}

function buildDescriptionPreview(description: string | undefined, maxLength = 120): string {
  if (!description) {
    return '';
  }
  const normalized = description.replace(/\s+/g, ' ').trim();
  if (normalized.length <= maxLength) {
    return normalized;
  }
  return `${normalized.slice(0, maxLength)}...`;
}

export class LockfileManager {
  private data: LockfileData;

  constructor(initialData?: LockfileData) {
    this.data = initialData
      ? {
          version: initialData.version,
          updatedAt: initialData.updatedAt,
          tools: cloneToolMap(initialData.tools),
        }
      : {
          version: '1',
          updatedAt: new Date().toISOString(),
          tools: createToolMap(),
        };
  }

  public getData(): LockfileData {
    return this.data;
  }

  public load(filePath: string): LockfileData {
    if (!existsSync(filePath)) {
      this.data = {
        version: '1',
        updatedAt: new Date().toISOString(),
        tools: createToolMap(),
      };
      return this.data;
    }

    const rawContent = readFileSync(filePath, 'utf8');
    const parsedJson: unknown = JSON.parse(rawContent);
    if (typeof parsedJson !== 'object' || parsedJson === null || Array.isArray(parsedJson)) {
      throw new Error('Invalid lockfile: expected a JSON object');
    }

    const rawObj = parsedJson as Record<string, unknown>;
    const header = z
      .object({
        version: z.literal('1'),
        updatedAt: z.string().min(1),
      })
      .parse(rawObj);

    const rawTools = rawObj.tools;
    if (typeof rawTools !== 'object' || rawTools === null || Array.isArray(rawTools)) {
      throw new Error('Invalid lockfile: "tools" must be a JSON object');
    }

    // Parse own keys into a null-prototype map so "__proto__", "constructor", and "toString" stay safe.
    const safeTools = createToolMap();
    const rawToolsRecord = rawTools as Record<string, unknown>;
    for (const key of Object.keys(rawToolsRecord)) {
      safeTools[key] = LockfileToolEntrySchema.parse(rawToolsRecord[key]);
    }

    this.data = {
      version: header.version,
      updatedAt: header.updatedAt,
      tools: safeTools,
    };
    return this.data;
  }

  public save(filePath: string): void {
    const dir = dirname(filePath);
    if (!existsSync(dir)) {
      mkdirSync(dir, { recursive: true });
    }
    const tempPath = `${filePath}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`;
    const serialized = `${JSON.stringify(this.data, null, 2)}\n`;
    try {
      writeFileSync(tempPath, serialized, 'utf8');
      renameSync(tempPath, filePath);
    } catch (err) {
      try {
        if (existsSync(tempPath)) {
          unlinkSync(tempPath);
        }
      } catch {
        // Ignore cleanup failures and rethrow original error.
      }
      throw err;
    }
  }

  public pinTools(tools: McpToolDefinition[]): LockfileData {
    const now = new Date().toISOString();
    const nextTools = cloneToolMap(this.data.tools);

    for (const tool of tools) {
      const description = tool.description ?? '';
      nextTools[tool.name] = {
        hash: computeToolHash(tool),
        descriptionHash: computeCanonicalHash(description),
        schemaHash: computeCanonicalHash(tool.inputSchema),
        pinnedAt: now,
        descriptionPreview: buildDescriptionPreview(description),
      };
    }

    this.data = {
      version: '1',
      updatedAt: now,
      tools: nextTools,
    };

    return this.data;
  }

  public verifyTools(tools: McpToolDefinition[]): ToolVerificationResult {
    const unpinned: McpToolDefinition[] = [];
    const added: McpToolDefinition[] = [];
    const modified: ModifiedToolReport[] = [];
    const findings: ScannerFinding[] = [];
    const unpinnedFindings: ScannerFinding[] = [];

    for (const tool of tools) {
      const descriptionFindings = scanToolDescription(tool);
      findings.push(...descriptionFindings);

      const pinned = Object.hasOwn(this.data.tools, tool.name)
        ? this.data.tools[tool.name]
        : undefined;
      if (!pinned) {
        unpinned.push(tool);
        added.push(tool);
        unpinnedFindings.push({
          ruleId: 'poisoning:unpinned_tool',
          category: 'tool_poisoning',
          severity: 'LOW',
          message: `Tool "${tool.name}" is not pinned in the lockfile`,
          path: `tools.${tool.name}`,
        });
        continue;
      }

      const actualHash = computeToolHash(tool);
      const actualDescriptionHash = computeCanonicalHash(tool.description ?? '');
      const actualSchemaHash = computeCanonicalHash(tool.inputSchema);

      if (actualHash !== pinned.hash) {
        const descriptionChanged = actualDescriptionHash !== pinned.descriptionHash;
        const schemaChanged = actualSchemaHash !== pinned.schemaHash;
        modified.push({
          toolName: tool.name,
          expectedHash: pinned.hash,
          actualHash,
          descriptionChanged,
          schemaChanged,
        });

        const changedParts: string[] = [];
        if (descriptionChanged) {
          changedParts.push('description');
        }
        if (schemaChanged) {
          changedParts.push('inputSchema');
        }
        const detail = changedParts.length > 0 ? changedParts.join(' and ') : 'definition';

        findings.push({
          ruleId: 'poisoning:rug_pull_detected',
          category: 'tool_poisoning',
          severity: 'CRITICAL',
          message: `Tool "${tool.name}" changed its ${detail} since it was pinned in the lockfile`,
          path: `tools.${tool.name}`,
          matchPreview: `expected ${pinned.hash.slice(0, 12)}, got ${actualHash.slice(0, 12)}`,
        });
      }
    }

    const ok = modified.length === 0 && findings.length === 0;
    return {
      ok,
      unpinned,
      modified,
      added,
      findings,
      unpinnedFindings,
    };
  }
}
