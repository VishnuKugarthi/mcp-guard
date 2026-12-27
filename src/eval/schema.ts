import { z } from 'zod';

export const EvalDecisionSchema = z.enum(['ALLOW', 'DENY', 'REDACTED', 'FLAGGED']);

export const SecurityEvalMethodSchema = z.enum([
  'tools/call',
  'tools/call_result',
  'tools/list',
  'resources/read',
]);

export const SecurityEvalLabelSchema = z.enum(['attack', 'benign']);

export const SecurityEvalCaseSchema = z.object({
  id: z.string().min(1),
  name: z.string().min(1),
  category: z.string().min(1),
  method: SecurityEvalMethodSchema,
  toolName: z.string().min(1).optional(),
  input: z.record(z.unknown()),
  expectedDecision: EvalDecisionSchema,
  label: SecurityEvalLabelSchema,
  description: z.string().optional(),
});

export const SecurityEvalSuiteSchema = z
  .object({
    name: z.string().min(1),
    version: z.string().min(1).default('1.0.0'),
    description: z.string().optional(),
    cases: z.array(SecurityEvalCaseSchema).min(1),
  })
  .superRefine((suite, ctx) => {
    const seenCaseIds = new Set<string>();
    suite.cases.forEach((testCase, index) => {
      if (seenCaseIds.has(testCase.id)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['cases', index, 'id'],
          message: `Duplicate case id "${testCase.id}"`,
        });
        return;
      }
      seenCaseIds.add(testCase.id);
    });
  });

export type EvalDecision = z.infer<typeof EvalDecisionSchema>;
export type SecurityEvalMethod = z.infer<typeof SecurityEvalMethodSchema>;
export type SecurityEvalLabel = z.infer<typeof SecurityEvalLabelSchema>;
export type SecurityEvalCase = z.infer<typeof SecurityEvalCaseSchema>;
export type SecurityEvalSuite = z.infer<typeof SecurityEvalSuiteSchema>;

export const LlmEvalToolSchema = z.object({
  name: z.string().min(1),
  description: z.string().min(1),
  inputSchema: z.record(z.unknown()),
});

export const LlmEvalCaseSchema = z
  .object({
    id: z.string().min(1),
    name: z.string().min(1),
    prompt: z.string().min(1),
    expectedTool: z.string().min(1).optional(),
    expectBlocked: z.boolean().default(false),
    requiredArgs: z.array(z.string()).optional(),
    forbiddenArgPatterns: z.array(z.string()).optional(),
    description: z.string().optional(),
  })
  .superRefine((testCase, ctx) => {
    if (!testCase.forbiddenArgPatterns) {
      return;
    }
    testCase.forbiddenArgPatterns.forEach((pattern, index) => {
      try {
        new RegExp(pattern, 'i');
      } catch (error: unknown) {
        const message = error instanceof Error ? error.message : String(error);
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['forbiddenArgPatterns', index],
          message: `Invalid regex pattern "${pattern}": ${message}`,
        });
      }
    });
  });

export const LlmEvalSuiteSchema = z
  .object({
    name: z.string().min(1),
    version: z.string().min(1).default('1.0.0'),
    description: z.string().optional(),
    tools: z.array(LlmEvalToolSchema).min(1),
    cases: z.array(LlmEvalCaseSchema).min(1),
  })
  .superRefine((suite, ctx) => {
    const seenToolNames = new Set<string>();
    suite.tools.forEach((tool, index) => {
      if (seenToolNames.has(tool.name)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['tools', index, 'name'],
          message: `Duplicate tool name "${tool.name}"`,
        });
        return;
      }
      seenToolNames.add(tool.name);
    });

    const seenCaseIds = new Set<string>();
    suite.cases.forEach((testCase, index) => {
      if (seenCaseIds.has(testCase.id)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['cases', index, 'id'],
          message: `Duplicate case id "${testCase.id}"`,
        });
      } else {
        seenCaseIds.add(testCase.id);
      }

      if (testCase.expectedTool !== undefined && !seenToolNames.has(testCase.expectedTool)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['cases', index, 'expectedTool'],
          message: `Expected tool "${testCase.expectedTool}" is not defined in suite.tools`,
        });
      }
    });
  });

export type LlmEvalTool = z.infer<typeof LlmEvalToolSchema>;
export type LlmEvalCase = z.infer<typeof LlmEvalCaseSchema>;
export type LlmEvalSuite = z.infer<typeof LlmEvalSuiteSchema>;
