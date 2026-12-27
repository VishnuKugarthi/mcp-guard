export type AuditDecision = 'ALLOW' | 'DENY' | 'REDACTED' | 'FLAGGED';

export type Severity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export type SecretAction = 'BLOCK' | 'REDACT';

export type InjectionAction = 'BLOCK' | 'SANITIZE' | 'FLAG';

export type RolloutMode = 'shadow' | 'redact' | 'enforce';

export interface IdentityContext {
  actor?: string;
  team?: string;
  role?: string;
}

export interface McpToolDefinition {
  name: string;
  description?: string;
  inputSchema: Record<string, unknown>;
  [key: string]: unknown;
}

export interface AuditEntry {
  timestamp: string;
  sessionId: string;
  actor?: string;
  team?: string;
  role?: string;
  mode?: RolloutMode;
  wouldHaveBlocked?: boolean;
  serverCommand: string;
  method: string;
  toolName?: string;
  resourceUri?: string;
  decision: AuditDecision;
  triggeredRules: string[];
  latencyMs: number;
  inputHash: string;
  outputHash?: string;
  severity?: Severity;
  details?: string;
}

export interface ScannerFinding {
  ruleId: string;
  category: 'secret' | 'pii' | 'prompt_injection' | 'unicode_smuggling' | 'encoded_payload' | 'tool_poisoning' | 'policy';
  severity: Severity;
  message: string;
  path?: string;
  matchPreview?: string;
}

export interface ScanResult<T = unknown> {
  decision: AuditDecision;
  modified: boolean;
  value: T;
  findings: ScannerFinding[];
  wouldHaveBlocked?: boolean;
}

export interface SecurityAlert {
  severity: Severity;
  ruleId: string;
  message: string;
  toolName?: string;
  timestamp: string;
}
