import { performance } from 'node:perf_hooks';
import type { AuditLogger } from '../audit/logger.js';
import { hashPayload } from '../audit/logger.js';
import type { PipelineEvaluator, ToolListInspectionResult } from '../eval/red-team-runner.js';
import { LockfileManager } from '../pinning/lockfile.js';
import { PolicyEngine } from '../policy/engine.js';
import type { PolicyConfig } from '../policy/schema.js';
import {
  isDestructiveToolAnnotation,
  isWriteToolAnnotation,
  scanDestructiveArgs,
} from '../scanners/destructive-scanner.js';
import { scanPromptInjection } from '../scanners/injection-scanner.js';
import { scanSecrets } from '../scanners/secret-scanner.js';
import type {
  AuditDecision,
  IdentityContext,
  McpToolDefinition,
  RolloutMode,
  ScannerFinding,
  ScanResult,
  SecurityAlert,
  Severity,
} from '../types.js';
import { StderrLogger } from './stderr-logger.js';

export interface InspectionPipelineOptions {
  policy: PolicyConfig;
  mode?: RolloutMode;
  identity?: IdentityContext;
  lockfileManager?: LockfileManager;
  auditLogger?: AuditLogger;
  logger?: StderrLogger;
  serverCommand?: string;
  sessionId?: string;
  onAlert?: (alert: SecurityAlert) => void;
}

const SEVERITY_RANK: Record<Severity, number> = {
  LOW: 1,
  MEDIUM: 2,
  HIGH: 3,
  CRITICAL: 4,
};

function highestSeverity(findings: ScannerFinding[]): Severity | undefined {
  let best: Severity | undefined;
  for (const f of findings) {
    if (!best || SEVERITY_RANK[f.severity] > SEVERITY_RANK[best]) {
      best = f.severity;
    }
  }
  return best;
}

function decisionFromFindings(
  baseDecision: AuditDecision,
  findings: ScannerFinding[],
): AuditDecision {
  if (baseDecision === 'DENY') {
    return 'DENY';
  }
  if (baseDecision === 'REDACTED') {
    return 'REDACTED';
  }
  if (findings.length > 0) {
    return 'FLAGGED';
  }
  return baseDecision;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Unified bidirectional inspection pipeline shared by the stdio proxy,
 * HTTP proxy, demo runner, red-team eval runner, and latency benchmarks.
 */
export class InspectionPipeline implements PipelineEvaluator {
  private readonly policy: PolicyConfig;
  private readonly mode: RolloutMode;
  private readonly defaultIdentity: IdentityContext;
  private readonly policyEngine: PolicyEngine;
  private readonly lockfileManager: LockfileManager;
  private readonly auditLogger?: AuditLogger;
  private readonly logger: StderrLogger;
  private readonly serverCommand: string;
  private readonly defaultSessionId: string;
  private readonly onAlert?: (alert: SecurityAlert) => void;
  private readonly toolAnnotations = new Map<
    string,
    { destructive: boolean; write: boolean }
  >();

  constructor(options: InspectionPipelineOptions) {
    this.policy = options.policy;
    this.mode = options.mode ?? 'enforce';
    this.defaultIdentity = options.identity ?? {};
    this.policyEngine = new PolicyEngine(options.policy);
    this.lockfileManager = options.lockfileManager ?? new LockfileManager();
    this.auditLogger = options.auditLogger;
    this.logger = options.logger ?? new StderrLogger('silent');
    this.serverCommand = options.serverCommand ?? 'unknown';
    this.defaultSessionId = options.sessionId ?? 'default';
    this.onAlert = options.onAlert;
  }

  getMode(): RolloutMode {
    return this.mode;
  }

  getIdentity(): IdentityContext {
    return this.defaultIdentity;
  }

  getPolicy(): PolicyConfig {
    return this.policy;
  }

  getLockfileManager(): LockfileManager {
    return this.lockfileManager;
  }

  /**
   * Inspects tools returned from `tools/list` for description poisoning
   * and lockfile rug-pull drift.
   */
  inspectToolList(
    tools: McpToolDefinition[],
    sessionId = this.defaultSessionId,
    identity?: IdentityContext,
  ): ToolListInspectionResult {
    const start = performance.now();
    const mergedIdentity = this.mergeIdentity(identity);
    const toolPoisoningCfg = this.policy.scanners?.toolPoisoning;
    const enabled = toolPoisoningCfg?.enabled ?? true;
    const blockOnRugPull = toolPoisoningCfg?.blockOnRugPull ?? true;

    const allFindings: ScannerFinding[] = [];
    const blockedSet = new Set<string>();
    const allowedTools: McpToolDefinition[] = [];

    if (!enabled) {
      return {
        tools,
        blockedTools: [],
        findings: [],
        decision: 'ALLOW',
      };
    }

    const verification = this.lockfileManager.verifyTools(tools);
    allFindings.push(...verification.findings);

    for (const mod of verification.modified) {
      const alert: SecurityAlert = {
        severity: 'CRITICAL',
        ruleId: 'poisoning:rug_pull_detected',
        toolName: mod.toolName,
        message: `CRITICAL rug-pull detected for tool "${mod.toolName}" (expected ${mod.expectedHash.slice(0, 12)}, got ${mod.actualHash.slice(0, 12)})`,
        timestamp: new Date().toISOString(),
      };
      this.emitAlert(alert);
      if (blockOnRugPull) {
        blockedSet.add(mod.toolName);
      }
    }

    const descFindingsByTool = new Map<string, ScannerFinding[]>();
    for (const finding of verification.findings) {
      if (finding.path?.startsWith('tools.') && finding.path.endsWith('.description')) {
        const toolName = finding.path.slice('tools.'.length, -'.description'.length);
        const list = descFindingsByTool.get(toolName) ?? [];
        list.push(finding);
        descFindingsByTool.set(toolName, list);
      }
    }

    for (const tool of tools) {
      this.toolAnnotations.set(tool.name, {
        destructive: isDestructiveToolAnnotation(tool),
        write: isWriteToolAnnotation(tool),
      });
      const descFindings = descFindingsByTool.get(tool.name);
      if (descFindings && descFindings.length > 0) {
        const hasCriticalOrHigh = descFindings.some(
          (f) => f.severity === 'CRITICAL' || f.severity === 'HIGH',
        );
        if (hasCriticalOrHigh) {
          this.emitAlert({
            severity: highestSeverity(descFindings) ?? 'HIGH',
            ruleId: descFindings[0]?.ruleId ?? 'TOOL_POISONING',
            toolName: tool.name,
            message: `Tool description poisoning detected on "${tool.name}"`,
            timestamp: new Date().toISOString(),
          });
          blockedSet.add(tool.name);
        }
      }

      if (!blockedSet.has(tool.name)) {
        allowedTools.push(tool);
      }
    }

    const blockedTools = [...blockedSet];
    const wouldHaveBlocked = blockedTools.length > 0;
    const enforceBlocking = this.mode === 'enforce';
    const returnedTools = enforceBlocking ? allowedTools : tools;
    const effectiveBlockedTools = enforceBlocking ? blockedTools : [];
    const decision: AuditDecision = wouldHaveBlocked
      ? enforceBlocking
        ? 'DENY'
        : 'FLAGGED'
      : allFindings.length > 0
        ? 'FLAGGED'
        : 'ALLOW';

    const latencyMs = Math.round((performance.now() - start) * 1000) / 1000;
    this.recordAudit({
      sessionId,
      identity: mergedIdentity,
      method: 'tools/list',
      decision,
      wouldHaveBlocked,
      findings: allFindings,
      latencyMs,
      inputHash: hashPayload({ toolCount: tools.length, names: tools.map((t) => t.name) }),
      outputHash: hashPayload({
        allowed: returnedTools.map((t) => t.name),
        blocked: effectiveBlockedTools,
      }),
      details:
        blockedTools.length > 0
          ? enforceBlocking
            ? `Blocked tools: ${blockedTools.join(', ')}`
            : `[${this.mode}] Would have blocked tools: ${blockedTools.join(', ')}`
          : undefined,
    });

    return {
      tools: returnedTools,
      blockedTools: effectiveBlockedTools,
      findings: allFindings,
      decision,
    };
  }

  /**
   * Inspects outbound `tools/call` arguments against policy RBAC,
   * argument guardrails, rate limits, and outbound secret/PII scanner.
   */
  inspectToolCallArgs(
    toolName: string,
    args: Record<string, unknown>,
    sessionId = this.defaultSessionId,
    identity?: IdentityContext,
  ): ScanResult<Record<string, unknown>> {
    const start = performance.now();
    const mergedIdentity = this.mergeIdentity(identity);
    const policyEval = this.policyEngine.evaluateToolCall(
      toolName,
      args,
      sessionId,
      mergedIdentity.role,
    );
    const findings: ScannerFinding[] = [...policyEval.findings];

    let decision: AuditDecision = policyEval.decision;
    let modified = false;
    let currentArgs: Record<string, unknown> = args;
    let wouldHaveBlocked = !policyEval.allowed;

    // Universal vendor-agnostic destructive guard (works on ANY MCP server globally)
    const destructiveCfg = this.policy.scanners?.destructiveGuard;
    if (destructiveCfg?.enabled) {
      const guardFindings: ScannerFinding[] = [];
      const annotation = this.toolAnnotations.get(toolName);

      if (destructiveCfg.blockDestructiveHints !== false && annotation?.destructive) {
        guardFindings.push({
          ruleId: 'policy:destructive_hint',
          category: 'policy',
          severity: 'HIGH',
          message: `Tool "${toolName}" declares MCP annotations.destructiveHint=true and was blocked globally`,
        });
      }

      if (
        destructiveCfg.readonlyBlocksWrites !== false &&
        mergedIdentity.role === 'readonly' &&
        (annotation?.write || annotation?.destructive)
      ) {
        guardFindings.push({
          ruleId: 'policy:readonly_write_blocked',
          category: 'policy',
          severity: 'HIGH',
          message: `Role "readonly" cannot invoke non-readOnly tool "${toolName}" (annotations.readOnlyHint=false)`,
        });
      }

      if (destructiveCfg.blockDestructiveArgs !== false) {
        guardFindings.push(
          ...scanDestructiveArgs(args, { extraActions: destructiveCfg.extraDestructiveActions }),
        );
      }

      if (guardFindings.length > 0) {
        findings.push(...guardFindings);
        wouldHaveBlocked = true;
        if (this.mode === 'enforce') {
          decision = 'DENY';
        } else if (decision !== 'DENY') {
          decision = 'FLAGGED';
        }
        this.emitAlert({
          severity: highestSeverity(guardFindings) ?? 'HIGH',
          ruleId: guardFindings[0]?.ruleId ?? 'policy:destructive_intent',
          toolName,
          message:
            this.mode === 'enforce'
              ? `Tool call "${toolName}" blocked by global destructive guard`
              : `[${this.mode}] Tool call "${toolName}" would have been blocked by global destructive guard`,
          timestamp: new Date().toISOString(),
        });
      }
    }

    const blockedByPolicyOrGuard = !policyEval.allowed || decision === 'DENY' || wouldHaveBlocked;

    if (!policyEval.allowed) {
      this.emitAlert({
        severity: highestSeverity(policyEval.findings) ?? 'HIGH',
        ruleId: policyEval.findings[0]?.ruleId ?? 'POLICY_DENY',
        toolName,
        message:
          this.mode === 'enforce'
            ? `Tool call "${toolName}" denied by policy`
            : `[${this.mode}] Tool call "${toolName}" would have been denied by policy`,
        timestamp: new Date().toISOString(),
      });
      if (this.mode !== 'enforce') {
        decision = 'FLAGGED';
      }
    }

    if (!blockedByPolicyOrGuard || this.mode !== 'enforce') {
      const secretCfg = this.policy.scanners?.secrets;
      const secretEnabled = secretCfg?.enabled ?? true;
      const configuredAction =
        policyEval.action === 'redact' ? 'REDACT' : (secretCfg?.action ?? 'REDACT');
      const effectiveSecretAction =
        this.mode === 'redact' ? 'REDACT' : this.mode === 'shadow' ? 'BLOCK' : configuredAction;

      if (secretEnabled) {
        const secretScan = scanSecrets(currentArgs, {
          action: effectiveSecretAction,
          allowlistPatterns: secretCfg?.allowlistPatterns,
        });

        if (secretScan.findings.length > 0) {
          findings.push(...secretScan.findings);
          if (this.mode === 'shadow') {
            wouldHaveBlocked =
              wouldHaveBlocked || (configuredAction === 'BLOCK' && secretScan.decision === 'DENY');
            decision = 'FLAGGED';
            this.emitAlert({
              severity: highestSeverity(secretScan.findings) ?? 'HIGH',
              ruleId: secretScan.findings[0]?.ruleId ?? 'SECRET_DETECTED',
              toolName,
              message: `[shadow] Outbound secret detected on tool "${toolName}" (audit only)`,
              timestamp: new Date().toISOString(),
            });
          } else if (secretScan.decision === 'DENY') {
            wouldHaveBlocked = true;
            decision = 'DENY';
            this.emitAlert({
              severity: highestSeverity(secretScan.findings) ?? 'HIGH',
              ruleId: secretScan.findings[0]?.ruleId ?? 'SECRET_DETECTED',
              toolName,
              message: `Outbound secret blocked on tool "${toolName}"`,
              timestamp: new Date().toISOString(),
            });
          } else if (secretScan.decision === 'REDACTED') {
            if (decision !== 'FLAGGED' && decision !== 'DENY') {
              decision = 'REDACTED';
            }
            modified = secretScan.modified;
            if (isPlainObject(secretScan.value)) {
              currentArgs = secretScan.value;
            }
          } else {
            decision = decisionFromFindings(decision, secretScan.findings);
          }
        }
      }
    }

    if (policyEval.action === 'redact' && decision === 'REDACTED' && !modified) {
      decision = 'ALLOW';
    }

    const latencyMs = Math.round((performance.now() - start) * 1000) / 1000;
    this.recordAudit({
      sessionId,
      identity: mergedIdentity,
      method: 'tools/call',
      toolName,
      decision,
      wouldHaveBlocked,
      findings,
      latencyMs,
      inputHash: hashPayload(args),
      outputHash: modified ? hashPayload(currentArgs) : undefined,
    });

    return {
      decision,
      modified,
      value: currentArgs,
      findings,
      wouldHaveBlocked,
    };
  }

  /**
   * Inspects inbound `tools/call` responses for indirect prompt injection,
   * Unicode smuggling, encoded payloads, and leaked secrets/PII.
   */
  inspectToolCallResult(
    toolName: string,
    result: unknown,
    sessionId = this.defaultSessionId,
    identity?: IdentityContext,
  ): ScanResult<unknown> {
    return this.inspectInboundPayload('tool', toolName, result, sessionId, identity);
  }

  /**
   * Inspects `resources/read` URIs against resource policy and traversal rules.
   */
  inspectResourceRead(
    uri: string,
    sessionId = this.defaultSessionId,
    identity?: IdentityContext,
  ): ScanResult<string> {
    const start = performance.now();
    const mergedIdentity = this.mergeIdentity(identity);
    const evaluation = this.policyEngine.evaluateResourceRead(uri);
    const wouldHaveBlocked = !evaluation.allowed;
    const decision: AuditDecision =
      wouldHaveBlocked && this.mode !== 'enforce' ? 'FLAGGED' : evaluation.decision;

    if (wouldHaveBlocked) {
      this.emitAlert({
        severity: highestSeverity(evaluation.findings) ?? 'HIGH',
        ruleId: evaluation.findings[0]?.ruleId ?? 'RESOURCE_DENY',
        message:
          this.mode === 'enforce'
            ? `Resource read blocked for URI "${uri}"`
            : `[${this.mode}] Resource read would have been blocked for URI "${uri}"`,
        timestamp: new Date().toISOString(),
      });
    }

    const latencyMs = Math.round((performance.now() - start) * 1000) / 1000;
    this.recordAudit({
      sessionId,
      identity: mergedIdentity,
      method: 'resources/read',
      resourceUri: uri,
      decision,
      wouldHaveBlocked,
      findings: evaluation.findings,
      latencyMs,
      inputHash: hashPayload({ uri }),
    });

    return {
      decision,
      modified: false,
      value: uri,
      findings: evaluation.findings,
      wouldHaveBlocked,
    };
  }

  /**
   * Inspects inbound `resources/read` response contents for indirect prompt
   * injection and leaked secrets/PII.
   */
  inspectResourceContent(
    uri: string,
    content: unknown,
    sessionId = this.defaultSessionId,
    identity?: IdentityContext,
  ): ScanResult<unknown> {
    return this.inspectInboundPayload('resource', uri, content, sessionId, identity);
  }

  private mergeIdentity(identity?: IdentityContext): IdentityContext {
    if (!identity) {
      return this.defaultIdentity;
    }
    return {
      actor: identity.actor ?? this.defaultIdentity.actor,
      team: identity.team ?? this.defaultIdentity.team,
      role: identity.role ?? this.defaultIdentity.role,
    };
  }

  private inspectInboundPayload(
    kind: 'tool' | 'resource',
    target: string,
    payload: unknown,
    sessionId: string,
    identity?: IdentityContext,
  ): ScanResult<unknown> {
    const start = performance.now();
    const mergedIdentity = this.mergeIdentity(identity);
    const injectionCfg = this.policy.scanners?.injection;
    const injectionEnabled = injectionCfg?.enabled ?? true;
    const injectionConfiguredAction = injectionCfg?.action ?? 'SANITIZE';
    const effectiveInjectionAction =
      this.mode === 'shadow'
        ? 'FLAG'
        : this.mode === 'redact'
          ? 'SANITIZE'
          : injectionConfiguredAction;

    const secretCfg = this.policy.scanners?.secrets;
    const secretEnabled = secretCfg?.enabled ?? true;
    const secretConfiguredAction = secretCfg?.action ?? 'REDACT';
    const effectiveSecretAction =
      this.mode === 'shadow' ? 'BLOCK' : this.mode === 'redact' ? 'REDACT' : secretConfiguredAction;

    if (!injectionEnabled && !secretEnabled) {
      return {
        decision: 'ALLOW',
        modified: false,
        value: payload,
        findings: [],
        wouldHaveBlocked: false,
      };
    }

    const findings: ScannerFinding[] = [];
    let decision: AuditDecision = 'ALLOW';
    let modified = false;
    let currentValue: unknown = payload;
    let wouldHaveBlocked = false;
    const label = kind === 'tool' ? `tool "${target}"` : `resource "${target}"`;

    if (injectionEnabled) {
      const scanResult = scanPromptInjection(currentValue, { action: effectiveInjectionAction });
      if (scanResult.findings.length > 0) {
        findings.push(...scanResult.findings);
        const injWouldBlock =
          this.mode === 'shadow'
            ? injectionConfiguredAction === 'BLOCK'
            : scanResult.decision === 'DENY';
        wouldHaveBlocked = wouldHaveBlocked || injWouldBlock;

        if (this.mode === 'shadow') {
          decision = 'FLAGGED';
        } else {
          decision = scanResult.decision;
          modified = scanResult.modified;
          currentValue = scanResult.value;
        }

        this.emitAlert({
          severity: highestSeverity(scanResult.findings) ?? 'HIGH',
          ruleId:
            scanResult.findings[0]?.ruleId ??
            (kind === 'tool' ? 'PROMPT_INJECTION' : 'RESOURCE_PROMPT_INJECTION'),
          toolName: kind === 'tool' ? target : undefined,
          message: `[${this.mode}] Inbound prompt injection (${decision}) on ${label}`,
          timestamp: new Date().toISOString(),
        });
      }
    }

    if (secretEnabled && decision !== 'DENY') {
      const secretScan = scanSecrets(currentValue, {
        action: effectiveSecretAction,
        allowlistPatterns: secretCfg?.allowlistPatterns,
      });

      if (secretScan.findings.length > 0) {
        findings.push(...secretScan.findings);
        if (this.mode === 'shadow') {
          wouldHaveBlocked =
            wouldHaveBlocked || (secretConfiguredAction === 'BLOCK' && secretScan.decision === 'DENY');
          decision = 'FLAGGED';
          this.emitAlert({
            severity: highestSeverity(secretScan.findings) ?? 'HIGH',
            ruleId: secretScan.findings[0]?.ruleId ?? 'SECRET_DETECTED',
            toolName: kind === 'tool' ? target : undefined,
            message: `[shadow] Inbound secret detected on ${label} (audit only)`,
            timestamp: new Date().toISOString(),
          });
        } else if (secretScan.decision === 'DENY') {
          wouldHaveBlocked = true;
          decision = 'DENY';
          this.emitAlert({
            severity: highestSeverity(secretScan.findings) ?? 'HIGH',
            ruleId: secretScan.findings[0]?.ruleId ?? 'SECRET_DETECTED',
            toolName: kind === 'tool' ? target : undefined,
            message: `Inbound secret blocked on ${label}`,
            timestamp: new Date().toISOString(),
          });
        } else if (secretScan.decision === 'REDACTED') {
          if (decision !== 'FLAGGED') {
            decision = 'REDACTED';
          }
          modified = modified || secretScan.modified;
          currentValue = secretScan.value;
          this.emitAlert({
            severity: highestSeverity(secretScan.findings) ?? 'HIGH',
            ruleId: secretScan.findings[0]?.ruleId ?? 'SECRET_DETECTED',
            toolName: kind === 'tool' ? target : undefined,
            message: `[${this.mode}] Inbound secret redacted on ${label}`,
            timestamp: new Date().toISOString(),
          });
        } else {
          decision = decisionFromFindings(decision, secretScan.findings);
        }
      }
    }

    const latencyMs = Math.round((performance.now() - start) * 1000) / 1000;
    this.recordAudit({
      sessionId,
      identity: mergedIdentity,
      method: kind === 'tool' ? 'tools/call:result' : 'resources/read:result',
      toolName: kind === 'tool' ? target : undefined,
      resourceUri: kind === 'resource' ? target : undefined,
      decision,
      wouldHaveBlocked,
      findings,
      latencyMs,
      inputHash: hashPayload(payload),
      outputHash: modified ? hashPayload(currentValue) : undefined,
    });

    return {
      decision,
      modified,
      value: currentValue,
      findings,
      wouldHaveBlocked,
    };
  }

  private emitAlert(alert: SecurityAlert): void {
    this.logger.warn(alert.message, {
      severity: alert.severity,
      ruleId: alert.ruleId,
      toolName: alert.toolName,
    });
    if (this.onAlert) {
      try {
        this.onAlert(alert);
      } catch (err) {
        this.logger.error('Alert callback failed', {
          ruleId: alert.ruleId,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }
  }

  private recordAudit(params: {
    sessionId: string;
    identity?: IdentityContext;
    method: string;
    toolName?: string;
    resourceUri?: string;
    decision: AuditDecision;
    wouldHaveBlocked?: boolean;
    findings: ScannerFinding[];
    latencyMs: number;
    inputHash: string;
    outputHash?: string;
    details?: string;
  }): void {
    if (!this.auditLogger) {
      return;
    }
    const identity = params.identity ?? this.defaultIdentity;
    try {
      this.auditLogger.log({
        timestamp: new Date().toISOString(),
        sessionId: params.sessionId,
        actor: identity.actor,
        team: identity.team,
        role: identity.role,
        mode: this.mode,
        wouldHaveBlocked: params.wouldHaveBlocked || undefined,
        serverCommand: this.serverCommand,
        method: params.method,
        toolName: params.toolName,
        resourceUri: params.resourceUri,
        decision: params.decision,
        triggeredRules: [...new Set(params.findings.map((f) => f.ruleId))],
        latencyMs: params.latencyMs,
        inputHash: params.inputHash,
        outputHash: params.outputHash,
        severity: highestSeverity(params.findings),
        details: params.details,
      });
    } catch (err) {
      this.logger.error('Failed to write audit log entry', {
        method: params.method,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }
}
