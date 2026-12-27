import { performance } from 'node:perf_hooks';

export interface ToolRateLimits {
  maxCallsPerMinute?: number;
  maxCallsPerSession?: number;
}

export interface RateLimiterOptions {
  now?: () => number;
  maxSessions?: number;
  ttlMs?: number;
}

export interface RateLimitCheckResult {
  allowed: boolean;
  reason?: 'per_minute' | 'per_session';
  limit?: number;
  currentCount?: number;
  message?: string;
}

interface ToolCallBucket {
  timestamps: number[];
  sessionTotal: number;
}

interface SessionEntry {
  lastSeen: number;
  tools: Map<string, ToolCallBucket>;
}

const SLIDING_WINDOW_MS = 60_000;
const DEFAULT_MAX_SESSIONS = 10_000;
const DEFAULT_TTL_MS = 3_600_000;

export class RateLimiter {
  private readonly now: () => number;
  private readonly maxSessions: number;
  private readonly ttlMs: number;
  private readonly sessions: Map<string, SessionEntry>;

  constructor(
    nowOrOptions: (() => number) | RateLimiterOptions = () => performance.now(),
    options?: Omit<RateLimiterOptions, 'now'>
  ) {
    if (typeof nowOrOptions === 'function') {
      this.now = nowOrOptions;
      this.maxSessions = Math.max(1, Math.floor(options?.maxSessions ?? DEFAULT_MAX_SESSIONS));
      this.ttlMs = Math.max(0, options?.ttlMs ?? DEFAULT_TTL_MS);
    } else {
      this.now = nowOrOptions.now ?? (() => performance.now());
      this.maxSessions = Math.max(1, Math.floor(nowOrOptions.maxSessions ?? DEFAULT_MAX_SESSIONS));
      this.ttlMs = Math.max(0, nowOrOptions.ttlMs ?? DEFAULT_TTL_MS);
    }
    this.sessions = new Map();
  }

  private evictExpired(currentTime: number): void {
    for (const [sessionId, entry] of this.sessions) {
      if (currentTime - entry.lastSeen >= this.ttlMs) {
        this.sessions.delete(sessionId);
      } else {
        break;
      }
    }
  }

  private touchSession(sessionId: string, entry: SessionEntry, currentTime: number): void {
    entry.lastSeen = currentTime;
    // Move to the end of insertion order for LRU eviction.
    this.sessions.delete(sessionId);
    this.sessions.set(sessionId, entry);
  }

  private getOrCreateBucket(sessionId: string, toolName: string, currentTime: number): ToolCallBucket {
    this.evictExpired(currentTime);

    let entry = this.sessions.get(sessionId);
    if (!entry) {
      entry = { lastSeen: currentTime, tools: new Map() };
      this.sessions.set(sessionId, entry);
      while (this.sessions.size > this.maxSessions) {
        const oldestKey = this.sessions.keys().next().value;
        if (oldestKey === undefined) {
          break;
        }
        this.sessions.delete(oldestKey);
      }
    } else {
      this.touchSession(sessionId, entry, currentTime);
    }

    let bucket = entry.tools.get(toolName);
    if (!bucket) {
      bucket = { timestamps: [], sessionTotal: 0 };
      entry.tools.set(toolName, bucket);
    }

    return bucket;
  }

  private getActiveBucket(sessionId: string, toolName: string, currentTime: number): ToolCallBucket | undefined {
    const entry = this.sessions.get(sessionId);
    if (!entry) {
      return undefined;
    }
    if (currentTime - entry.lastSeen >= this.ttlMs) {
      this.sessions.delete(sessionId);
      return undefined;
    }
    return entry.tools.get(toolName);
  }

  private pruneWindow(bucket: ToolCallBucket, currentTime: number): void {
    if (bucket.timestamps.length === 0) {
      return;
    }
    const cutoff = currentTime - SLIDING_WINDOW_MS;
    // Filter all entries rather than early-breaking so backward clock jumps cannot corrupt pruning.
    bucket.timestamps = bucket.timestamps.filter((ts) => ts > cutoff);
  }

  public check(
    sessionId: string,
    toolName: string,
    limits: ToolRateLimits
  ): RateLimitCheckResult {
    const currentTime = this.now();
    this.evictExpired(currentTime);
    const bucket = this.getActiveBucket(sessionId, toolName, currentTime);

    if (bucket) {
      this.pruneWindow(bucket, currentTime);
    }

    const sessionTotal = bucket?.sessionTotal ?? 0;
    const minuteCount = bucket?.timestamps.length ?? 0;

    if (limits.maxCallsPerSession !== undefined && sessionTotal >= limits.maxCallsPerSession) {
      return {
        allowed: false,
        reason: 'per_session',
        limit: limits.maxCallsPerSession,
        currentCount: sessionTotal,
        message: `Rate limit exceeded for tool "${toolName}": max ${limits.maxCallsPerSession} calls per session`,
      };
    }

    if (limits.maxCallsPerMinute !== undefined && minuteCount >= limits.maxCallsPerMinute) {
      return {
        allowed: false,
        reason: 'per_minute',
        limit: limits.maxCallsPerMinute,
        currentCount: minuteCount,
        message: `Rate limit exceeded for tool "${toolName}": max ${limits.maxCallsPerMinute} calls per minute`,
      };
    }

    return { allowed: true };
  }

  public record(sessionId: string, toolName: string): void {
    const currentTime = this.now();
    const bucket = this.getOrCreateBucket(sessionId, toolName, currentTime);
    this.pruneWindow(bucket, currentTime);
    bucket.timestamps.push(currentTime);
    bucket.sessionTotal += 1;
  }

  public checkAndRecord(
    sessionId: string,
    toolName: string,
    limits: ToolRateLimits
  ): RateLimitCheckResult {
    const result = this.check(sessionId, toolName, limits);
    if (!result.allowed) {
      return result;
    }
    this.record(sessionId, toolName);
    return { allowed: true };
  }

  public getCounts(sessionId: string, toolName: string): { perMinute: number; perSession: number } {
    const currentTime = this.now();
    const bucket = this.getActiveBucket(sessionId, toolName, currentTime);
    if (!bucket) {
      return { perMinute: 0, perSession: 0 };
    }
    this.pruneWindow(bucket, currentTime);
    return {
      perMinute: bucket.timestamps.length,
      perSession: bucket.sessionTotal,
    };
  }

  public getSessionCount(): number {
    this.evictExpired(this.now());
    return this.sessions.size;
  }

  public reset(sessionId?: string): void {
    if (sessionId !== undefined) {
      this.sessions.delete(sessionId);
      return;
    }
    this.sessions.clear();
  }
}
