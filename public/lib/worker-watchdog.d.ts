export const WATCHDOG_DEFAULTS: Readonly<{
  maxMessagesPerWindow: number;
  windowMs: number;
  startupTimeoutMs: number;
  executionTimeoutMs: number;
}>;

export interface RateLimitCheck {
  allowed: boolean;
  count: number;
  limit: number;
  windowMs: number;
  reason: string;
}

export interface MessageRateLimiter {
  readonly limit: number;
  readonly windowMs: number;
  record(nowMs?: number): RateLimitCheck;
  reset(): void;
}

export interface ExecutionWatchdog {
  arm(label: string, overrideMs?: number): void;
  clear(): void;
  isArmed(): boolean;
}

export function createMessageRateLimiter(options?: {
  maxMessages?: number;
  windowMs?: number;
}): MessageRateLimiter;

export function createExecutionWatchdog(options: {
  timeoutMs?: number;
  onTimeout: (reason: string) => void;
}): ExecutionWatchdog;
