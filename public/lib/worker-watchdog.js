/**
 * Sliding-window message rate limiter and execution deadline watchdog for custom Workers.
 * Pure, zero-dependency module runnable in browser and Node tests.
 */

export const WATCHDOG_DEFAULTS = Object.freeze({
  maxMessagesPerWindow: 40,
  windowMs: 1000,
  startupTimeoutMs: 2000,
  executionTimeoutMs: 1500,
});

/**
 * Creates a sliding-window message rate limiter.
 * @param {{ maxMessages?: number, windowMs?: number }} [options]
 */
export function createMessageRateLimiter(options = {}) {
  const limit =
    typeof options.maxMessages === "number" && options.maxMessages > 0
      ? Math.floor(options.maxMessages)
      : WATCHDOG_DEFAULTS.maxMessagesPerWindow;
  const windowMs =
    typeof options.windowMs === "number" && options.windowMs > 0
      ? Math.floor(options.windowMs)
      : WATCHDOG_DEFAULTS.windowMs;

  /** @type {number[]} */
  const timestamps = [];

  return {
    limit,
    windowMs,

    /**
     * Records a worker message arrival at nowMs and returns whether it stays within cap.
     * @param {number} [nowMs]
     */
    record(nowMs = Date.now()) {
      const cutoff = nowMs - windowMs;
      while (timestamps.length > 0 && timestamps[0] <= cutoff) {
        timestamps.shift();
      }
      timestamps.push(nowMs);
      const count = timestamps.length;
      if (count > limit) {
        return {
          allowed: false,
          count,
          limit,
          windowMs,
          reason: `Watchdog terminated worker: message flood (${count} frames within ${windowMs}ms exceeded cap of ${limit}).`,
        };
      }
      return {
        allowed: true,
        count,
        limit,
        windowMs,
        reason: `Within rate cap (${count}/${limit} frames in ${windowMs}ms).`,
      };
    },

    reset() {
      timestamps.length = 0;
    },
  };
}

/**
 * Creates a cancelable execution timeout watchdog.
 * @param {{ timeoutMs?: number, onTimeout: (reason: string) => void }} options
 */
export function createExecutionWatchdog(options) {
  const defaultTimeoutMs =
    typeof options.timeoutMs === "number" && options.timeoutMs > 0
      ? Math.floor(options.timeoutMs)
      : WATCHDOG_DEFAULTS.executionTimeoutMs;
  const onTimeout = options.onTimeout;

  /** @type {ReturnType<typeof setTimeout> | null} */
  let timer = null;
  let activeLabel = "";

  return {
    /**
     * Arms or re-arms the deadline timer.
     * @param {string} label
     * @param {number} [overrideMs]
     */
    arm(label, overrideMs) {
      if (timer !== null) {
        clearTimeout(timer);
      }
      const ms =
        typeof overrideMs === "number" && overrideMs > 0
          ? Math.floor(overrideMs)
          : defaultTimeoutMs;
      activeLabel = label;
      timer = setTimeout(() => {
        timer = null;
        const reason = `Watchdog terminated worker: execution timeout after ${ms}ms waiting for ${activeLabel}.`;
        onTimeout(reason);
      }, ms);
    },

    /** Clears any armed deadline timer. */
    clear() {
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
      activeLabel = "";
    },

    isArmed() {
      return timer !== null;
    },
  };
}
