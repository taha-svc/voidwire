/** Per-tunnel bandwidth caps: a byte token bucket shared by outbound and inbound shaping. */

const UNITS: Record<string, number> = {
  "": 1,
  b: 1,
  k: 1024,
  kb: 1024,
  kbit: 1024 / 8,
  m: 1024 * 1024,
  mb: 1024 * 1024,
  mbit: (1024 * 1024) / 8,
  g: 1024 * 1024 * 1024,
  gb: 1024 * 1024 * 1024,
};

/**
 * Parse a human rate into bytes per second: "512k" (KiB/s), "2m" (MiB/s), "8mbit"
 * (megabits/s), "65536" (bytes/s). Returns null for anything invalid or <= 0.
 */
export function parseRate(input: string | number): number | null {
  if (typeof input === "number") {
    return Number.isFinite(input) && input > 0 ? Math.floor(input) : null;
  }
  const match = /^\s*(\d+(?:\.\d+)?)\s*([a-z]*)\s*$/i.exec(input);
  if (!match) return null;
  const value = Number(match[1]);
  const unit = (match[2] ?? "").toLowerCase();
  const factor = UNITS[unit];
  if (!Number.isFinite(value) || value <= 0 || factor === undefined) return null;
  const bytes = Math.floor(value * factor);
  return bytes > 0 ? bytes : null;
}

export function formatRate(bytesPerSecond: number): string {
  if (bytesPerSecond >= 1024 * 1024 && bytesPerSecond % (1024 * 1024) === 0) {
    return `${bytesPerSecond / (1024 * 1024)}m`;
  }
  if (bytesPerSecond >= 1024 && bytesPerSecond % 1024 === 0) {
    return `${bytesPerSecond / 1024}k`;
  }
  return `${bytesPerSecond}`;
}

/**
 * Byte token bucket. The burst allowance is at least one maximum-size tunnel data
 * frame so a shaped tunnel can always make forward progress.
 */
export class TokenBucket {
  readonly ratePerSecond: number;
  readonly burstBytes: number;
  private tokens: number;
  private lastRefillAt: number;

  constructor(ratePerSecond: number, burstBytes?: number, now = Date.now()) {
    if (!Number.isFinite(ratePerSecond) || ratePerSecond <= 0) {
      throw new Error("TokenBucket rate must be > 0");
    }
    this.ratePerSecond = ratePerSecond;
    this.burstBytes = Math.max(68 * 1024, Math.ceil(burstBytes ?? ratePerSecond));
    this.tokens = this.burstBytes;
    this.lastRefillAt = now;
  }

  private refill(now: number): void {
    if (now <= this.lastRefillAt) return;
    const elapsed = (now - this.lastRefillAt) / 1000;
    this.tokens = Math.min(this.burstBytes, this.tokens + elapsed * this.ratePerSecond);
    this.lastRefillAt = now;
  }

  /** Take `bytes` if available. Returns false without consuming when short. */
  take(bytes: number, now = Date.now()): boolean {
    this.refill(now);
    if (bytes > this.burstBytes) {
      // Larger than any frame the tunnel can carry; admit it once the bucket is full.
      if (this.tokens >= this.burstBytes - 0.5) {
        this.tokens -= this.burstBytes;
        return true;
      }
      return false;
    }
    if (this.tokens >= bytes) {
      this.tokens -= bytes;
      return true;
    }
    return false;
  }

  /** Whole bytes currently available to take. */
  available(now = Date.now()): number {
    this.refill(now);
    return Math.floor(this.tokens);
  }

  /** Milliseconds until `bytes` can be taken (0 when available now). */
  msUntil(bytes: number, now = Date.now()): number {
    this.refill(now);
    const needed = Math.min(bytes, this.burstBytes) - this.tokens;
    if (needed <= 0) return 0;
    return Math.max(1, Math.ceil((needed / this.ratePerSecond) * 1000));
  }
}
