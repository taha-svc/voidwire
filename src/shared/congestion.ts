/**
 * Send-buffer high-water monitoring shared by browser WebSocket (`bufferedAmount`)
 * and the `ws` package. When the transport's send buffer grows past the high-water
 * mark, producers pause and resume once it drains below the low-water mark.
 */

export const DEFAULT_HIGH_WATER_BYTES = 4 * 1024 * 1024;
export const DEFAULT_LOW_WATER_BYTES = 1024 * 1024;
const DEFAULT_POLL_INTERVAL_MS = 5;

export interface CongestionMonitorOptions {
  highWaterBytes?: number;
  lowWaterBytes?: number;
  pollIntervalMs?: number;
}

type Timer = ReturnType<typeof setInterval>;

export class CongestionMonitor {
  readonly highWaterBytes: number;
  readonly lowWaterBytes: number;
  private readonly pollIntervalMs: number;
  private congested = false;
  private timer: Timer | null = null;
  private readonly waiters = new Set<() => void>();
  private readonly writableListeners = new Set<() => void>();
  private disposed = false;

  constructor(
    private readonly bufferedAmount: () => number,
    options: CongestionMonitorOptions = {},
  ) {
    this.highWaterBytes = Math.max(1, options.highWaterBytes ?? DEFAULT_HIGH_WATER_BYTES);
    this.lowWaterBytes = Math.max(
      0,
      Math.min(options.lowWaterBytes ?? DEFAULT_LOW_WATER_BYTES, this.highWaterBytes),
    );
    this.pollIntervalMs = Math.max(1, options.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS);
  }

  get isCongested(): boolean {
    return this.congested;
  }

  get buffered(): number {
    return this.safeBuffered();
  }

  /** Call after writing to the transport. Starts polling if the buffer crosses the high-water mark. */
  notifySent(): void {
    this.sample();
  }

  /** Sample the buffer now (callers waiting on drain also call this on a timer). */
  sample(): void {
    if (this.disposed) return;
    const buffered = this.safeBuffered();
    if (!this.congested) {
      if (buffered >= this.highWaterBytes) {
        this.congested = true;
        this.startPolling();
      }
      return;
    }
    if (buffered <= this.lowWaterBytes) {
      this.congested = false;
      this.stopPolling();
      const waiters = Array.from(this.waiters);
      this.waiters.clear();
      for (const resolve of waiters) resolve();
      for (const listener of Array.from(this.writableListeners)) listener();
    }
  }

  /** Resolves immediately when not congested, otherwise when the buffer drains below the low-water mark. */
  waitWritable(): Promise<void> {
    if (this.disposed || !this.congested) return Promise.resolve();
    return new Promise<void>((resolve) => {
      this.waiters.add(resolve);
    });
  }

  /** Fired once per congestion episode, after the buffer drains below the low-water mark. */
  onWritable(listener: () => void): () => void {
    this.writableListeners.add(listener);
    return () => {
      this.writableListeners.delete(listener);
    };
  }

  dispose(): void {
    this.disposed = true;
    this.congested = false;
    this.stopPolling();
    const waiters = Array.from(this.waiters);
    this.waiters.clear();
    for (const resolve of waiters) resolve();
    this.writableListeners.clear();
  }

  private safeBuffered(): number {
    try {
      const value = this.bufferedAmount();
      return typeof value === "number" && Number.isFinite(value) && value > 0 ? value : 0;
    } catch {
      return 0;
    }
  }

  private startPolling(): void {
    if (this.timer || this.disposed) return;
    this.timer = setInterval(() => this.sample(), this.pollIntervalMs);
    // Node timers keep the process alive otherwise; browsers have no unref.
    (this.timer as { unref?: () => void }).unref?.();
  }

  private stopPolling(): void {
    if (!this.timer) return;
    clearInterval(this.timer);
    this.timer = null;
  }
}
