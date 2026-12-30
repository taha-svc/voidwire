import type { TunnelLimits } from "../protocol/messages.js";

/** Established, authenticated tunnel connection: binary mux frames in both directions. */
export interface TunnelWireConnection {
  readonly ready: TunnelLimits;
  sendBinary(bytes: Uint8Array): Promise<void>;
  onBinary(handler: (bytes: Uint8Array) => void): () => void;
  onClose(handler: (error?: Error) => void): () => void;
  close(): void;
  /** True while the underlying socket's send buffer is above the high-water mark. */
  isCongested?(): boolean;
  /** Bytes currently queued in the underlying socket's send buffer. */
  bufferedAmount?(): number;
  /** Fired when a congestion episode ends (send buffer drained below the low-water mark). */
  onWritable?(handler: () => void): () => void;
}
