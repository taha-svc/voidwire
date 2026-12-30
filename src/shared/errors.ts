/** Error for a failed or rejected voidwire handshake. Messages are deliberately generic. */
export class TunnelHandshakeError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = "TunnelHandshakeError";
  }
}

/** Raised when the pinned server key or a protected-mode requirement is not met. */
export class TunnelIdentityError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "TunnelIdentityError";
  }
}
