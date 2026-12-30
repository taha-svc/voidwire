/** Persistent server state shapes. Stored in SQLite by store.ts. */
import type { RelayConfig } from "../protocol/relay.js";

export interface DeviceRecord {
  deviceId: string;
  publicKeyB64: string;
  addedAt: string;
  label?: string;
}

export interface EnrollmentCodeRecord {
  hashHex: string;
  expiresAt: string;
  label?: string;
}

export interface TunnelRecord {
  targetHost: string;
  targetPort: number;
  createdAt: string;
  devices: DeviceRecord[];
  enrollmentCodes: EnrollmentCodeRecord[];
  /** Per-direction bandwidth cap in bytes per second (0/undefined = uncapped). */
  bandwidthBps?: number;
}

export interface TunnelConfigFile {
  version: 1;
  /** Unset until the operator chooses one; voidwire never picks a relay itself. */
  relay?: RelayConfig;
  route: { secretB64: string; routeId: string; rotatedAt: string };
  tunnels: Record<string, TunnelRecord>;
}

export interface AuditEntry {
  id: number;
  at: string;
  event: string;
  tunnel: string | null;
  deviceId: string | null;
  detail: string | null;
}
