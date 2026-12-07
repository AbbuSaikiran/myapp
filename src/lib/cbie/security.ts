import { createHmac, timingSafeEqual } from "node:crypto";
import { resolveSecret } from "../security/env";

function getModelSigningSecret(): string {
  return resolveSecret(
    "SYBRAI_MODEL_SIGNING_SECRET",
    "sybrai-dev-model-signing-secret-do-not-use-in-prod",
  );
}

function getTelemetryMasterSecret(): string {
  return resolveSecret(
    "SYBRAI_TELEMETRY_MASTER_SECRET",
    "sybrai-dev-telemetry-master-secret-do-not-use-in-prod",
  );
}

export interface SignedModelArtifact {
  version: string;
  createdAt: string;
  sha256: string;
  eceCalibrationError: number;
  signature: string;
  status: "active" | "rollback_candidate" | "revoked";
}

export function signArtifactDigest(version: string, sha256: string): string {
  return createHmac("sha256", getModelSigningSecret())
    .update(`${version}:${sha256}`)
    .digest("hex");
}

export function verifyModelArtifact(artifact: SignedModelArtifact): boolean {
  const expected = signArtifactDigest(artifact.version, artifact.sha256);
  const a = Buffer.from(expected, "hex");
  const b = Buffer.from(artifact.signature, "hex");
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

/**
 * Per-tenant telemetry HMAC key derivation (Hardening Step 1).
 * Compromising or rotating one tenant's key never grants signing capability for another tenant.
 * Can also be overridden per tenant via SYBRAI_TENANT_KEY_<NORMALIZED_TENANT>.
 */
export function getTenantTelemetryKey(tenantId: string): string {
  const envKeyName = `SYBRAI_TENANT_KEY_${tenantId.replace(/[^a-zA-Z0-9]/g, "_").toUpperCase()}`;
  const override = process.env[envKeyName];
  if (override && override.trim().length >= 32) {
    return override.trim();
  }
  return createHmac("sha256", getTelemetryMasterSecret())
    .update(`tenant-key-v1:${tenantId}`)
    .digest("hex");
}

export interface TelemetrySignatureInput {
  schemaVersion: string;
  tenantId: string;
  endpointId: string;
  timestamp: string;
  nonce: string;
}

export function signTelemetryPayload(payload: TelemetrySignatureInput): string {
  const tenantKey = getTenantTelemetryKey(payload.tenantId);
  return createHmac("sha256", tenantKey)
    .update(
      `${payload.schemaVersion}:${payload.tenantId}:${payload.endpointId}:${payload.timestamp}:${payload.nonce}`,
    )
    .digest("hex");
}

export function verifyTelemetrySignature(
  payload: TelemetrySignatureInput,
  signature?: string,
): boolean {
  if (!signature || !/^[a-fA-F0-9]{64}$/.test(signature)) return false;
  const expected = signTelemetryPayload(payload);
  const a = Buffer.from(expected, "hex");
  const b = Buffer.from(signature, "hex");
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

const REPLAY_WINDOW_PAST_MS = 5 * 60 * 1000;
const REPLAY_WINDOW_FUTURE_MS = 60 * 1000;

const globalForReplay = globalThis as unknown as {
  __sybraiSeenNonces?: Map<string, number>;
};

function getSeenNonces(): Map<string, number> {
  if (!globalForReplay.__sybraiSeenNonces) {
    globalForReplay.__sybraiSeenNonces = new Map();
  }
  return globalForReplay.__sybraiSeenNonces;
}

/**
 * Replay protection (Hardening Step 1):
 * - Timestamp must be within [-5 min, +1 min] of server time.
 * - (tenantId, endpointId, nonce) cannot be reused inside the replay window.
 */
export function checkAndRecordTelemetryReplay(
  tenantId: string,
  endpointId: string,
  timestampIso: string,
  nonce: string,
  nowMs = Date.now(),
): { ok: boolean; error?: string } {
  const parsedMs = Date.parse(timestampIso);
  if (Number.isNaN(parsedMs)) {
    return { ok: false, error: "Invalid telemetry timestamp." };
  }

  if (parsedMs < nowMs - REPLAY_WINDOW_PAST_MS) {
    return { ok: false, error: "Telemetry envelope expired (timestamp outside 5-minute replay window)." };
  }
  if (parsedMs > nowMs + REPLAY_WINDOW_FUTURE_MS) {
    return { ok: false, error: "Telemetry envelope timestamp too far in the future." };
  }

  const seen = getSeenNonces();
  // Prune expired entries opportunistically
  for (const [key, expiresAt] of seen.entries()) {
    if (expiresAt <= nowMs) seen.delete(key);
  }

  const replayKey = `${tenantId}:${endpointId}:${nonce}`;
  if (seen.has(replayKey)) {
    return { ok: false, error: "Replay detected: telemetry nonce already consumed." };
  }

  seen.set(replayKey, nowMs + REPLAY_WINDOW_PAST_MS + REPLAY_WINDOW_FUTURE_MS);
  return { ok: true };
}

export function clearReplayCacheForTest(): void {
  getSeenNonces().clear();
}

export function getInitialSignedArtifacts(): SignedModelArtifact[] {
  const v11Sha = "8c4b0e57f103d291e3e6f8496f18f92e9547bc34b8a87e45f4a1994e2219f911";
  const v12Sha = "c92a7f31854c2a4d09b17b840aa3fd9a86be116ef6f2e2b54851d7c4c9031a12";

  return [
    {
      version: "cbie-pdr1.2-rc1",
      createdAt: "2026-12-08T00:00:00.000Z",
      sha256: v12Sha,
      eceCalibrationError: 0.024,
      signature: signArtifactDigest("cbie-pdr1.2-rc1", v12Sha),
      status: "active",
    },
    {
      version: "cbie-pdr1.1-baseline",
      createdAt: "2026-11-15T00:00:00.000Z",
      sha256: v11Sha,
      eceCalibrationError: 0.038,
      signature: signArtifactDigest("cbie-pdr1.1-baseline", v11Sha),
      status: "rollback_candidate",
    },
  ];
}
