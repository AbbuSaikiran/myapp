import { createHash } from "node:crypto";
import type { RawTelemetryEnvelope, SanitizedTelemetry, TenantPolicy } from "./types";

function hashToken(token: string): string {
  return createHash("sha256").update(token).digest("hex").slice(0, 16);
}

function redactUserPath(path: string): string {
  return path.replace(/([A-Za-z]:\\Users\\)([^\\]+)/i, "$1<REDACTED_USER>");
}

/**
 * Enforces PDR Section 15 data minimization:
 * - Raw file contents and unhashed command lines never persist on the server.
 * - Command lines are tokenized and SHA-256 hashed.
 * - Process paths can be redacted per tenant policy.
 */
export function sanitizeTelemetryEnvelope(
  raw: RawTelemetryEnvelope,
  policy: TenantPolicy,
): SanitizedTelemetry {
  const redactions: string[] = [];

  if (typeof raw.rawFileContent === "string" && raw.rawFileContent.length > 0) {
    redactions.push("stripped_raw_file_content");
  }

  let hashedTokens = [...raw.process.commandLineTokensHashed];
  if (typeof raw.rawCommandLine === "string" && raw.rawCommandLine.trim().length > 0) {
    const tokens = raw.rawCommandLine.trim().split(/\s+/);
    const derived = tokens.map((tok, index) =>
      index === 0 ? tok.toLowerCase() : `sha256:${hashToken(tok)}`,
    );
    hashedTokens = derived;
    redactions.push("hashed_raw_command_line");
  }

  let processPath = raw.process.processPath;
  if (policy.redactProcessPaths) {
    const redacted = redactUserPath(processPath);
    if (redacted !== processPath) {
      processPath = redacted;
      redactions.push("redacted_user_path");
    }
  }

  return {
    schemaVersion: raw.schemaVersion,
    tenantId: raw.tenantId,
    endpointId: raw.endpointId,
    hostname: raw.hostname,
    assetCriticality: raw.assetCriticality,
    timestamp: raw.timestamp,
    nonce: raw.nonce,
    agentVersion: raw.agentVersion,
    agentCpuPct: raw.agentCpuPct,
    agentRamMb: raw.agentRamMb,
    heartbeatMissedCount: raw.heartbeatMissedCount,
    tamperSignal: raw.tamperSignal,
    privacyRedactionsApplied: redactions,
    fileOps: raw.fileOps,
    preEncryption: raw.preEncryption,
    process: {
      ...raw.process,
      processPath,
      commandLineTokensHashed: hashedTokens,
    },
    staticPe: raw.staticPe,
    sequence: raw.sequence,
  };
}
