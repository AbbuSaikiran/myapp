import type { RawTelemetryEnvelope } from "./types";

export interface SchemaValidationResult {
  valid: boolean;
  errors: string[];
}

const ASSET_CRITICALITIES = new Set(["standard", "server", "domain_controller", "database"]);
const WINDOW_SECS = new Set([1, 5, 30, 300]);
const DELTA_PATTERNS = new Set(["none", "header_prepend", "footer_append", "uniform_growth"]);
const INTEGRITY_LEVELS = new Set(["low", "medium", "high", "system"]);
const SEQ_TYPES = new Set([
  "file_open",
  "file_read",
  "file_write",
  "file_rename",
  "file_delete",
  "decoy_touch",
  "vss_command",
  "log_clear",
  "service_stop",
  "remote_thread",
  "outbound_connect",
]);
const TARGET_TYPES = new Set([
  "user_doc",
  "system",
  "decoy",
  "network_share",
  "shadow_copy",
  "security_log",
]);
const ENTROPY_BUCKETS = new Set(["low", "medium", "high"]);
const SIZE_BUCKETS = new Set(["small", "medium", "large"]);

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function checkAllowedKeys(
  obj: Record<string, unknown>,
  required: string[],
  optional: string[],
  path: string,
  errors: string[],
) {
  const allowed = new Set([...required, ...optional]);
  for (const key of required) {
    if (!(key in obj)) {
      errors.push(`${path}.${key} is required`);
    }
  }
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) {
      errors.push(`${path}.${key} is not allowed (additionalProperties: false)`);
    }
  }
}

function checkNumber(
  val: unknown,
  path: string,
  opts: { integer?: boolean; min?: number; max?: number },
  errors: string[],
) {
  if (typeof val !== "number" || !Number.isFinite(val)) {
    errors.push(`${path} must be a finite number`);
    return;
  }
  if (opts.integer && !Number.isInteger(val)) {
    errors.push(`${path} must be an integer`);
  }
  if (opts.min !== undefined && val < opts.min) {
    errors.push(`${path} must be >= ${opts.min}`);
  }
  if (opts.max !== undefined && val > opts.max) {
    errors.push(`${path} must be <= ${opts.max}`);
  }
}

function checkString(
  val: unknown,
  path: string,
  opts: { minLength?: number; maxLength?: number; pattern?: RegExp },
  errors: string[],
) {
  if (typeof val !== "string") {
    errors.push(`${path} must be a string`);
    return;
  }
  if (opts.minLength !== undefined && val.length < opts.minLength) {
    errors.push(`${path} length must be >= ${opts.minLength}`);
  }
  if (opts.maxLength !== undefined && val.length > opts.maxLength) {
    errors.push(`${path} length must be <= ${opts.maxLength}`);
  }
  if (opts.pattern && !opts.pattern.test(val)) {
    errors.push(`${path} does not match required pattern`);
  }
}

function checkBoolean(val: unknown, path: string, errors: string[]) {
  if (typeof val !== "boolean") {
    errors.push(`${path} must be a boolean`);
  }
}

/**
 * Strict runtime validator matching schemas/telemetry-envelope.v1.json (Step 2).
 * Rejects any telemetry payload that violates schemaVersion, bounds, types, or additionalProperties.
 */
export function validateTelemetryEnvelope(input: unknown): SchemaValidationResult {
  const errors: string[] = [];

  if (!isPlainObject(input)) {
    return { valid: false, errors: ["envelope must be a JSON object"] };
  }

  checkAllowedKeys(
    input,
    [
      "schemaVersion",
      "tenantId",
      "endpointId",
      "hostname",
      "assetCriticality",
      "timestamp",
      "nonce",
      "agentVersion",
      "agentCpuPct",
      "agentRamMb",
      "heartbeatMissedCount",
      "tamperSignal",
      "fileOps",
      "preEncryption",
      "process",
      "staticPe",
      "sequence",
    ],
    ["signature", "rawFileContent", "rawCommandLine"],
    "envelope",
    errors,
  );

  if (input.schemaVersion !== "1.0.0") {
    errors.push('envelope.schemaVersion must equal "1.0.0"');
  }

  checkString(
    input.tenantId,
    "envelope.tenantId",
    { minLength: 3, maxLength: 64, pattern: /^[a-zA-Z0-9_-]+$/ },
    errors,
  );
  checkString(input.endpointId, "envelope.endpointId", { minLength: 2, maxLength: 64 }, errors);
  checkString(input.hostname, "envelope.hostname", { minLength: 1, maxLength: 128 }, errors);

  if (typeof input.assetCriticality !== "string" || !ASSET_CRITICALITIES.has(input.assetCriticality)) {
    errors.push("envelope.assetCriticality must be one of standard, server, domain_controller, database");
  }

  if (typeof input.timestamp !== "string" || Number.isNaN(Date.parse(input.timestamp))) {
    errors.push("envelope.timestamp must be a valid ISO-8601 date-time string");
  }

  checkString(input.nonce, "envelope.nonce", { minLength: 8, maxLength: 128 }, errors);
  checkString(input.agentVersion, "envelope.agentVersion", { minLength: 1, maxLength: 32 }, errors);
  checkNumber(input.agentCpuPct, "envelope.agentCpuPct", { min: 0, max: 100 }, errors);
  checkNumber(input.agentRamMb, "envelope.agentRamMb", { min: 0, max: 65536 }, errors);
  checkNumber(input.heartbeatMissedCount, "envelope.heartbeatMissedCount", { integer: true, min: 0, max: 10000 }, errors);
  checkBoolean(input.tamperSignal, "envelope.tamperSignal", errors);

  if (input.signature !== undefined) {
    checkString(input.signature, "envelope.signature", { pattern: /^[a-fA-F0-9]{64}$/ }, errors);
  }
  if (input.rawFileContent !== undefined && typeof input.rawFileContent !== "string") {
    errors.push("envelope.rawFileContent must be a string");
  }
  if (input.rawCommandLine !== undefined && typeof input.rawCommandLine !== "string") {
    errors.push("envelope.rawCommandLine must be a string");
  }

  // fileOps
  if (!isPlainObject(input.fileOps)) {
    errors.push("envelope.fileOps must be an object");
  } else {
    const f = input.fileOps;
    checkAllowedKeys(
      f,
      [
        "windowSec",
        "writesPerWindow",
        "renamesPerWindow",
        "deletesPerWindow",
        "distinctDirsTouched",
        "distinctFilesTouched",
        "distinctExtensions",
        "newExtensionRatio",
        "userDocDirRatio",
        "writeBlockEntropyMean",
        "writeBlockEntropyMax",
        "entropyDeltaVsOriginal",
        "readThenOverwriteRatio",
        "fileSizeDeltaPattern",
        "ransomNotePattern",
        "decoyTouchFlag",
      ],
      [],
      "envelope.fileOps",
      errors,
    );
    if (typeof f.windowSec !== "number" || !WINDOW_SECS.has(f.windowSec)) {
      errors.push("envelope.fileOps.windowSec must be one of 1, 5, 30, 300");
    }
    checkNumber(f.writesPerWindow, "envelope.fileOps.writesPerWindow", { integer: true, min: 0 }, errors);
    checkNumber(f.renamesPerWindow, "envelope.fileOps.renamesPerWindow", { integer: true, min: 0 }, errors);
    checkNumber(f.deletesPerWindow, "envelope.fileOps.deletesPerWindow", { integer: true, min: 0 }, errors);
    checkNumber(f.distinctDirsTouched, "envelope.fileOps.distinctDirsTouched", { integer: true, min: 0 }, errors);
    checkNumber(f.distinctFilesTouched, "envelope.fileOps.distinctFilesTouched", { integer: true, min: 0 }, errors);
    checkNumber(f.distinctExtensions, "envelope.fileOps.distinctExtensions", { integer: true, min: 0 }, errors);
    checkNumber(f.newExtensionRatio, "envelope.fileOps.newExtensionRatio", { min: 0, max: 1 }, errors);
    checkNumber(f.userDocDirRatio, "envelope.fileOps.userDocDirRatio", { min: 0, max: 1 }, errors);
    checkNumber(f.writeBlockEntropyMean, "envelope.fileOps.writeBlockEntropyMean", { min: 0, max: 8 }, errors);
    checkNumber(f.writeBlockEntropyMax, "envelope.fileOps.writeBlockEntropyMax", { min: 0, max: 8 }, errors);
    checkNumber(f.entropyDeltaVsOriginal, "envelope.fileOps.entropyDeltaVsOriginal", { min: -8, max: 8 }, errors);
    checkNumber(f.readThenOverwriteRatio, "envelope.fileOps.readThenOverwriteRatio", { min: 0, max: 1 }, errors);
    if (typeof f.fileSizeDeltaPattern !== "string" || !DELTA_PATTERNS.has(f.fileSizeDeltaPattern)) {
      errors.push("envelope.fileOps.fileSizeDeltaPattern invalid");
    }
    checkBoolean(f.ransomNotePattern, "envelope.fileOps.ransomNotePattern", errors);
    checkBoolean(f.decoyTouchFlag, "envelope.fileOps.decoyTouchFlag", errors);
  }

  // preEncryption
  if (!isPlainObject(input.preEncryption)) {
    errors.push("envelope.preEncryption must be an object");
  } else {
    const p = input.preEncryption;
    checkAllowedKeys(
      p,
      [
        "shadowCopyDeletion",
        "recoveryDisabling",
        "securityToolTampering",
        "logClearing",
        "backupProcessKill",
      ],
      [],
      "envelope.preEncryption",
      errors,
    );
    checkBoolean(p.shadowCopyDeletion, "envelope.preEncryption.shadowCopyDeletion", errors);
    checkBoolean(p.recoveryDisabling, "envelope.preEncryption.recoveryDisabling", errors);
    checkBoolean(p.securityToolTampering, "envelope.preEncryption.securityToolTampering", errors);
    checkBoolean(p.logClearing, "envelope.preEncryption.logClearing", errors);
    checkBoolean(p.backupProcessKill, "envelope.preEncryption.backupProcessKill", errors);
  }

  // process
  if (!isPlainObject(input.process)) {
    errors.push("envelope.process must be an object");
  } else {
    const pr = input.process;
    checkAllowedKeys(
      pr,
      [
        "processName",
        "processPath",
        "parentProcessName",
        "signed",
        "integrityLevel",
        "commandLineTokensHashed",
        "injectionIndicator",
        "processAgeSec",
        "orgPrevalence",
        "reputationScore",
        "unseenOutboundHosts",
        "cpuSpikeRatio",
        "ioSpikeRatio",
      ],
      [],
      "envelope.process",
      errors,
    );
    checkString(pr.processName, "envelope.process.processName", { minLength: 1, maxLength: 256 }, errors);
    checkString(pr.processPath, "envelope.process.processPath", { minLength: 1, maxLength: 1024 }, errors);
    checkString(pr.parentProcessName, "envelope.process.parentProcessName", { minLength: 1, maxLength: 256 }, errors);
    checkBoolean(pr.signed, "envelope.process.signed", errors);
    if (typeof pr.integrityLevel !== "string" || !INTEGRITY_LEVELS.has(pr.integrityLevel)) {
      errors.push("envelope.process.integrityLevel invalid");
    }
    if (!Array.isArray(pr.commandLineTokensHashed) || pr.commandLineTokensHashed.length > 64) {
      errors.push("envelope.process.commandLineTokensHashed must be an array of <= 64 strings");
    } else {
      pr.commandLineTokensHashed.forEach((tok, idx) =>
        checkString(tok, `envelope.process.commandLineTokensHashed[${idx}]`, { maxLength: 128 }, errors),
      );
    }
    checkBoolean(pr.injectionIndicator, "envelope.process.injectionIndicator", errors);
    checkNumber(pr.processAgeSec, "envelope.process.processAgeSec", { min: 0 }, errors);
    checkNumber(pr.orgPrevalence, "envelope.process.orgPrevalence", { min: 0, max: 1 }, errors);
    checkNumber(pr.reputationScore, "envelope.process.reputationScore", { min: 0, max: 1 }, errors);
    checkNumber(pr.unseenOutboundHosts, "envelope.process.unseenOutboundHosts", { integer: true, min: 0 }, errors);
    checkNumber(pr.cpuSpikeRatio, "envelope.process.cpuSpikeRatio", { min: 0 }, errors);
    checkNumber(pr.ioSpikeRatio, "envelope.process.ioSpikeRatio", { min: 0 }, errors);
  }

  // staticPe
  if (!isPlainObject(input.staticPe)) {
    errors.push("envelope.staticPe must be an object");
  } else {
    const s = input.staticPe;
    checkAllowedKeys(
      s,
      [
        "highEntropySections",
        "suspiciousImports",
        "packedIndicator",
        "hasValidSignature",
        "stringAnomalyScore",
        "byteEntropyHistogramPeak",
      ],
      [],
      "envelope.staticPe",
      errors,
    );
    checkNumber(s.highEntropySections, "envelope.staticPe.highEntropySections", { integer: true, min: 0, max: 96 }, errors);
    checkNumber(s.suspiciousImports, "envelope.staticPe.suspiciousImports", { integer: true, min: 0, max: 2000 }, errors);
    checkBoolean(s.packedIndicator, "envelope.staticPe.packedIndicator", errors);
    checkBoolean(s.hasValidSignature, "envelope.staticPe.hasValidSignature", errors);
    checkNumber(s.stringAnomalyScore, "envelope.staticPe.stringAnomalyScore", { min: 0, max: 1 }, errors);
    checkNumber(s.byteEntropyHistogramPeak, "envelope.staticPe.byteEntropyHistogramPeak", { min: 0, max: 8 }, errors);
  }

  // sequence
  if (!Array.isArray(input.sequence) || input.sequence.length > 256) {
    errors.push("envelope.sequence must be an array of <= 256 events");
  } else {
    input.sequence.forEach((ev, idx) => {
      if (!isPlainObject(ev)) {
        errors.push(`envelope.sequence[${idx}] must be an object`);
        return;
      }
      checkAllowedKeys(
        ev,
        ["type", "targetType", "entropyBucket", "sizeBucket", "timeGapMs"],
        [],
        `envelope.sequence[${idx}]`,
        errors,
      );
      if (typeof ev.type !== "string" || !SEQ_TYPES.has(ev.type)) {
        errors.push(`envelope.sequence[${idx}].type invalid`);
      }
      if (typeof ev.targetType !== "string" || !TARGET_TYPES.has(ev.targetType)) {
        errors.push(`envelope.sequence[${idx}].targetType invalid`);
      }
      if (typeof ev.entropyBucket !== "string" || !ENTROPY_BUCKETS.has(ev.entropyBucket)) {
        errors.push(`envelope.sequence[${idx}].entropyBucket invalid`);
      }
      if (typeof ev.sizeBucket !== "string" || !SIZE_BUCKETS.has(ev.sizeBucket)) {
        errors.push(`envelope.sequence[${idx}].sizeBucket invalid`);
      }
      checkNumber(ev.timeGapMs, `envelope.sequence[${idx}].timeGapMs`, { min: 0 }, errors);
    });
  }

  return {
    valid: errors.length === 0,
    errors,
  };
}

export function assertValidTelemetryEnvelope(input: unknown): asserts input is RawTelemetryEnvelope {
  const result = validateTelemetryEnvelope(input);
  if (!result.valid) {
    throw new Error(`Invalid telemetry envelope: ${result.errors.join("; ")}`);
  }
}
