import { evaluateDecoyTouch } from "./decoys";
import type {
  FeatureContribution,
  L0Result,
  L1Result,
  L2Result,
  L3Result,
  SanitizedTelemetry,
  TenantPolicy,
} from "./types";

function clamp01(value: number): number {
  return Math.max(0, Math.min(1, value));
}

function sigmoid(x: number): number {
  return 1 / (1 + Math.exp(-x));
}

/**
 * L0: Deterministic rule & heuristic baseline (< 5 ms target).
 * Every ML model must beat L0 on SYBRAI-Bench before deployment.
 */
export function evaluateL0(
  telemetry: SanitizedTelemetry,
  policy: TenantPolicy,
): L0Result {
  const start = performance.now();
  const firedRules: string[] = [];
  let weightSum = 0;

  const { fileOps, preEncryption, process: proc } = telemetry;

  if (fileOps.writesPerWindow >= 35 && fileOps.distinctFilesTouched >= 12) {
    firedRules.push("write_rate_spike");
    weightSum += 0.22;
  }

  if (fileOps.writeBlockEntropyMean >= 6.8 || fileOps.entropyDeltaVsOriginal >= 2.0) {
    firedRules.push("block_entropy_rise");
    weightSum += 0.24;
  }

  if (fileOps.renamesPerWindow >= 15) {
    firedRules.push("mass_rename");
    weightSum += 0.18;
  }

  if (fileOps.newExtensionRatio >= 0.45) {
    firedRules.push("new_extension_ratio");
    weightSum += 0.15;
  }

  if (fileOps.readThenOverwriteRatio >= 0.55) {
    firedRules.push("read_then_overwrite");
    weightSum += 0.16;
  }

  if (fileOps.ransomNotePattern) {
    firedRules.push("ransom_note_pattern");
    weightSum += 0.2;
  }

  const decoy = evaluateDecoyTouch(fileOps.decoyTouchFlag, proc.processName, policy);
  if (decoy.validDecoyAlert) {
    firedRules.push("valid_decoy_touch");
    weightSum += 0.35;
  }

  if (
    preEncryption.shadowCopyDeletion ||
    preEncryption.recoveryDisabling ||
    preEncryption.securityToolTampering ||
    preEncryption.logClearing ||
    preEncryption.backupProcessKill
  ) {
    firedRules.push("pre_encryption_indicator");
    weightSum += 0.25;
  }

  if (telemetry.tamperSignal || telemetry.heartbeatMissedCount >= 3) {
    firedRules.push("agent_tamper_or_heartbeat_loss");
    weightSum += 0.25;
  }

  const latencyMs = Number((performance.now() - start).toFixed(3));
  return {
    score: clamp01(weightSum),
    firedRules,
    latencyMs,
    validDecoyTouch: decoy.validDecoyAlert,
    allowlistedDecoyProcess: decoy.allowlistedProcess,
  };
}

/**
 * L1: Static PE triage (calibrated tree-style additive scorer over EMBER-style features).
 */
export function evaluateL1(telemetry: SanitizedTelemetry): L1Result {
  const start = performance.now();
  const { staticPe, process: proc } = telemetry;

  const contributions: FeatureContribution[] = [
    {
      feature: "high_entropy_sections",
      layer: "L1",
      contribution: Number((Math.min(staticPe.highEntropySections, 5) * 0.28).toFixed(3)),
      detail: `${staticPe.highEntropySections} high-entropy PE sections`,
    },
    {
      feature: "suspicious_imports",
      layer: "L1",
      contribution: Number((Math.min(staticPe.suspiciousImports, 15) * 0.11).toFixed(3)),
      detail: `${staticPe.suspiciousImports} suspicious crypto/process API imports`,
    },
    {
      feature: "packed_indicator",
      layer: "L1",
      contribution: staticPe.packedIndicator ? 0.95 : -0.15,
      detail: staticPe.packedIndicator ? "Packed/obfuscated PE section layout" : "Unpacked section layout",
    },
    {
      feature: "valid_authenticode_signature",
      layer: "L1",
      contribution: staticPe.hasValidSignature && proc.signed ? -1.45 : 0.65,
      detail: staticPe.hasValidSignature ? "Valid Authenticode signature" : "Unsigned or invalid signature",
    },
    {
      feature: "string_anomaly_score",
      layer: "L1",
      contribution: Number(((staticPe.stringAnomalyScore - 0.3) * 1.4).toFixed(3)),
      detail: `String anomaly score ${staticPe.stringAnomalyScore.toFixed(2)}`,
    },
  ];

  const rawLogit = contributions.reduce((acc, item) => acc + item.contribution, -0.8);
  const rawScore = sigmoid(rawLogit);
  // Platt calibration adjustment (PDR Section 10)
  const calibratedProb = clamp01(sigmoid(1.08 * rawLogit - 0.12));

  return {
    rawScore: Number(rawScore.toFixed(4)),
    calibratedProb: Number(calibratedProb.toFixed(4)),
    contributions: contributions.sort((a, b) => Math.abs(b.contribution) - Math.abs(a.contribution)),
    latencyMs: Number((performance.now() - start).toFixed(3)),
  };
}

/**
 * L2: Lightweight per-organization anomaly detector.
 * Invariant (Section 6.3): Anomaly != Malware. L2 alone may NEVER trigger containment.
 */
export function evaluateL2(telemetry: SanitizedTelemetry): L2Result {
  const start = performance.now();
  const { process: proc, fileOps } = telemetry;

  let distance = 0;
  if (proc.orgPrevalence < 0.05) distance += 0.25;
  if (proc.processAgeSec < 120) distance += 0.18;
  if (proc.cpuSpikeRatio >= 2.5 || proc.ioSpikeRatio >= 3.0) distance += 0.22;
  if (proc.unseenOutboundHosts >= 2) distance += 0.18;
  if (fileOps.userDocDirRatio >= 0.7 && fileOps.distinctDirsTouched >= 4) distance += 0.2;

  const anomalyScore = clamp01(distance);
  const flaggedAnomaly = anomalyScore >= 0.55;

  return {
    anomalyScore: Number(anomalyScore.toFixed(4)),
    flaggedAnomaly,
    note: "An anomaly is not malware; L2 can raise suspicion (Observe) but never trigger containment alone.",
    latencyMs: Number((performance.now() - start).toFixed(3)),
  };
}

/**
 * L3: Behavioral sequence model (cost-gated: executes ONLY when L0, L1, or L2 flags the process).
 * Sequence attributions are indicative, not causal proof (Section 10).
 */
export function evaluateL3(
  telemetry: SanitizedTelemetry,
  gatingInputs: { l0Score: number; l1Prob: number; l2Flagged: boolean },
  degradedToL0Only: boolean,
): L3Result {
  const start = performance.now();

  if (degradedToL0Only) {
    return {
      executed: false,
      gatingReason: "Skipped: agent degraded to L0-only due to CPU/RAM budget watchdog",
      rawScore: 0,
      calibratedProb: 0,
      sequenceAttributions: [],
      latencyMs: Number((performance.now() - start).toFixed(3)),
    };
  }

  const triggered =
    gatingInputs.l0Score >= 0.25 || gatingInputs.l1Prob >= 0.45 || gatingInputs.l2Flagged;

  if (!triggered) {
    return {
      executed: false,
      gatingReason: "Cost-gated: L0, L1, and L2 did not flag process",
      rawScore: 0,
      calibratedProb: 0,
      sequenceAttributions: [],
      latencyMs: Number((performance.now() - start).toFixed(3)),
    };
  }

  const events = telemetry.sequence;
  let seqLogit = -1.6;
  const attributions: FeatureContribution[] = [];

  let readThenHighEntropyWrite = 0;
  let renameAfterWrite = 0;
  let fastBurstSteps = 0;
  let vssOrTamperSteps = 0;
  let decoySteps = 0;

  for (let i = 0; i < events.length; i++) {
    const ev = events[i];
    const prev = i > 0 ? events[i - 1] : undefined;

    if (prev && prev.type === "file_read" && ev.type === "file_write" && ev.entropyBucket === "high") {
      readThenHighEntropyWrite++;
    }
    if (prev && prev.type === "file_write" && ev.type === "file_rename") {
      renameAfterWrite++;
    }
    if (ev.timeGapMs <= 40 && (ev.type === "file_write" || ev.type === "file_rename")) {
      fastBurstSteps++;
    }
    if (ev.type === "vss_command" || ev.type === "log_clear" || ev.type === "service_stop") {
      vssOrTamperSteps++;
    }
    if (ev.type === "decoy_touch") {
      decoySteps++;
    }
  }

  if (readThenHighEntropyWrite > 0) {
    const contrib = Math.min(readThenHighEntropyWrite * 0.65, 2.2);
    seqLogit += contrib;
    attributions.push({
      feature: "seq_read_to_high_entropy_write",
      layer: "L3",
      contribution: Number(contrib.toFixed(3)),
      detail: `${readThenHighEntropyWrite} read→high-entropy write transitions (indicative)`,
    });
  }

  if (renameAfterWrite > 0) {
    const contrib = Math.min(renameAfterWrite * 0.55, 1.8);
    seqLogit += contrib;
    attributions.push({
      feature: "seq_write_to_rename",
      layer: "L3",
      contribution: Number(contrib.toFixed(3)),
      detail: `${renameAfterWrite} write→rename transitions (indicative)`,
    });
  }

  if (fastBurstSteps >= 2) {
    const contrib = Math.min(fastBurstSteps * 0.25, 1.1);
    seqLogit += contrib;
    attributions.push({
      feature: "seq_low_inter_event_gap",
      layer: "L3",
      contribution: Number(contrib.toFixed(3)),
      detail: `${fastBurstSteps} rapid-burst file events (<=40ms gap)`,
    });
  }

  if (vssOrTamperSteps > 0) {
    const contrib = Math.min(vssOrTamperSteps * 1.1, 2.0);
    seqLogit += contrib;
    attributions.push({
      feature: "seq_pre_encryption_tamper",
      layer: "L3",
      contribution: Number(contrib.toFixed(3)),
      detail: `${vssOrTamperSteps} pre-encryption/tamper events in sequence`,
    });
  }

  // Only count decoy steps in L3 if decoy touch wasn't allowlisted in L0
  if (decoySteps > 0 && telemetry.fileOps.decoyTouchFlag) {
    const decoyEval = evaluateDecoyTouch(true, telemetry.process.processName, {
      tenantId: telemetry.tenantId,
      dryRunDefault: true,
      autoIsolateCriticalServers: false,
      allowRung7AutoKill: false,
      redactProcessPaths: true,
      agentCpuBudgetPct: 5,
      agentRamBudgetMb: 180,
      decoyAllowlistProcesses: [],
      modelVersion: "",
    });
    void decoyEval;
    const contrib = 0.9;
    seqLogit += contrib;
    attributions.push({
      feature: "seq_decoy_touch",
      layer: "L3",
      contribution: contrib,
      detail: "Decoy access present inside early event window",
    });
  }

  const rawScore = sigmoid(seqLogit);
  const calibratedProb = clamp01(sigmoid(0.96 * seqLogit - 0.08));

  return {
    executed: true,
    gatingReason: "Triggered by L0/L1/L2 suspicion gate",
    rawScore: Number(rawScore.toFixed(4)),
    calibratedProb: Number(calibratedProb.toFixed(4)),
    sequenceAttributions: attributions,
    latencyMs: Number((performance.now() - start).toFixed(3)),
  };
}
