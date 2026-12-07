import { evaluateL0, evaluateL1, evaluateL2, evaluateL3 } from "./engines";
import { mapAttackTechniques } from "./explain";
import type {
  CascadeEvaluation,
  DecisionState,
  FeatureContribution,
  SanitizedTelemetry,
  TenantPolicy,
} from "./types";

function clamp01(value: number): number {
  return Math.max(0, Math.min(1, value));
}

/**
 * Runs the 4-layer CBIE cascade and Section 7 deterministic tiering fusion engine.
 * Enforces:
 * - Section 13 Watchdog degradation to L0-only if CPU/RAM budget exceeded
 * - Section 6.3 L2 alone cannot trigger containment
 * - Section 7 Abstain / Escalate state when signals conflict or confidence is ambiguous
 */
export function evaluateCascade(
  telemetry: SanitizedTelemetry,
  policy: TenantPolicy,
): CascadeEvaluation {
  const degradedToL0Only =
    telemetry.agentCpuPct > policy.agentCpuBudgetPct ||
    telemetry.agentRamMb > policy.agentRamBudgetMb;

  const degradationReason = degradedToL0Only
    ? `Agent resource budget exceeded (CPU ${telemetry.agentCpuPct}% / ${policy.agentCpuBudgetPct}%, RAM ${telemetry.agentRamMb}MB / ${policy.agentRamBudgetMb}MB)`
    : undefined;

  const l0 = evaluateL0(telemetry, policy);
  const l1 = degradedToL0Only
    ? { rawScore: 0, calibratedProb: 0, contributions: [], latencyMs: 0 }
    : evaluateL1(telemetry);
  const l2 = degradedToL0Only
    ? {
        anomalyScore: 0,
        flaggedAnomaly: false,
        note: "Skipped during L0-only budget degradation.",
        latencyMs: 0,
      }
    : evaluateL2(telemetry);
  const l3 = evaluateL3(
    telemetry,
    { l0Score: l0.score, l1Prob: l1.calibratedProb, l2Flagged: l2.flaggedAnomaly },
    degradedToL0Only,
  );

  const independentSignals: string[] = [];
  if (l0.score >= 0.42) independentSignals.push("L0_RULE_BURST");
  if (l1.calibratedProb >= 0.62) independentSignals.push("L1_STATIC_TRIAGE");
  if (l2.flaggedAnomaly) independentSignals.push("L2_ANOMALY");
  if (l3.executed && l3.calibratedProb >= 0.62) independentSignals.push("L3_SEQUENCE_MODEL");
  if (l0.validDecoyTouch) independentSignals.push("VERIFIED_DECOY_TOUCH");
  if (
    telemetry.preEncryption.shadowCopyDeletion ||
    telemetry.preEncryption.recoveryDisabling ||
    telemetry.preEncryption.securityToolTampering ||
    telemetry.preEncryption.logClearing ||
    telemetry.preEncryption.backupProcessKill ||
    telemetry.tamperSignal
  ) {
    independentSignals.push("PRE_ENCRYPTION_OR_TAMPER");
  }
  if (telemetry.process.injectionIndicator) {
    independentSignals.push("PROCESS_INJECTION");
  }

  // Calibrated weighted fusion score
  const l3Component = l3.executed ? l3.calibratedProb : l0.score * 0.5;
  const decoyBonus = l0.validDecoyTouch ? 0.22 : 0;
  const preEncBonus = independentSignals.includes("PRE_ENCRYPTION_OR_TAMPER") ? 0.14 : 0;
  const injectionBonus = telemetry.process.injectionIndicator ? 0.1 : 0;
  const reputationDampening =
    telemetry.process.signed && telemetry.process.reputationScore >= 0.85 && !l0.validDecoyTouch
      ? -0.14
      : 0;

  const calibratedConfidence = Number(
    clamp01(
      0.3 * l0.score +
        0.2 * l1.calibratedProb +
        0.14 * l2.anomalyScore +
        0.28 * l3Component +
        decoyBonus +
        preEncBonus +
        injectionBonus +
        reputationDampening,
    ).toFixed(4),
  );

  const nonAnomalySignals = independentSignals.filter((sig) => sig !== "L2_ANOMALY");
  const hasConflict =
    telemetry.process.signed &&
    telemetry.process.reputationScore >= 0.75 &&
    (l0.score >= 0.35 || (l3.executed && l3.calibratedProb >= 0.55)) &&
    !l0.validDecoyTouch;

  let state: DecisionState;
  let abstainReason: string | undefined;

  if (l0.allowlistedDecoyProcess && nonAnomalySignals.length === 0) {
    state = "Benign";
  } else if (
    independentSignals.length >= 2 &&
    nonAnomalySignals.length >= 1 &&
    (calibratedConfidence >= 0.76 ||
      (l0.validDecoyTouch && l0.score >= 0.55) ||
      (telemetry.tamperSignal && nonAnomalySignals.length >= 2))
  ) {
    state = "High-Confidence Malicious";
  } else if (
    hasConflict ||
    (calibratedConfidence >= 0.42 &&
      calibratedConfidence < 0.64 &&
      independentSignals.length >= 1 &&
      nonAnomalySignals.length <= 1)
  ) {
    state = "Abstain / Escalate";
    abstainReason = hasConflict
      ? "Signed/reputable binary exhibits ransomware-like I/O; abstaining for analyst review."
      : "Calibrated confidence in uncertain band without multi-signal corroboration; escalating.";
  } else if (
    nonAnomalySignals.length >= 2 ||
    (nonAnomalySignals.length === 1 && calibratedConfidence >= 0.64)
  ) {
    state = "Suspicious";
  } else if (independentSignals.length === 1 && independentSignals[0] === "L2_ANOMALY") {
    // Section 6.3 invariant: L2 anomaly alone only elevates to Observe
    state = "Observe";
  } else if (calibratedConfidence >= 0.28 || l0.firedRules.length > 0) {
    state = "Observe";
  } else {
    state = "Benign";
  }

  const l0Contribs: FeatureContribution[] = l0.firedRules.map((rule) => ({
    feature: rule,
    layer: "L0",
    contribution: Number((l0.score / Math.max(l0.firedRules.length, 1)).toFixed(3)),
    detail: `L0 rule fired: ${rule}`,
  }));

  const topContributions = [...l0Contribs, ...l1.contributions, ...l3.sequenceAttributions]
    .sort((a, b) => Math.abs(b.contribution) - Math.abs(a.contribution))
    .slice(0, 6);

  const attackTechniques = mapAttackTechniques(telemetry, l0.validDecoyTouch, l0.firedRules);

  return {
    l0,
    l1,
    l2,
    l3,
    degradedToL0Only,
    degradationReason,
    state,
    calibratedConfidence,
    independentSignals,
    abstainReason,
    attackTechniques,
    topContributions,
  };
}
