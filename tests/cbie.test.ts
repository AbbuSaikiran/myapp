import assert from "node:assert/strict";
import test from "node:test";
import {
  canModifyPolicy,
  canPerformContainment,
  decodeSessionToken,
  encodeSessionToken,
  type SybraiSession,
} from "../src/lib/auth/core";
import { runSybraiBench } from "../src/lib/cbie/bench";
import { DEFAULT_DECOY_ALLOWLIST } from "../src/lib/cbie/decoys";
import { evaluateCascade } from "../src/lib/cbie/fusion";
import { decidePolicyAction } from "../src/lib/cbie/policy";
import { sanitizeTelemetryEnvelope } from "../src/lib/cbie/privacy";
import { getDemoScenarios } from "../src/lib/cbie/scenarios";
import {
  getInitialSignedArtifacts,
  signTelemetryPayload,
  verifyModelArtifact,
  verifyTelemetrySignature,
} from "../src/lib/cbie/security";
import type { TenantPolicy } from "../src/lib/cbie/types";

const TEST_POLICY: TenantPolicy = {
  tenantId: "tenant-sme-in-01",
  dryRunDefault: true,
  autoIsolateCriticalServers: false,
  allowRung7AutoKill: false,
  redactProcessPaths: true,
  agentCpuBudgetPct: 5,
  agentRamBudgetMb: 180,
  decoyAllowlistProcesses: [...DEFAULT_DECOY_ALLOWLIST],
  modelVersion: "cbie-pdr1.2-rc1",
};

function scenarioById(id: string) {
  const found = getDemoScenarios("tenant-sme-in-01").find((s) => s.id === id);
  assert.ok(found, `Missing scenario ${id}`);
  return found.envelope;
}

test("Section 15 data minimization strips raw content, hashes CLI, and redacts user path", () => {
  const raw = scenarioById("fast-ransomware");
  const sanitized = sanitizeTelemetryEnvelope(raw, TEST_POLICY);

  assert.equal("rawFileContent" in sanitized, false);
  assert.equal("rawCommandLine" in sanitized, false);
  assert.ok(sanitized.privacyRedactionsApplied.includes("stripped_raw_file_content"));
  assert.ok(sanitized.privacyRedactionsApplied.includes("hashed_raw_command_line"));
  assert.ok(sanitized.privacyRedactionsApplied.includes("redacted_user_path"));
  assert.ok(sanitized.process.processPath.includes("<REDACTED_USER>"));
  assert.ok(sanitized.process.commandLineTokensHashed.some((t) => t.startsWith("sha256:")));
});

test("Section 8 decoy allowlist prevents false positives from Veeam backup", () => {
  const raw = scenarioById("allowlisted-backup-decoy");
  const sanitized = sanitizeTelemetryEnvelope(raw, TEST_POLICY);
  const evaluation = evaluateCascade(sanitized, TEST_POLICY);

  assert.equal(evaluation.l0.allowlistedDecoyProcess, true);
  assert.equal(evaluation.l0.validDecoyTouch, false);
  assert.equal(evaluation.state, "Benign");
});

test("Section 6.3 invariant: L2 anomaly alone only reaches Observe, never containment", () => {
  const raw = scenarioById("benign-tally-anomaly");
  const sanitized = sanitizeTelemetryEnvelope(raw, TEST_POLICY);
  const evaluation = evaluateCascade(sanitized, TEST_POLICY);
  const policyDecision = decidePolicyAction(evaluation, sanitized.assetCriticality, TEST_POLICY);

  assert.equal(evaluation.l2.flaggedAnomaly, true);
  assert.equal(evaluation.state, "Observe");
  assert.equal(policyDecision.rung, 1);
  assert.equal(policyDecision.executed, false);
});

test("Section 7 Abstain / Escalate fires on conflicting signed archive utility", () => {
  const raw = scenarioById("ambiguous-abstain");
  const sanitized = sanitizeTelemetryEnvelope(raw, TEST_POLICY);
  const evaluation = evaluateCascade(sanitized, TEST_POLICY);
  const policyDecision = decidePolicyAction(evaluation, sanitized.assetCriticality, TEST_POLICY);

  assert.equal(evaluation.state, "Abstain / Escalate");
  assert.ok(evaluation.abstainReason);
  assert.equal(policyDecision.rung, 2);
  assert.equal(policyDecision.requiresHumanApproval, true);
});

test("Section 9 Critical Server Guard holds Domain Controller at Rung 5 and respects Dry-Run", () => {
  const raw = scenarioById("critical-dc-tamper");
  const sanitized = sanitizeTelemetryEnvelope(raw, TEST_POLICY);
  const evaluation = evaluateCascade(sanitized, TEST_POLICY);

  const dryRunDecision = decidePolicyAction(evaluation, sanitized.assetCriticality, TEST_POLICY);
  assert.equal(evaluation.state, "High-Confidence Malicious");
  assert.equal(dryRunDecision.rung, 5);
  assert.equal(dryRunDecision.blockedByCriticalGuard, true);
  assert.equal(dryRunDecision.dryRun, true);
  assert.equal(dryRunDecision.executed, false);

  const activePolicy: TenantPolicy = { ...TEST_POLICY, dryRunDefault: false };
  const activeDecision = decidePolicyAction(evaluation, sanitized.assetCriticality, activePolicy);
  assert.equal(activeDecision.rung, 5);
  assert.equal(activeDecision.blockedByCriticalGuard, true);
  assert.equal(activeDecision.executed, true);
});

test("Section 13 Watchdog degrades to L0-only when agent RAM exceeds budget", () => {
  const raw = scenarioById("watchdog-budget-degraded");
  const sanitized = sanitizeTelemetryEnvelope(raw, TEST_POLICY);
  const evaluation = evaluateCascade(sanitized, TEST_POLICY);

  assert.equal(evaluation.degradedToL0Only, true);
  assert.equal(evaluation.l3.executed, false);
  assert.ok(evaluation.degradationReason?.includes("budget exceeded"));
});

test("Section 14 Security: signed artifacts, telemetry HMAC, and RBAC + MFA enforcement", () => {
  const artifacts = getInitialSignedArtifacts();
  assert.ok(artifacts.every((a) => verifyModelArtifact(a)));

  const tampered = { ...artifacts[0], sha256: "0".repeat(64) };
  assert.equal(verifyModelArtifact(tampered), false);

  const payload = {
    schemaVersion: "1.0.0",
    tenantId: "tenant-sme-in-01",
    endpointId: "ep-fin-04",
    timestamp: "2026-12-08T00:00:00.000Z",
    nonce: "nonce-test-0001",
  };
  const sig = signTelemetryPayload(payload);
  assert.equal(verifyTelemetrySignature(payload, sig), true);
  assert.equal(verifyTelemetrySignature(payload, "0".repeat(64)), false);

  const sessionNoMfa: SybraiSession = {
    userId: "u1",
    email: "admin@sybrai.in",
    displayName: "Admin",
    role: "admin",
    tenantId: "tenant-sme-in-01",
    tenantName: "Pilot",
    authProvider: "password",
    mfaVerified: false,
    expiresAt: Date.now() + 60_000,
  };
  const token = encodeSessionToken(sessionNoMfa);
  const decoded = decodeSessionToken(token);
  assert.equal(decoded?.email, "admin@sybrai.in");
  assert.equal(decodeSessionToken(`${token}x`), null);

  assert.equal(canPerformContainment(sessionNoMfa).allowed, false);
  assert.equal(canModifyPolicy(sessionNoMfa).allowed, false);

  const sessionWithMfa: SybraiSession = { ...sessionNoMfa, mfaVerified: true };
  assert.equal(canPerformContainment(sessionWithMfa).allowed, true);
  assert.equal(canModifyPolicy(sessionWithMfa).allowed, true);
});

test("Section 12 SYBRAI-Bench verifies CBIE Cascade beats L0 Rule Baseline", () => {
  const report = runSybraiBench();
  assert.equal(report.cbieBeatsBaseline, true);
  assert.ok(
    report.cbieCascade.falseAlertsPerEndpointDay <= report.l0Baseline.falseAlertsPerEndpointDay,
  );
  assert.ok(report.knownWeaknesses.length >= 2);
});
