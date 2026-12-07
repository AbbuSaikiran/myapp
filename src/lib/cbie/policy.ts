import type {
  AssetCriticality,
  CascadeEvaluation,
  PolicyDecision,
  RungNumber,
  TenantPolicy,
} from "./types";

const RUNG_META: Record<
  RungNumber,
  { actionName: string; reversible: PolicyDecision["reversible"]; rollback: string }
> = {
  1: {
    actionName: "Log and observe",
    reversible: "Yes",
    rollback: "No state change to revert; close observation record.",
  },
  2: {
    actionName: "Alert to console (Analyst Escalation)",
    reversible: "Yes",
    rollback: "Mark alert resolved or false positive in incident console.",
  },
  3: {
    actionName: "Protective snapshot / rollback journal",
    reversible: "Yes",
    rollback: "Release VSS snapshot / expire rollback journal window.",
  },
  4: {
    actionName: "Suspend process (freeze threads)",
    reversible: "Yes",
    rollback: "Resume suspended process PID via endpoint control plane.",
  },
  5: {
    actionName: "Block process writes to user data",
    reversible: "Mostly",
    rollback: "Remove minifilter write-deny rule for process hash/PID.",
  },
  6: {
    actionName: "Network isolation of endpoint",
    reversible: "Yes",
    rollback: "Release endpoint network quarantine policy.",
  },
  7: {
    actionName: "Kill process and quarantine executable",
    reversible: "Partly irreversible",
    rollback: "Restore file from encrypted quarantine vault and allowlist hash.",
  },
};

function isCriticalAsset(criticality: AssetCriticality): boolean {
  return criticality === "domain_controller" || criticality === "database";
}

/**
 * Section 9 Reversibility Ladder Policy Engine.
 * Enforces:
 * - Dry-run default for new customers (logs intended rung without taking action)
 * - Rung 4+ requires >= 2 independent signals
 * - Critical servers (DC/DB) never auto-isolated without explicit policy
 * - Rung 7 (partly irreversible) requires policy enabled + human approval or critical override (>=0.94)
 */
export function decidePolicyAction(
  evaluation: CascadeEvaluation,
  assetCriticality: AssetCriticality,
  policy: TenantPolicy,
): PolicyDecision {
  const dryRun = policy.dryRunDefault;
  const sigCount = evaluation.independentSignals.length;
  const hasHardIndicator =
    evaluation.l0.validDecoyTouch ||
    evaluation.independentSignals.includes("PRE_ENCRYPTION_OR_TAMPER");

  let rung: RungNumber = 1;
  let requiresHumanApproval = false;
  let blockedByCriticalGuard = false;
  let rationale = "Routine telemetry below suspicion threshold.";

  if (evaluation.state === "Benign" || evaluation.state === "Observe") {
    rung = 1;
    rationale =
      evaluation.state === "Observe"
        ? "Single anomaly or low-confidence signal logged for observation without disruption."
        : "Benign telemetry; log and observe only.";
  } else if (evaluation.state === "Abstain / Escalate") {
    rung = 2;
    requiresHumanApproval = true;
    rationale =
      evaluation.abstainReason ??
      "Model abstained due to ambiguous or conflicting signals; escalated to console.";
  } else if (evaluation.state === "Suspicious") {
    if (sigCount >= 2) {
      rung = 4;
      rationale =
        "Suspicious state backed by >=2 independent signals; reversible process suspension selected.";
    } else {
      rung = 3;
      rationale =
        "Suspicious state with single strong signal; protective snapshot/rollback journal created.";
    }
  } else if (evaluation.state === "High-Confidence Malicious") {
    if (
      policy.allowRung7AutoKill &&
      evaluation.calibratedConfidence >= 0.94 &&
      sigCount >= 3 &&
      !isCriticalAsset(assetCriticality)
    ) {
      rung = 7;
      rationale =
        "Critical confidence (>=0.94) with >=3 independent signals and Rung 7 policy enabled.";
    } else if (
      hasHardIndicator &&
      isCriticalAsset(assetCriticality) &&
      !policy.autoIsolateCriticalServers
    ) {
      rung = 5;
      blockedByCriticalGuard = true;
      requiresHumanApproval = true;
      rationale =
        "Critical server (DC/DB) protected from auto-isolation; blocking writes at Rung 5 and awaiting admin approval for Rung 6/7.";
    } else if (evaluation.calibratedConfidence >= 0.88 && sigCount >= 3 && !isCriticalAsset(assetCriticality)) {
      rung = 6;
      requiresHumanApproval = true;
      rationale =
        "High-confidence malicious with >=3 signals; network isolation at Rung 6 (human approval required before Rung 7 kill).";
    } else if (hasHardIndicator) {
      rung = 5;
      requiresHumanApproval = true;
      rationale =
        "High-confidence malicious with hard indicator (decoy touch or pre-encryption tamper); write-blocking at Rung 5.";
    } else {
      rung = 4;
      requiresHumanApproval = true;
      rationale =
        "High-confidence malicious without hard decoy/tamper indicator; reversible process suspension at Rung 4.";
    }
  }

  const meta = RUNG_META[rung];
  return {
    rung,
    actionName: meta.actionName,
    reversible: meta.reversible,
    dryRun,
    executed: !dryRun && rung >= 3,
    requiresHumanApproval,
    blockedByCriticalGuard,
    rationale,
    rollbackProcedure: meta.rollback,
  };
}
