import type { AttackTechniqueRef, SanitizedTelemetry } from "./types";

/**
 * Maps observed telemetry indicators to MITRE ATT&CK techniques (PDR Section 10).
 */
export function mapAttackTechniques(
  telemetry: SanitizedTelemetry,
  validDecoyTouch: boolean,
  firedRules: string[],
): AttackTechniqueRef[] {
  const techniques: AttackTechniqueRef[] = [];

  if (
    telemetry.fileOps.entropyDeltaVsOriginal >= 1.5 ||
    telemetry.fileOps.newExtensionRatio >= 0.4 ||
    telemetry.fileOps.readThenOverwriteRatio >= 0.5 ||
    validDecoyTouch
  ) {
    techniques.push({
      id: "T1486",
      name: "Data Encrypted for Impact",
      tactic: "Impact",
      evidence: firedRules.length > 0 ? firedRules.join(", ") : "High-entropy file overwrite pattern",
    });
  }

  if (telemetry.preEncryption.shadowCopyDeletion || telemetry.preEncryption.recoveryDisabling) {
    const parts: string[] = [];
    if (telemetry.preEncryption.shadowCopyDeletion) parts.push("shadow copy deletion");
    if (telemetry.preEncryption.recoveryDisabling) parts.push("recovery disabling");
    techniques.push({
      id: "T1490",
      name: "Inhibit System Recovery",
      tactic: "Impact",
      evidence: parts.join(" + "),
    });
  }

  if (telemetry.preEncryption.logClearing) {
    techniques.push({
      id: "T1070",
      name: "Indicator Removal",
      tactic: "Defense Evasion",
      evidence: "Security/System log clear indicator (Event ID 1102/104)",
    });
  }

  if (telemetry.preEncryption.securityToolTampering || telemetry.tamperSignal) {
    techniques.push({
      id: "T1562",
      name: "Impair Defenses",
      tactic: "Defense Evasion",
      evidence: telemetry.tamperSignal
        ? "Agent tamper / watchdog heartbeat anomaly"
        : "Security service stop or Defender tampering",
    });
  }

  if (telemetry.process.injectionIndicator) {
    techniques.push({
      id: "T1055",
      name: "Process Injection",
      tactic: "Privilege Escalation / Defense Evasion",
      evidence: `Injection indicator in ${telemetry.process.processName}`,
    });
  }

  if (telemetry.process.unseenOutboundHosts >= 3 && telemetry.fileOps.userDocDirRatio >= 0.4) {
    techniques.push({
      id: "T1021.002",
      name: "Remote Services: SMB/Windows Admin Shares",
      tactic: "Lateral Movement",
      evidence: `${telemetry.process.unseenOutboundHosts} unseen outbound hosts during document access`,
    });
  }

  return techniques;
}
