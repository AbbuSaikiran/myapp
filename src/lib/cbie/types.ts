export type CapabilityStatus =
  | "PROPOSED"
  | "IMPLEMENTED"
  | "TESTED"
  | "PRODUCTION-READY";

export type UserRole = "viewer" | "analyst" | "admin";

export type DecisionState =
  | "Benign"
  | "Observe"
  | "Suspicious"
  | "High-Confidence Malicious"
  | "Abstain / Escalate";

export type AssetCriticality = "standard" | "server" | "domain_controller" | "database";

export type SequenceEventType =
  | "file_open"
  | "file_read"
  | "file_write"
  | "file_rename"
  | "file_delete"
  | "decoy_touch"
  | "vss_command"
  | "log_clear"
  | "service_stop"
  | "remote_thread"
  | "outbound_connect";

export interface SequenceEvent {
  type: SequenceEventType;
  targetType: "user_doc" | "system" | "decoy" | "network_share" | "shadow_copy" | "security_log";
  entropyBucket: "low" | "medium" | "high";
  sizeBucket: "small" | "medium" | "large";
  timeGapMs: number;
}

export interface FileOperationFeatures {
  windowSec: 1 | 5 | 30 | 300;
  writesPerWindow: number;
  renamesPerWindow: number;
  deletesPerWindow: number;
  distinctDirsTouched: number;
  distinctFilesTouched: number;
  distinctExtensions: number;
  newExtensionRatio: number;
  userDocDirRatio: number;
  writeBlockEntropyMean: number;
  writeBlockEntropyMax: number;
  entropyDeltaVsOriginal: number;
  readThenOverwriteRatio: number;
  fileSizeDeltaPattern: "none" | "header_prepend" | "footer_append" | "uniform_growth";
  ransomNotePattern: boolean;
  decoyTouchFlag: boolean;
}

export interface PreEncryptionIndicators {
  shadowCopyDeletion: boolean;
  recoveryDisabling: boolean;
  securityToolTampering: boolean;
  logClearing: boolean;
  backupProcessKill: boolean;
}

export interface ProcessContextFeatures {
  processName: string;
  processPath: string;
  parentProcessName: string;
  signed: boolean;
  integrityLevel: "low" | "medium" | "high" | "system";
  commandLineTokensHashed: string[];
  injectionIndicator: boolean;
  processAgeSec: number;
  orgPrevalence: number; // 0..1
  reputationScore: number; // 0 (unknown/bad) .. 1 (trusted)
  unseenOutboundHosts: number;
  cpuSpikeRatio: number;
  ioSpikeRatio: number;
}

export interface StaticPeFeatures {
  highEntropySections: number;
  suspiciousImports: number;
  packedIndicator: boolean;
  hasValidSignature: boolean;
  stringAnomalyScore: number; // 0..1
  byteEntropyHistogramPeak: number; // 0..8
}

export interface RawTelemetryEnvelope {
  schemaVersion: "1.0.0";
  tenantId: string;
  endpointId: string;
  hostname: string;
  assetCriticality: AssetCriticality;
  timestamp: string;
  nonce: string;
  agentVersion: string;
  agentCpuPct: number;
  agentRamMb: number;
  heartbeatMissedCount: number;
  tamperSignal: boolean;
  signature?: string;
  /** Section 15: must NEVER contain raw file contents; rejected/stripped on ingest */
  rawFileContent?: string;
  rawCommandLine?: string;
  fileOps: FileOperationFeatures;
  preEncryption: PreEncryptionIndicators;
  process: ProcessContextFeatures;
  staticPe: StaticPeFeatures;
  sequence: SequenceEvent[];
}

export interface SanitizedTelemetry {
  schemaVersion: "1.0.0";
  tenantId: string;
  endpointId: string;
  hostname: string;
  assetCriticality: AssetCriticality;
  timestamp: string;
  nonce: string;
  agentVersion: string;
  agentCpuPct: number;
  agentRamMb: number;
  heartbeatMissedCount: number;
  tamperSignal: boolean;
  privacyRedactionsApplied: string[];
  fileOps: FileOperationFeatures;
  preEncryption: PreEncryptionIndicators;
  process: ProcessContextFeatures;
  staticPe: StaticPeFeatures;
  sequence: SequenceEvent[];
}

export interface AttackTechniqueRef {
  id: string;
  name: string;
  tactic: string;
  evidence: string;
}

export interface FeatureContribution {
  feature: string;
  layer: "L0" | "L1" | "L2" | "L3";
  contribution: number;
  detail: string;
}

export interface L0Result {
  score: number; // 0..1
  firedRules: string[];
  latencyMs: number;
  validDecoyTouch: boolean;
  allowlistedDecoyProcess: boolean;
}

export interface L1Result {
  rawScore: number;
  calibratedProb: number;
  contributions: FeatureContribution[];
  latencyMs: number;
}

export interface L2Result {
  anomalyScore: number; // 0..1
  flaggedAnomaly: boolean;
  note: string;
  latencyMs: number;
}

export interface L3Result {
  executed: boolean;
  gatingReason: string;
  rawScore: number;
  calibratedProb: number;
  sequenceAttributions: FeatureContribution[];
  latencyMs: number;
}

export interface CascadeEvaluation {
  l0: L0Result;
  l1: L1Result;
  l2: L2Result;
  l3: L3Result;
  degradedToL0Only: boolean;
  degradationReason?: string;
  state: DecisionState;
  calibratedConfidence: number;
  independentSignals: string[];
  abstainReason?: string;
  attackTechniques: AttackTechniqueRef[];
  topContributions: FeatureContribution[];
}

export type RungNumber = 1 | 2 | 3 | 4 | 5 | 6 | 7;

export interface PolicyDecision {
  rung: RungNumber;
  actionName: string;
  reversible: "Yes" | "Mostly" | "Partly irreversible";
  dryRun: boolean;
  executed: boolean;
  requiresHumanApproval: boolean;
  blockedByCriticalGuard: boolean;
  rationale: string;
  rollbackProcedure: string;
}

export interface TenantPolicy {
  tenantId: string;
  dryRunDefault: boolean;
  autoIsolateCriticalServers: boolean;
  allowRung7AutoKill: boolean;
  redactProcessPaths: boolean;
  agentCpuBudgetPct: number;
  agentRamBudgetMb: number;
  decoyAllowlistProcesses: string[];
  modelVersion: string;
}

export interface IncidentRecord {
  id: string;
  tenantId: string;
  endpointId: string;
  hostname: string;
  assetCriticality: AssetCriticality;
  processName: string;
  createdAt: string;
  modelVersion: string;
  evaluation: CascadeEvaluation;
  policyDecision: PolicyDecision;
  status: "open" | "awaiting_approval" | "contained" | "rolled_back" | "dismissed";
  privacyRedactions: string[];
}

export interface AuditLogEntry {
  id: string;
  tenantId: string;
  timestamp: string;
  actor: string;
  actorRole: UserRole;
  eventType:
    | "auth_login"
    | "auth_mfa"
    | "auth_logout"
    | "telemetry_ingest"
    | "policy_update"
    | "decoy_allowlist_update"
    | "containment_action"
    | "action_rollback"
    | "tamper_alert"
    | "privacy_redaction";
  modelVersion: string;
  summary: string;
  incidentId?: string;
  signatureValid?: boolean;
}
