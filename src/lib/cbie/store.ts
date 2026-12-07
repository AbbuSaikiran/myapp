import { randomUUID } from "node:crypto";
import { DEFAULT_DECOY_ALLOWLIST } from "./decoys";
import { evaluateCascade } from "./fusion";
import { decidePolicyAction } from "./policy";
import { sanitizeTelemetryEnvelope } from "./privacy";
import { validateTelemetryEnvelope } from "./schema";
import {
  checkAndRecordTelemetryReplay,
  getInitialSignedArtifacts,
  type SignedModelArtifact,
  verifyModelArtifact,
  verifyTelemetrySignature,
} from "./security";
import type {
  AuditLogEntry,
  IncidentRecord,
  RawTelemetryEnvelope,
  TenantPolicy,
  UserRole,
} from "./types";

export type PlanTier = "pilot_free" | "sme_standard" | "msp_enterprise";

export interface TenantEntitlements {
  tenantId: string;
  planTier: PlanTier;
  maxEndpoints: number;
  retentionDays: number;
  ssoEnabled: boolean;
  smbFileServerProtection: boolean;
}

interface StoreState {
  policies: Map<string, TenantPolicy>;
  entitlements: Map<string, TenantEntitlements>;
  incidents: IncidentRecord[];
  auditLog: AuditLogEntry[];
  artifacts: SignedModelArtifact[];
}

const globalForCbie = globalThis as unknown as { __sybraiStore?: StoreState };

function createInitialStore(): StoreState {
  const policies = new Map<string, TenantPolicy>([
    [
      "tenant-sme-in-01",
      {
        tenantId: "tenant-sme-in-01",
        dryRunDefault: true,
        autoIsolateCriticalServers: false,
        allowRung7AutoKill: false,
        redactProcessPaths: true,
        agentCpuBudgetPct: 5,
        agentRamBudgetMb: 180,
        decoyAllowlistProcesses: [...DEFAULT_DECOY_ALLOWLIST],
        modelVersion: "cbie-pdr1.2-rc1",
      },
    ],
    [
      "tenant-msp-02",
      {
        tenantId: "tenant-msp-02",
        dryRunDefault: true,
        autoIsolateCriticalServers: false,
        allowRung7AutoKill: false,
        redactProcessPaths: true,
        agentCpuBudgetPct: 5,
        agentRamBudgetMb: 180,
        decoyAllowlistProcesses: [...DEFAULT_DECOY_ALLOWLIST],
        modelVersion: "cbie-pdr1.2-rc1",
      },
    ],
  ]);

  const entitlements = new Map<string, TenantEntitlements>([
    [
      "tenant-sme-in-01",
      {
        tenantId: "tenant-sme-in-01",
        planTier: "sme_standard",
        maxEndpoints: 100,
        retentionDays: 30,
        ssoEnabled: true,
        smbFileServerProtection: true,
      },
    ],
    [
      "tenant-msp-02",
      {
        tenantId: "tenant-msp-02",
        planTier: "msp_enterprise",
        maxEndpoints: 1000,
        retentionDays: 90,
        ssoEnabled: true,
        smbFileServerProtection: true,
      },
    ],
  ]);

  return {
    policies,
    entitlements,
    incidents: [],
    auditLog: [
      {
        id: "audit-init-1",
        tenantId: "tenant-sme-in-01",
        timestamp: "2026-12-08T00:00:00.000Z",
        actor: "system",
        actorRole: "admin",
        eventType: "policy_update",
        modelVersion: "cbie-pdr1.2-rc1",
        summary: "Tenant initialized in Dry-Run mode (PDR Section 9 default) with Critical Server Guard enabled.",
      },
      {
        id: "audit-init-2",
        tenantId: "tenant-msp-02",
        timestamp: "2026-12-08T00:00:00.000Z",
        actor: "system",
        actorRole: "admin",
        eventType: "policy_update",
        modelVersion: "cbie-pdr1.2-rc1",
        summary: "MSP tenant initialized with strict tenant isolation and Dry-Run mode.",
      },
    ],
    artifacts: getInitialSignedArtifacts(),
  };
}

function getStore(): StoreState {
  if (!globalForCbie.__sybraiStore) {
    globalForCbie.__sybraiStore = createInitialStore();
  }
  return globalForCbie.__sybraiStore;
}

export function getTenantPolicy(tenantId: string): TenantPolicy {
  const store = getStore();
  const existing = store.policies.get(tenantId);
  if (existing) return existing;

  const created: TenantPolicy = {
    tenantId,
    dryRunDefault: true,
    autoIsolateCriticalServers: false,
    allowRung7AutoKill: false,
    redactProcessPaths: true,
    agentCpuBudgetPct: 5,
    agentRamBudgetMb: 180,
    decoyAllowlistProcesses: [...DEFAULT_DECOY_ALLOWLIST],
    modelVersion: "cbie-pdr1.2-rc1",
  };
  store.policies.set(tenantId, created);
  return created;
}

export function updateTenantPolicy(
  tenantId: string,
  patch: Partial<Omit<TenantPolicy, "tenantId">>,
  actor: { email: string; role: UserRole },
): TenantPolicy {
  const store = getStore();
  const current = getTenantPolicy(tenantId);
  const updated: TenantPolicy = {
    ...current,
    ...patch,
    tenantId,
  };
  store.policies.set(tenantId, updated);

  appendAudit({
    tenantId,
    actor: actor.email,
    actorRole: actor.role,
    eventType: "policy_update",
    modelVersion: updated.modelVersion,
    summary: `Updated policy: dryRun=${updated.dryRunDefault}, autoIsolateCritical=${updated.autoIsolateCriticalServers}, allowRung7=${updated.allowRung7AutoKill}, redactPaths=${updated.redactProcessPaths}`,
  });

  return updated;
}

export function getTenantEntitlements(tenantId: string): TenantEntitlements {
  const store = getStore();
  const existing = store.entitlements.get(tenantId);
  if (existing) return existing;

  const created: TenantEntitlements = {
    tenantId,
    planTier: "pilot_free",
    maxEndpoints: 10,
    retentionDays: 14,
    ssoEnabled: false,
    smbFileServerProtection: false,
  };
  store.entitlements.set(tenantId, created);
  return created;
}

export function updateTenantPlan(
  tenantId: string,
  planTier: PlanTier,
  actor: { email: string; role: UserRole },
): TenantEntitlements {
  const store = getStore();
  const presets: Record<PlanTier, Omit<TenantEntitlements, "tenantId">> = {
    pilot_free: {
      planTier: "pilot_free",
      maxEndpoints: 10,
      retentionDays: 14,
      ssoEnabled: false,
      smbFileServerProtection: false,
    },
    sme_standard: {
      planTier: "sme_standard",
      maxEndpoints: 100,
      retentionDays: 30,
      ssoEnabled: true,
      smbFileServerProtection: true,
    },
    msp_enterprise: {
      planTier: "msp_enterprise",
      maxEndpoints: 1000,
      retentionDays: 90,
      ssoEnabled: true,
      smbFileServerProtection: true,
    },
  };
  const next: TenantEntitlements = { tenantId, ...presets[planTier] };
  store.entitlements.set(tenantId, next);

  appendAudit({
    tenantId,
    actor: actor.email,
    actorRole: actor.role,
    eventType: "policy_update",
    modelVersion: getTenantPolicy(tenantId).modelVersion,
    summary: `Updated plan entitlement tier to ${planTier} (${next.maxEndpoints} endpoints, ${next.retentionDays}d retention).`,
  });
  return next;
}

export function appendAudit(entry: Omit<AuditLogEntry, "id" | "timestamp">): AuditLogEntry {
  const store = getStore();
  const full: AuditLogEntry = {
    id: `aud-${randomUUID().slice(0, 8)}`,
    timestamp: new Date().toISOString(),
    ...entry,
  };
  store.auditLog.unshift(full);
  if (store.auditLog.length > 250) {
    store.auditLog.length = 250;
  }
  return full;
}

export function listTenantAuditLog(tenantId: string): AuditLogEntry[] {
  return getStore().auditLog.filter((item) => item.tenantId === tenantId);
}

export function listTenantIncidents(tenantId: string): IncidentRecord[] {
  return getStore().incidents.filter((item) => item.tenantId === tenantId);
}

export function getArtifactsWithVerification(): Array<
  SignedModelArtifact & { signatureValid: boolean }
> {
  return getStore().artifacts.map((artifact) => ({
    ...artifact,
    signatureValid: verifyModelArtifact(artifact),
  }));
}

export function rollbackActiveArtifact(
  tenantId: string,
  targetVersion: string,
  actor: { email: string; role: UserRole },
): { ok: boolean; error?: string; activeVersion?: string } {
  const store = getStore();
  const target = store.artifacts.find((a) => a.version === targetVersion);
  if (!target) return { ok: false, error: "Artifact version not found." };
  if (!verifyModelArtifact(target)) {
    return { ok: false, error: "Target artifact signature verification failed." };
  }

  for (const art of store.artifacts) {
    art.status = art.version === targetVersion ? "active" : "rollback_candidate";
  }

  const policy = getTenantPolicy(tenantId);
  policy.modelVersion = targetVersion;

  appendAudit({
    tenantId,
    actor: actor.email,
    actorRole: actor.role,
    eventType: "policy_update",
    modelVersion: targetVersion,
    summary: `Rolled back signed CBIE model registry to verified version ${targetVersion}.`,
  });

  return { ok: true, activeVersion: targetVersion };
}

export function ingestAndEvaluateTelemetry(
  rawInput: unknown,
  actor: { email: string; role: UserRole },
  options: { requireSignedEnvelope?: boolean; enforceReplayProtection?: boolean } = {},
): {
  ok: boolean;
  statusCode?: number;
  error?: string;
  validationErrors?: string[];
  incident?: IncidentRecord;
} {
  const schemaCheck = validateTelemetryEnvelope(rawInput);
  if (!schemaCheck.valid) {
    return {
      ok: false,
      statusCode: 400,
      error: "Telemetry envelope failed JSON Schema v1.0.0 validation.",
      validationErrors: schemaCheck.errors,
    };
  }

  const raw = rawInput as RawTelemetryEnvelope;
  const store = getStore();
  const policy = getTenantPolicy(raw.tenantId);

  const signatureValid = raw.signature
    ? verifyTelemetrySignature(
        {
          schemaVersion: raw.schemaVersion,
          tenantId: raw.tenantId,
          endpointId: raw.endpointId,
          timestamp: raw.timestamp,
          nonce: raw.nonce,
        },
        raw.signature,
      )
    : false;

  if (options.requireSignedEnvelope && !signatureValid) {
    return {
      ok: false,
      statusCode: 401,
      error: "Telemetry envelope per-tenant HMAC signature missing or invalid.",
    };
  }

  if (options.enforceReplayProtection !== false) {
    const replay = checkAndRecordTelemetryReplay(
      raw.tenantId,
      raw.endpointId,
      raw.timestamp,
      raw.nonce,
    );
    if (!replay.ok) {
      return {
        ok: false,
        statusCode: 409,
        error: replay.error,
      };
    }
  }

  const sanitized = sanitizeTelemetryEnvelope(raw, policy);
  if (sanitized.privacyRedactionsApplied.length > 0) {
    appendAudit({
      tenantId: sanitized.tenantId,
      actor: actor.email,
      actorRole: actor.role,
      eventType: "privacy_redaction",
      modelVersion: policy.modelVersion,
      summary: `Section 15 minimization applied on ${sanitized.hostname}: ${sanitized.privacyRedactionsApplied.join(", ")}`,
    });
  }

  if (sanitized.tamperSignal || sanitized.heartbeatMissedCount >= 3) {
    appendAudit({
      tenantId: sanitized.tenantId,
      actor: actor.email,
      actorRole: actor.role,
      eventType: "tamper_alert",
      modelVersion: policy.modelVersion,
      summary: `Agent tamper/heartbeat alert on ${sanitized.hostname} (missed=${sanitized.heartbeatMissedCount}, tamper=${sanitized.tamperSignal})`,
    });
  }

  const evaluation = evaluateCascade(sanitized, policy);
  const policyDecision = decidePolicyAction(
    evaluation,
    sanitized.assetCriticality,
    policy,
  );

  let status: IncidentRecord["status"] = "open";
  if (policyDecision.requiresHumanApproval) {
    status = "awaiting_approval";
  } else if (policyDecision.executed) {
    status = "contained";
  }

  const incident: IncidentRecord = {
    id: `inc-${randomUUID().slice(0, 8)}`,
    tenantId: sanitized.tenantId,
    endpointId: sanitized.endpointId,
    hostname: sanitized.hostname,
    assetCriticality: sanitized.assetCriticality,
    processName: sanitized.process.processName,
    createdAt: new Date().toISOString(),
    modelVersion: policy.modelVersion,
    evaluation,
    policyDecision,
    status,
    privacyRedactions: sanitized.privacyRedactionsApplied,
  };

  store.incidents.unshift(incident);
  if (store.incidents.length > 100) {
    store.incidents.length = 100;
  }

  appendAudit({
    tenantId: sanitized.tenantId,
    actor: actor.email,
    actorRole: actor.role,
    eventType: "telemetry_ingest",
    modelVersion: policy.modelVersion,
    incidentId: incident.id,
    signatureValid,
    summary: `${sanitized.hostname} (${sanitized.process.processName}) -> ${evaluation.state} (conf=${evaluation.calibratedConfidence}, Rung ${policyDecision.rung}${policyDecision.dryRun ? " DRY-RUN" : ""})`,
  });

  return { ok: true, incident };
}

export function applyIncidentAction(
  tenantId: string,
  incidentId: string,
  action: "approve_rung7" | "rollback" | "dismiss",
  actor: { email: string; role: UserRole },
): { ok: boolean; error?: string; incident?: IncidentRecord } {
  const store = getStore();
  const incident = store.incidents.find(
    (item) => item.id === incidentId && item.tenantId === tenantId,
  );
  if (!incident) {
    return { ok: false, error: "Incident not found in active tenant." };
  }

  if (action === "approve_rung7") {
    incident.policyDecision = {
      ...incident.policyDecision,
      rung: 7,
      actionName: "Kill process and quarantine executable",
      reversible: "Partly irreversible",
      dryRun: false,
      executed: true,
      requiresHumanApproval: false,
      rationale: `Admin (${actor.email}) MFA-approved Rung 7 escalation.`,
      rollbackProcedure: "Restore file from encrypted quarantine vault and allowlist hash.",
    };
    incident.status = "contained";
    appendAudit({
      tenantId,
      actor: actor.email,
      actorRole: actor.role,
      eventType: "containment_action",
      modelVersion: incident.modelVersion,
      incidentId: incident.id,
      summary: `Approved & executed Rung 7 containment on ${incident.hostname} (${incident.processName}).`,
    });
  } else if (action === "rollback") {
    incident.policyDecision = {
      ...incident.policyDecision,
      executed: false,
      requiresHumanApproval: false,
    };
    incident.status = "rolled_back";
    appendAudit({
      tenantId,
      actor: actor.email,
      actorRole: actor.role,
      eventType: "action_rollback",
      modelVersion: incident.modelVersion,
      incidentId: incident.id,
      summary: `Executed rollback procedure for ${incident.hostname}: ${incident.policyDecision.rollbackProcedure}`,
    });
  } else {
    incident.status = "dismissed";
    appendAudit({
      tenantId,
      actor: actor.email,
      actorRole: actor.role,
      eventType: "containment_action",
      modelVersion: incident.modelVersion,
      incidentId: incident.id,
      summary: `Dismissed incident on ${incident.hostname} (${incident.processName}) as benign/resolved.`,
    });
  }

  return { ok: true, incident };
}
