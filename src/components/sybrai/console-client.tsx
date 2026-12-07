"use client";

import { useState } from "react";
import {
  Activity,
  AlertTriangle,
  BarChart3,
  CheckCircle2,
  EyeOff,
  FileCheck2,
  Lock,
  Play,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import type { SybraiSession } from "@/lib/auth/core";
import type { SybraiBenchReport } from "@/lib/cbie/bench";
import type { TelemetryScenario } from "@/lib/cbie/scenarios";
import type { SignedModelArtifact } from "@/lib/cbie/security";
import type { TenantEntitlements } from "@/lib/cbie/store";
import type {
  AuditLogEntry,
  DecisionState,
  IncidentRecord,
  TenantPolicy,
} from "@/lib/cbie/types";

type TabId = "lab" | "incidents" | "bench" | "security";

interface ConsoleProps {
  initialSession: SybraiSession;
  initialPolicy: TenantPolicy;
  initialEntitlements: TenantEntitlements;
  initialIncidents: IncidentRecord[];
  initialAuditLog: AuditLogEntry[];
  initialArtifacts: Array<SignedModelArtifact & { signatureValid: boolean }>;
  scenarios: TelemetryScenario[];
}

function decisionBadgeVariant(
  state: DecisionState,
): "success" | "secondary" | "warning" | "destructive" | "outline" {
  switch (state) {
    case "Benign":
      return "success";
    case "Observe":
      return "secondary";
    case "Suspicious":
      return "warning";
    case "High-Confidence Malicious":
      return "destructive";
    case "Abstain / Escalate":
      return "outline";
  }
}

export function ConsoleClient({
  initialSession,
  initialPolicy,
  initialEntitlements,
  initialIncidents,
  initialAuditLog,
  initialArtifacts,
  scenarios,
}: ConsoleProps) {
  const [tab, setTab] = useState<TabId>("lab");
  const [session, setSession] = useState(initialSession);
  const [policy, setPolicy] = useState(initialPolicy);
  const [incidents, setIncidents] = useState(initialIncidents);
  const [auditLog, setAuditLog] = useState(initialAuditLog);
  const [artifacts, setArtifacts] = useState(initialArtifacts);
  const [selectedScenarioId, setSelectedScenarioId] = useState(scenarios[0]?.id ?? "");
  const [latestIncident, setLatestIncident] = useState<IncidentRecord | null>(
    initialIncidents[0] ?? null,
  );
  const [benchReport, setBenchReport] = useState<SybraiBenchReport | null>(null);
  const [mfaCode, setMfaCode] = useState("123456");
  const [newAllowlistEntry, setNewAllowlistEntry] = useState("");
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  async function refreshSessionState() {
    const res = await fetch("/api/auth/session");
    if (!res.ok) return;
    const data = (await res.json()) as {
      session?: SybraiSession;
      policy?: TenantPolicy;
      incidents?: IncidentRecord[];
      auditLog?: AuditLogEntry[];
      artifacts?: Array<SignedModelArtifact & { signatureValid: boolean }>;
    };
    if (data.session) setSession(data.session);
    if (data.policy) setPolicy(data.policy);
    if (data.incidents) setIncidents(data.incidents);
    if (data.auditLog) setAuditLog(data.auditLog);
    if (data.artifacts) setArtifacts(data.artifacts);
  }

  async function handleVerifyMfa() {
    setBusy(true);
    setErrorMsg(null);
    setFeedback(null);
    try {
      const res = await fetch("/api/auth/mfa", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code: mfaCode }),
      });
      const data = (await res.json()) as { session?: SybraiSession; error?: string };
      if (!res.ok) {
        setErrorMsg(data.error ?? "MFA verification failed.");
      } else if (data.session) {
        setSession(data.session);
        setFeedback("MFA verified. Containment actions and policy updates are unlocked.");
        await refreshSessionState();
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleRunScenario() {
    if (!selectedScenarioId) return;
    setBusy(true);
    setErrorMsg(null);
    setFeedback(null);
    try {
      const res = await fetch("/api/ingest", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          scenarioId: selectedScenarioId,
          requireSignedEnvelope: true,
        }),
      });
      const data = (await res.json()) as { incident?: IncidentRecord; error?: string };
      if (!res.ok) {
        setErrorMsg(data.error ?? "Telemetry ingest failed.");
      } else if (data.incident) {
        setLatestIncident(data.incident);
        setFeedback(
          `Ingested ${data.incident.hostname} (${data.incident.processName}) → ${data.incident.evaluation.state} (Rung ${data.incident.policyDecision.rung}${data.incident.policyDecision.dryRun ? " DRY-RUN" : ""})`,
        );
        await refreshSessionState();
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleIncidentAction(
    id: string,
    action: "approve_rung7" | "rollback" | "dismiss",
  ) {
    setBusy(true);
    setErrorMsg(null);
    setFeedback(null);
    try {
      const res = await fetch(`/api/incidents/${id}/action`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action }),
      });
      const data = (await res.json()) as { incident?: IncidentRecord; error?: string };
      if (!res.ok) {
        setErrorMsg(data.error ?? "Action blocked.");
      } else if (data.incident) {
        setFeedback(`Applied "${action}" to incident ${data.incident.id}.`);
        if (latestIncident?.id === data.incident.id) {
          setLatestIncident(data.incident);
        }
        await refreshSessionState();
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleRunBench() {
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = await fetch("/api/bench");
      const data = (await res.json()) as { report?: SybraiBenchReport; error?: string };
      if (!res.ok) {
        setErrorMsg(data.error ?? "Benchmark failed.");
      } else if (data.report) {
        setBenchReport(data.report);
      }
    } finally {
      setBusy(false);
    }
  }

  async function handlePolicyPatch(patch: Record<string, unknown>) {
    setBusy(true);
    setErrorMsg(null);
    setFeedback(null);
    try {
      const res = await fetch("/api/policy", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(patch),
      });
      const data = (await res.json()) as {
        policy?: TenantPolicy;
        artifacts?: Array<SignedModelArtifact & { signatureValid: boolean }>;
        error?: string;
      };
      if (!res.ok) {
        setErrorMsg(data.error ?? "Policy update denied.");
      } else {
        if (data.policy) setPolicy(data.policy);
        if (data.artifacts) setArtifacts(data.artifacts);
        setFeedback("Tenant policy updated and recorded in audit log.");
        await refreshSessionState();
      }
    } finally {
      setBusy(false);
    }
  }

  const selectedScenario = scenarios.find((s) => s.id === selectedScenarioId);

  return (
    <div className="mx-auto flex w-full max-w-7xl flex-1 flex-col gap-6 px-6 py-8">
      {/* Top Status & Tenant Summary */}
      <div className="flex flex-col gap-4 rounded-xl border border-border bg-card p-6 lg:flex-row lg:items-center lg:justify-between">
        <div className="space-y-1.5">
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="text-2xl font-semibold tracking-tight">
              CyberBehavior Intelligence Engine (CBIE)
            </h1>
            <Badge variant="success">IMPLEMENTED: Core Cascade &amp; Policy</Badge>
            <Badge variant="outline">PROPOSED: Phase 3 Minifilter</Badge>
          </div>
          <p className="text-sm text-muted-foreground">
            Tenant: <span className="font-medium text-foreground">{session.tenantName}</span> (
            <code className="font-mono text-xs">{session.tenantId}</code>) · Plan:{" "}
            <span className="font-medium text-foreground">{initialEntitlements.planTier}</span> (
            {initialEntitlements.maxEndpoints} endpoints, {initialEntitlements.retentionDays}d retention)
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Badge variant={policy.dryRunDefault ? "warning" : "destructive"}>
            {policy.dryRunDefault ? "Dry-Run Mode (Default Safe)" : "Active Enforcement"}
          </Badge>
          <Badge variant={policy.redactProcessPaths ? "success" : "outline"}>
            {policy.redactProcessPaths ? "DPDP Path Redaction ON" : "Path Redaction OFF"}
          </Badge>
          <Badge variant="secondary">Model {policy.modelVersion}</Badge>
        </div>
      </div>

      {/* MFA Step-Up Prompt if not verified */}
      {!session.mfaVerified && (
        <div className="flex flex-col gap-3 rounded-xl border border-amber-500/40 bg-amber-500/5 p-4 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-start gap-3">
            <Lock className="mt-0.5 size-5 shrink-0 text-amber-600 dark:text-amber-400" />
            <div className="space-y-0.5 text-sm">
              <p className="font-medium">MFA verification required for containment &amp; policy controls</p>
              <p className="text-muted-foreground">
                PDR Section 14 requires MFA step-up before executing Rung 7 actions, rollbacks, or policy changes. Demo TOTP: <code className="font-mono font-semibold">123456</code>.
              </p>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <Input
              value={mfaCode}
              onChange={(e) => setMfaCode(e.target.value)}
              className="w-28 font-mono"
              aria-label="MFA TOTP code"
            />
            <Button size="sm" onClick={handleVerifyMfa} disabled={busy}>
              Verify MFA
            </Button>
          </div>
        </div>
      )}

      {errorMsg && (
        <div className="flex items-center gap-2 rounded-lg border border-destructive/40 bg-destructive/10 px-4 py-3 text-sm text-destructive">
          <AlertTriangle className="size-4 shrink-0" />
          <span>{errorMsg}</span>
        </div>
      )}

      {feedback && (
        <div className="flex items-center gap-2 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-4 py-3 text-sm text-emerald-700 dark:text-emerald-400">
          <CheckCircle2 className="size-4 shrink-0" />
          <span>{feedback}</span>
        </div>
      )}

      {/* Navigation Tabs */}
      <div className="flex flex-wrap gap-2 border-b border-border pb-3">
        <Button
          variant={tab === "lab" ? "default" : "ghost"}
          size="sm"
          onClick={() => setTab("lab")}
        >
          <Terminal className="size-4" />
          Detection Cascade Lab
        </Button>
        <Button
          variant={tab === "incidents" ? "default" : "ghost"}
          size="sm"
          onClick={() => setTab("incidents")}
        >
          <ShieldAlert className="size-4" />
          Incidents &amp; Rollback ({incidents.length})
        </Button>
        <Button
          variant={tab === "bench" ? "default" : "ghost"}
          size="sm"
          onClick={() => {
            setTab("bench");
            if (!benchReport) void handleRunBench();
          }}
        >
          <BarChart3 className="size-4" />
          SYBRAI-Bench
        </Button>
        <Button
          variant={tab === "security" ? "default" : "ghost"}
          size="sm"
          onClick={() => setTab("security")}
        >
          <ShieldCheck className="size-4" />
          Policy, Decoys &amp; Security
        </Button>
      </div>

      {/* TAB 1: DETECTION LAB */}
      {tab === "lab" && (
        <div className="grid gap-6 lg:grid-cols-12">
          <Card className="lg:col-span-5">
            <CardHeader>
              <CardTitle>Telemetry Simulator (Signed Envelope)</CardTitle>
              <CardDescription>
                Select a PDR scenario to run through Section 15 data minimization, the L0–L3 cascade, fusion + Abstain, and the 7-rung reversibility ladder.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="space-y-2">
                {scenarios.map((sc) => {
                  const active = sc.id === selectedScenarioId;
                  return (
                    <button
                      key={sc.id}
                      type="button"
                      onClick={() => setSelectedScenarioId(sc.id)}
                      className={`w-full rounded-lg border p-3 text-left transition-colors ${
                        active
                          ? "border-primary bg-muted/60"
                          : "border-border hover:bg-muted/30"
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-sm font-medium">{sc.label}</span>
                        <Badge
                          variant={
                            sc.category === "attack"
                              ? "destructive"
                              : sc.category === "benign"
                                ? "success"
                                : "warning"
                          }
                        >
                          {sc.category}
                        </Badge>
                      </div>
                      <p className="mt-1 text-xs text-muted-foreground">{sc.description}</p>
                    </button>
                  );
                })}
              </div>

              {selectedScenario && (
                <div className="rounded-lg border border-border bg-muted/40 p-3 text-xs space-y-1">
                  <div className="font-medium text-foreground">
                    Endpoint: {selectedScenario.envelope.hostname} ({selectedScenario.envelope.assetCriticality})
                  </div>
                  <div className="text-muted-foreground">
                    Process: <code className="font-mono">{selectedScenario.envelope.process.processName}</code> ·
                    Signed: {String(selectedScenario.envelope.process.signed)} ·
                    CPU {selectedScenario.envelope.agentCpuPct}% / RAM {selectedScenario.envelope.agentRamMb}MB
                  </div>
                </div>
              )}

              <Button className="w-full" onClick={handleRunScenario} disabled={busy}>
                <Play className="size-4" />
                Run Signed Telemetry Ingest
              </Button>
            </CardContent>
          </Card>

          <Card className="lg:col-span-7">
            <CardHeader>
              <CardTitle>Cascade &amp; Reversibility Decision</CardTitle>
              <CardDescription>
                Cost-gated evaluation with SHAP/feature attribution, ATT&amp;CK mapping, and Section 15 minimization audit.
              </CardDescription>
            </CardHeader>
            <CardContent>
              {!latestIncident ? (
                <div className="flex flex-col items-center justify-center rounded-lg border border-dashed border-border py-16 text-center text-sm text-muted-foreground">
                  <Activity className="mb-2 size-6 opacity-50" />
                  Select a scenario on the left and click &ldquo;Run Signed Telemetry Ingest&rdquo;.
                </div>
              ) : (
                <div className="space-y-5">
                  <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border bg-muted/30 p-4">
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge variant={decisionBadgeVariant(latestIncident.evaluation.state)}>
                          {latestIncident.evaluation.state}
                        </Badge>
                        <span className="text-sm font-medium">
                          Calibrated Confidence:{" "}
                          {(latestIncident.evaluation.calibratedConfidence * 100).toFixed(1)}%
                        </span>
                      </div>
                      <p className="text-xs text-muted-foreground">
                        {latestIncident.hostname} ·{" "}
                        <code className="font-mono">{latestIncident.processName}</code> · Signals:{" "}
                        {latestIncident.evaluation.independentSignals.length > 0
                          ? latestIncident.evaluation.independentSignals.join(", ")
                          : "None"}
                      </p>
                    </div>
                    <Badge variant={latestIncident.policyDecision.dryRun ? "warning" : "default"}>
                      Rung {latestIncident.policyDecision.rung}: {latestIncident.policyDecision.actionName}
                      {latestIncident.policyDecision.dryRun ? " (DRY-RUN)" : ""}
                    </Badge>
                  </div>

                  {latestIncident.evaluation.degradedToL0Only && (
                    <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-800 dark:text-amber-300">
                      <strong>Watchdog Degradation (Section 13):</strong>{" "}
                      {latestIncident.evaluation.degradationReason}
                    </div>
                  )}

                  {latestIncident.evaluation.abstainReason && (
                    <div className="rounded-lg border border-border bg-muted/40 p-3 text-xs">
                      <strong>Abstain Rationale (Section 7):</strong>{" "}
                      {latestIncident.evaluation.abstainReason}
                    </div>
                  )}

                  {/* 4 Detection Layers */}
                  <div className="grid gap-3 sm:grid-cols-2">
                    <div className="rounded-lg border border-border p-3 text-xs space-y-1">
                      <div className="flex items-center justify-between font-medium">
                        <span>L0 Rule Baseline</span>
                        <span>{(latestIncident.evaluation.l0.score * 100).toFixed(0)}% · {latestIncident.evaluation.l0.latencyMs}ms</span>
                      </div>
                      <p className="text-muted-foreground">
                        Rules:{" "}
                        {latestIncident.evaluation.l0.firedRules.length > 0
                          ? latestIncident.evaluation.l0.firedRules.join(", ")
                          : "None"}
                      </p>
                      {latestIncident.evaluation.l0.allowlistedDecoyProcess && (
                        <p className="text-emerald-600 dark:text-emerald-400">
                          Decoy touch suppressed by tenant allowlist.
                        </p>
                      )}
                    </div>

                    <div className="rounded-lg border border-border p-3 text-xs space-y-1">
                      <div className="flex items-center justify-between font-medium">
                        <span>L1 Static Triage (Calibrated)</span>
                        <span>{(latestIncident.evaluation.l1.calibratedProb * 100).toFixed(1)}%</span>
                      </div>
                      <p className="text-muted-foreground">
                        Raw: {(latestIncident.evaluation.l1.rawScore * 100).toFixed(1)}% · Platt-calibrated
                      </p>
                    </div>

                    <div className="rounded-lg border border-border p-3 text-xs space-y-1">
                      <div className="flex items-center justify-between font-medium">
                        <span>L2 Anomaly Detector</span>
                        <span>{(latestIncident.evaluation.l2.anomalyScore * 100).toFixed(0)}%</span>
                      </div>
                      <p className="text-muted-foreground">
                        {latestIncident.evaluation.l2.flaggedAnomaly
                          ? "Flagged anomaly (Observe only; cannot contain alone)."
                          : "Within org baseline."}
                      </p>
                    </div>

                    <div className="rounded-lg border border-border p-3 text-xs space-y-1">
                      <div className="flex items-center justify-between font-medium">
                        <span>L3 Sequence Model (Gated)</span>
                        <span>
                          {latestIncident.evaluation.l3.executed
                            ? `${(latestIncident.evaluation.l3.calibratedProb * 100).toFixed(1)}%`
                            : "Skipped"}
                        </span>
                      </div>
                      <p className="text-muted-foreground">
                        {latestIncident.evaluation.l3.gatingReason}
                      </p>
                    </div>
                  </div>

                  {/* Policy & Rollback */}
                  <div className="rounded-lg border border-border p-3 text-xs space-y-1.5">
                    <div className="flex flex-wrap items-center justify-between gap-2 font-medium">
                      <span>Reversibility Ladder Decision</span>
                      <span>
                        Reversible: {latestIncident.policyDecision.reversible}
                        {latestIncident.policyDecision.blockedByCriticalGuard
                          ? " · Critical Server Guard Active"
                          : ""}
                      </span>
                    </div>
                    <p className="text-muted-foreground">{latestIncident.policyDecision.rationale}</p>
                    <p className="text-muted-foreground">
                      <strong>Rollback:</strong> {latestIncident.policyDecision.rollbackProcedure}
                    </p>
                  </div>

                  {/* Explainability & Privacy */}
                  <div className="grid gap-3 sm:grid-cols-2">
                    <div className="rounded-lg border border-border p-3 text-xs space-y-1.5">
                      <div className="font-medium">MITRE ATT&amp;CK Evidence Chain</div>
                      {latestIncident.evaluation.attackTechniques.length === 0 ? (
                        <p className="text-muted-foreground">No ATT&amp;CK techniques mapped.</p>
                      ) : (
                        <ul className="space-y-1">
                          {latestIncident.evaluation.attackTechniques.map((t) => (
                            <li key={t.id} className="text-muted-foreground">
                              <code className="font-mono font-semibold text-foreground">{t.id}</code>{" "}
                              {t.name} — {t.evidence}
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>

                    <div className="rounded-lg border border-border p-3 text-xs space-y-1.5">
                      <div className="flex items-center gap-1.5 font-medium">
                        <EyeOff className="size-3.5" />
                        Section 15 Privacy Minimization
                      </div>
                      {latestIncident.privacyRedactions.length === 0 ? (
                        <p className="text-muted-foreground">
                          Envelope already minimized before ingest.
                        </p>
                      ) : (
                        <ul className="space-y-1 text-muted-foreground">
                          {latestIncident.privacyRedactions.map((r) => (
                            <li key={r}>• {r}</li>
                          ))}
                        </ul>
                      )}
                    </div>
                  </div>
                </div>
              )}
            </CardContent>
          </Card>
        </div>
      )}

      {/* TAB 2: INCIDENTS & ROLLBACK */}
      {tab === "incidents" && (
        <Card>
          <CardHeader>
            <CardTitle>Tenant Incident Queue &amp; Reversible Containment</CardTitle>
            <CardDescription>
              Scoped strictly to {session.tenantId}. Approval of Rung 7 actions and rollbacks require MFA verification.
            </CardDescription>
          </CardHeader>
          <CardContent>
            {incidents.length === 0 ? (
              <p className="py-8 text-center text-sm text-muted-foreground">
                No incidents ingested yet for this tenant. Run a scenario in the Detection Cascade Lab.
              </p>
            ) : (
              <div className="space-y-3">
                {incidents.map((inc) => (
                  <div
                    key={inc.id}
                    className="flex flex-col gap-3 rounded-lg border border-border p-4 lg:flex-row lg:items-center lg:justify-between"
                  >
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge variant={decisionBadgeVariant(inc.evaluation.state)}>
                          {inc.evaluation.state}
                        </Badge>
                        <Badge variant="outline">
                          Rung {inc.policyDecision.rung} · {inc.policyDecision.reversible}
                        </Badge>
                        <Badge variant="secondary">{inc.status}</Badge>
                        <span className="font-mono text-xs text-muted-foreground">{inc.id}</span>
                      </div>
                      <p className="text-sm font-medium">
                        {inc.hostname} ({inc.assetCriticality}) —{" "}
                        <code className="font-mono">{inc.processName}</code>
                      </p>
                      <p className="text-xs text-muted-foreground">{inc.policyDecision.rationale}</p>
                    </div>

                    <div className="flex flex-wrap gap-2">
                      {inc.status === "awaiting_approval" && (
                        <Button
                          size="sm"
                          variant="destructive"
                          disabled={busy}
                          onClick={() => handleIncidentAction(inc.id, "approve_rung7")}
                        >
                          Approve Rung 7 Kill
                        </Button>
                      )}
                      {inc.status !== "rolled_back" && inc.status !== "dismissed" && (
                        <Button
                          size="sm"
                          variant="outline"
                          disabled={busy}
                          onClick={() => handleIncidentAction(inc.id, "rollback")}
                        >
                          <RotateCcw className="size-3.5" />
                          Rollback
                        </Button>
                      )}
                      {inc.status !== "dismissed" && (
                        <Button
                          size="sm"
                          variant="ghost"
                          disabled={busy}
                          onClick={() => handleIncidentAction(inc.id, "dismiss")}
                        >
                          Dismiss
                        </Button>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      )}

      {/* TAB 3: SYBRAI-BENCH */}
      {tab === "bench" && (
        <Card>
          <CardHeader className="flex flex-row items-center justify-between">
            <div>
              <CardTitle>SYBRAI-Bench (Section 12 Evaluation Protocol)</CardTitle>
              <CardDescription>
                Chronological + ransomware family holdout + benign software holdout comparing CBIE Cascade against L0 Rule Baseline.
              </CardDescription>
            </div>
            <Button size="sm" onClick={handleRunBench} disabled={busy}>
              Re-run Benchmark
            </Button>
          </CardHeader>
          <CardContent className="space-y-6">
            {!benchReport ? (
              <p className="py-8 text-center text-sm text-muted-foreground">Running SYBRAI-Bench...</p>
            ) : (
              <>
                <div className="flex flex-wrap items-center gap-2">
                  <Badge variant={benchReport.cbieBeatsBaseline ? "success" : "destructive"}>
                    {benchReport.cbieBeatsBaseline
                      ? "TESTED (Synthetic): CBIE Cascade beats L0 Baseline"
                      : "Gate Failed: CBIE did not beat L0 Baseline"}
                  </Badge>
                  <Badge variant="outline">
                    Test samples: {benchReport.splitSummary.testSamples}
                  </Badge>
                </div>

                <div className="overflow-x-auto">
                  <table className="w-full text-left text-sm">
                    <thead>
                      <tr className="border-b border-border text-xs text-muted-foreground">
                        <th className="py-2 pr-4">Model</th>
                        <th className="py-2 pr-4">Precision</th>
                        <th className="py-2 pr-4">Recall</th>
                        <th className="py-2 pr-4">F1</th>
                        <th className="py-2 pr-4">ROC-AUC</th>
                        <th className="py-2 pr-4">PR-AUC</th>
                        <th className="py-2 pr-4">False Alerts / Endpoint-Day</th>
                        <th className="py-2 pr-4">Files Lost (Mean)</th>
                        <th className="py-2">Abstained</th>
                      </tr>
                    </thead>
                    <tbody>
                      {[benchReport.l0Baseline, benchReport.cbieCascade].map((row) => (
                        <tr key={row.modelName} className="border-b border-border/60">
                          <td className="py-3 pr-4 font-medium">{row.modelName}</td>
                          <td className="py-3 pr-4 font-mono">{row.precision}</td>
                          <td className="py-3 pr-4 font-mono">{row.recall}</td>
                          <td className="py-3 pr-4 font-mono">{row.f1}</td>
                          <td className="py-3 pr-4 font-mono">{row.rocAuc}</td>
                          <td className="py-3 pr-4 font-mono">{row.prAuc}</td>
                          <td className="py-3 pr-4 font-mono">{row.falseAlertsPerEndpointDay}</td>
                          <td className="py-3 pr-4 font-mono">{row.meanFilesLostBeforeDetection}</td>
                          <td className="py-3 font-mono">{row.abstainedCount}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                <div className="rounded-lg border border-border bg-muted/30 p-4 text-xs space-y-2">
                  <div className="font-semibold">Honest Weakness &amp; Holdout Reporting (Section 12)</div>
                  <p className="text-muted-foreground">
                    <strong>Held-out ransomware families:</strong>{" "}
                    {benchReport.splitSummary.heldOutRansomwareFamilies.join(", ")}
                  </p>
                  <p className="text-muted-foreground">
                    <strong>Held-out benign apps:</strong>{" "}
                    {benchReport.splitSummary.heldOutBenignApps.join(", ")}
                  </p>
                  <ul className="space-y-1 text-muted-foreground">
                    {benchReport.knownWeaknesses.map((w) => (
                      <li key={w}>• {w}</li>
                    ))}
                  </ul>
                </div>
              </>
            )}
          </CardContent>
        </Card>
      )}

      {/* TAB 4: POLICY, DECOYS & SECURITY */}
      {tab === "security" && (
        <div className="grid gap-6 lg:grid-cols-2">
          <Card>
            <CardHeader>
              <CardTitle>Reversibility &amp; Privacy Policy (Admin + MFA)</CardTitle>
              <CardDescription>
                Changes are tenant-isolated and logged with operator identity.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4 text-sm">
              <div className="flex items-center justify-between gap-4 rounded-lg border border-border p-3">
                <div>
                  <p className="font-medium">Dry-Run Mode Default (Section 9)</p>
                  <p className="text-xs text-muted-foreground">
                    Log intended rung without executing containment on endpoints.
                  </p>
                </div>
                <Button
                  size="sm"
                  variant={policy.dryRunDefault ? "default" : "outline"}
                  disabled={busy}
                  onClick={() => handlePolicyPatch({ dryRunDefault: !policy.dryRunDefault })}
                >
                  {policy.dryRunDefault ? "Enabled" : "Disabled"}
                </Button>
              </div>

              <div className="flex items-center justify-between gap-4 rounded-lg border border-border p-3">
                <div>
                  <p className="font-medium">Auto-Isolate Critical Servers (DC / DB)</p>
                  <p className="text-xs text-muted-foreground">
                    Keep disabled to protect Domain Controllers &amp; DBs at Rung 5 max.
                  </p>
                </div>
                <Button
                  size="sm"
                  variant={policy.autoIsolateCriticalServers ? "destructive" : "outline"}
                  disabled={busy}
                  onClick={() =>
                    handlePolicyPatch({
                      autoIsolateCriticalServers: !policy.autoIsolateCriticalServers,
                    })
                  }
                >
                  {policy.autoIsolateCriticalServers ? "Allowed" : "Guarded"}
                </Button>
              </div>

              <div className="flex items-center justify-between gap-4 rounded-lg border border-border p-3">
                <div>
                  <p className="font-medium">Section 15 User Path Redaction</p>
                  <p className="text-xs text-muted-foreground">
                    Redact usernames in Windows paths before persistence.
                  </p>
                </div>
                <Button
                  size="sm"
                  variant={policy.redactProcessPaths ? "default" : "outline"}
                  disabled={busy}
                  onClick={() =>
                    handlePolicyPatch({ redactProcessPaths: !policy.redactProcessPaths })
                  }
                >
                  {policy.redactProcessPaths ? "Redacting" : "Raw Paths"}
                </Button>
              </div>

              {/* Decoy Allowlist */}
              <div className="space-y-2 rounded-lg border border-border p-3">
                <p className="font-medium">Decoy Allowlist (Section 8)</p>
                <div className="flex flex-wrap gap-1.5">
                  {policy.decoyAllowlistProcesses.map((proc) => (
                    <Badge key={proc} variant="secondary" className="gap-1.5">
                      {proc}
                      <button
                        type="button"
                        className="text-muted-foreground hover:text-foreground"
                        aria-label={`Remove ${proc}`}
                        onClick={() =>
                          handlePolicyPatch({
                            decoyAllowlistProcesses: policy.decoyAllowlistProcesses.filter(
                              (p) => p !== proc,
                            ),
                          })
                        }
                      >
                        ×
                      </button>
                    </Badge>
                  ))}
                </div>
                <div className="flex gap-2 pt-1">
                  <Input
                    placeholder="e.g. dropbox.exe"
                    value={newAllowlistEntry}
                    onChange={(e) => setNewAllowlistEntry(e.target.value)}
                  />
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={busy || !newAllowlistEntry.trim()}
                    onClick={() => {
                      const entry = newAllowlistEntry.trim();
                      setNewAllowlistEntry("");
                      void handlePolicyPatch({
                        decoyAllowlistProcesses: [...policy.decoyAllowlistProcesses, entry],
                      });
                    }}
                  >
                    Add
                  </Button>
                </div>
              </div>
            </CardContent>
          </Card>

          <div className="space-y-6">
            {/* Signed Model Artifacts */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <FileCheck2 className="size-4" />
                  Signed Model Artifact Registry (Section 14)
                </CardTitle>
                <CardDescription>
                  HMAC-verified model versions with calibration ECE and instant rollback.
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-2 text-xs">
                {artifacts.map((art) => (
                  <div
                    key={art.version}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border p-3"
                  >
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="font-mono font-semibold">{art.version}</span>
                        <Badge variant={art.signatureValid ? "success" : "destructive"}>
                          {art.signatureValid ? "Signature Valid" : "Tampered"}
                        </Badge>
                        {art.status === "active" && <Badge variant="default">Active</Badge>}
                      </div>
                      <p className="mt-1 text-muted-foreground">
                        ECE: {art.eceCalibrationError} · SHA256: {art.sha256.slice(0, 16)}…
                      </p>
                    </div>
                    {art.status !== "active" && (
                      <Button
                        size="xs"
                        variant="outline"
                        disabled={busy}
                        onClick={() =>
                          handlePolicyPatch({ rollbackModelVersion: art.version })
                        }
                      >
                        Rollback
                      </Button>
                    )}
                  </div>
                ))}
              </CardContent>
            </Card>

            {/* Audit Log */}
            <Card>
              <CardHeader>
                <CardTitle>Tenant Audit Log (Section 9 &amp; 14)</CardTitle>
                <CardDescription>Latest security, policy, and containment records.</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="max-h-64 space-y-2 overflow-y-auto text-xs">
                  {auditLog.map((entry) => (
                    <div key={entry.id} className="rounded-lg border border-border/70 p-2.5">
                      <div className="flex items-center justify-between gap-2">
                        <Badge variant="outline">{entry.eventType}</Badge>
                        <span className="font-mono text-[11px] text-muted-foreground">
                          {entry.actor} ({entry.actorRole})
                        </span>
                      </div>
                      <p className="mt-1 text-muted-foreground">{entry.summary}</p>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
          </div>
        </div>
      )}
    </div>
  );
}
