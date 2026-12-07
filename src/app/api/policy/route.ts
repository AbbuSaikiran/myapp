import { NextResponse } from "next/server";
import { canModifyPolicy, getRequestSession } from "@/lib/auth/session";
import {
  appendAudit,
  getArtifactsWithVerification,
  getTenantPolicy,
  listTenantAuditLog,
  rollbackActiveArtifact,
  updateTenantPolicy,
} from "@/lib/cbie/store";

export async function GET(req: Request) {
  const session = await getRequestSession(req);
  if (!session) {
    return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  }

  return NextResponse.json({
    policy: getTenantPolicy(session.tenantId),
    artifacts: getArtifactsWithVerification(),
    auditLog: listTenantAuditLog(session.tenantId),
  });
}

export async function PATCH(req: Request) {
  const session = await getRequestSession(req);
  if (!session) {
    return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  }

  const gate = canModifyPolicy(session);
  if (!gate.allowed) {
    return NextResponse.json({ error: gate.reason }, { status: 403 });
  }

  try {
    const body = (await req.json()) as {
      dryRunDefault?: boolean;
      autoIsolateCriticalServers?: boolean;
      allowRung7AutoKill?: boolean;
      redactProcessPaths?: boolean;
      decoyAllowlistProcesses?: string[];
      rollbackModelVersion?: string;
    };

    if (body.rollbackModelVersion) {
      const rb = rollbackActiveArtifact(session.tenantId, body.rollbackModelVersion, {
        email: session.email,
        role: session.role,
      });
      if (!rb.ok) {
        return NextResponse.json({ error: rb.error }, { status: 400 });
      }
      return NextResponse.json({
        policy: getTenantPolicy(session.tenantId),
        artifacts: getArtifactsWithVerification(),
      });
    }

    if (Array.isArray(body.decoyAllowlistProcesses)) {
      appendAudit({
        tenantId: session.tenantId,
        actor: session.email,
        actorRole: session.role,
        eventType: "decoy_allowlist_update",
        modelVersion: getTenantPolicy(session.tenantId).modelVersion,
        summary: `Updated decoy allowlist (${body.decoyAllowlistProcesses.length} processes).`,
      });
    }

    const updated = updateTenantPolicy(
      session.tenantId,
      {
        ...(typeof body.dryRunDefault === "boolean"
          ? { dryRunDefault: body.dryRunDefault }
          : {}),
        ...(typeof body.autoIsolateCriticalServers === "boolean"
          ? { autoIsolateCriticalServers: body.autoIsolateCriticalServers }
          : {}),
        ...(typeof body.allowRung7AutoKill === "boolean"
          ? { allowRung7AutoKill: body.allowRung7AutoKill }
          : {}),
        ...(typeof body.redactProcessPaths === "boolean"
          ? { redactProcessPaths: body.redactProcessPaths }
          : {}),
        ...(Array.isArray(body.decoyAllowlistProcesses)
          ? {
              decoyAllowlistProcesses: body.decoyAllowlistProcesses
                .map((s) => s.trim())
                .filter(Boolean),
            }
          : {}),
      },
      { email: session.email, role: session.role },
    );

    return NextResponse.json({
      policy: updated,
      artifacts: getArtifactsWithVerification(),
    });
  } catch {
    return NextResponse.json({ error: "Invalid policy payload." }, { status: 400 });
  }
}
