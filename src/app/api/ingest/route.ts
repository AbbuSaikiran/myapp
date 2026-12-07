import { randomUUID } from "node:crypto";
import { NextResponse } from "next/server";
import { getRequestSession } from "@/lib/auth/session";
import { getDemoScenarios } from "@/lib/cbie/scenarios";
import { signTelemetryPayload } from "@/lib/cbie/security";
import { ingestAndEvaluateTelemetry } from "@/lib/cbie/store";
import { checkRateLimit, getClientIp } from "@/lib/security/rate-limit";

export async function POST(req: Request) {
  const session = await getRequestSession(req);
  if (!session) {
    return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  }

  if (session.role === "viewer") {
    return NextResponse.json(
      { error: "Viewer role cannot submit telemetry simulations." },
      { status: 403 },
    );
  }

  const ip = getClientIp(req);
  const rl = checkRateLimit(`ingest:${session.tenantId}:${ip}`, 60, 60_000);
  if (!rl.allowed) {
    return NextResponse.json(
      { error: "Telemetry ingest rate limit exceeded." },
      { status: 429, headers: { "Retry-After": String(rl.retryAfterSec) } },
    );
  }

  try {
    const body = (await req.json()) as {
      scenarioId?: string;
      envelope?: unknown;
      requireSignedEnvelope?: boolean;
    };

    let envelope: unknown = body.envelope;

    if (body.scenarioId) {
      const scenario = getDemoScenarios(session.tenantId).find(
        (s) => s.id === body.scenarioId,
      );
      if (!scenario) {
        return NextResponse.json({ error: "Unknown scenarioId." }, { status: 400 });
      }
      const timestamp = new Date().toISOString();
      const nonce = randomUUID();
      const signed = {
        ...scenario.envelope,
        timestamp,
        nonce,
      };
      signed.signature = signTelemetryPayload({
        schemaVersion: signed.schemaVersion,
        tenantId: signed.tenantId,
        endpointId: signed.endpointId,
        timestamp,
        nonce,
      });
      envelope = signed;
    }

    if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) {
      return NextResponse.json(
        { error: "Provide either scenarioId or a valid telemetry envelope object." },
        { status: 400 },
      );
    }

    const rawTenantId = (envelope as { tenantId?: unknown }).tenantId;
    if (typeof rawTenantId === "string" && rawTenantId !== session.tenantId) {
      return NextResponse.json(
        { error: "Tenant isolation violation: envelope tenantId does not match active session." },
        { status: 403 },
      );
    }

    const result = ingestAndEvaluateTelemetry(
      envelope,
      { email: session.email, role: session.role },
      {
        requireSignedEnvelope: Boolean(body.requireSignedEnvelope),
        enforceReplayProtection: true,
      },
    );

    if (!result.ok) {
      return NextResponse.json(
        {
          error: result.error,
          ...(result.validationErrors ? { validationErrors: result.validationErrors } : {}),
        },
        { status: result.statusCode ?? 400 },
      );
    }

    return NextResponse.json({ incident: result.incident });
  } catch {
    return NextResponse.json({ error: "Invalid ingest payload." }, { status: 400 });
  }
}
