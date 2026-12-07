import { NextResponse } from "next/server";
import { getRequestSession } from "@/lib/auth/session";
import {
  getArtifactsWithVerification,
  getTenantEntitlements,
  getTenantPolicy,
  listTenantAuditLog,
  listTenantIncidents,
} from "@/lib/cbie/store";

export async function GET(req: Request) {
  const session = await getRequestSession(req);
  if (!session) {
    return NextResponse.json({ session: null }, { status: 200 });
  }

  return NextResponse.json({
    session,
    policy: getTenantPolicy(session.tenantId),
    entitlements: getTenantEntitlements(session.tenantId),
    incidents: listTenantIncidents(session.tenantId),
    auditLog: listTenantAuditLog(session.tenantId),
    artifacts: getArtifactsWithVerification(),
  });
}
