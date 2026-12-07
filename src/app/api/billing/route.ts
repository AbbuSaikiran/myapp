import { NextResponse } from "next/server";
import { canModifyPolicy, getRequestSession } from "@/lib/auth/session";
import {
  getTenantEntitlements,
  type PlanTier,
  updateTenantPlan,
} from "@/lib/cbie/store";

export async function GET(req: Request) {
  const session = await getRequestSession(req);
  if (!session) {
    return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  }

  return NextResponse.json({
    entitlements: getTenantEntitlements(session.tenantId),
  });
}

export async function POST(req: Request) {
  const session = await getRequestSession(req);
  if (!session) {
    return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  }

  const gate = canModifyPolicy(session);
  if (!gate.allowed) {
    return NextResponse.json({ error: gate.reason }, { status: 403 });
  }

  try {
    const body = (await req.json()) as { planTier?: PlanTier };
    if (
      body.planTier !== "pilot_free" &&
      body.planTier !== "sme_standard" &&
      body.planTier !== "msp_enterprise"
    ) {
      return NextResponse.json({ error: "Invalid plan tier." }, { status: 400 });
    }

    const updated = updateTenantPlan(session.tenantId, body.planTier, {
      email: session.email,
      role: session.role,
    });
    return NextResponse.json({ entitlements: updated });
  } catch {
    return NextResponse.json({ error: "Invalid billing request." }, { status: 400 });
  }
}
