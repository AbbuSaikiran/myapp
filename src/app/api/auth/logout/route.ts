import { NextResponse } from "next/server";
import { getServerSession, SESSION_COOKIE_NAME } from "@/lib/auth/session";
import { appendAudit, getTenantPolicy } from "@/lib/cbie/store";

export async function POST() {
  const session = await getServerSession();
  if (session) {
    appendAudit({
      tenantId: session.tenantId,
      actor: session.email,
      actorRole: session.role,
      eventType: "auth_logout",
      modelVersion: getTenantPolicy(session.tenantId).modelVersion,
      summary: "User signed out.",
    });
  }

  const res = NextResponse.json({ ok: true });
  res.cookies.set(SESSION_COOKIE_NAME, "", {
    httpOnly: true,
    sameSite: "lax",
    path: "/",
    maxAge: 0,
  });
  return res;
}
