import { NextResponse } from "next/server";
import {
  encodeSessionToken,
  getRequestSession,
  SESSION_COOKIE_NAME,
} from "@/lib/auth/session";
import { appendAudit, getTenantPolicy } from "@/lib/cbie/store";
import { checkRateLimit, getClientIp } from "@/lib/security/rate-limit";

export async function POST(req: Request) {
  const session = await getRequestSession(req);
  if (!session) {
    return NextResponse.json({ error: "Not authenticated." }, { status: 401 });
  }

  const ip = getClientIp(req);
  const rl = checkRateLimit(`auth:mfa:${session.userId}:${ip}`, 5, 60_000);
  if (!rl.allowed) {
    return NextResponse.json(
      { error: "Too many MFA attempts. Try again later." },
      { status: 429, headers: { "Retry-After": String(rl.retryAfterSec) } },
    );
  }

  try {
    const body = (await req.json()) as { code?: string };
    const code = (body.code ?? "").trim();

    if (code !== "123456") {
      return NextResponse.json(
        { error: "Invalid TOTP code. Use demo code 123456." },
        { status: 400 },
      );
    }

    const updated = { ...session, mfaVerified: true };
    const token = encodeSessionToken(updated);

    appendAudit({
      tenantId: updated.tenantId,
      actor: updated.email,
      actorRole: updated.role,
      eventType: "auth_mfa",
      modelVersion: getTenantPolicy(updated.tenantId).modelVersion,
      summary: "Completed MFA step-up verification for containment and policy controls.",
    });

    const res = NextResponse.json({ session: updated });
    res.cookies.set(SESSION_COOKIE_NAME, token, {
      httpOnly: true,
      sameSite: "lax",
      path: "/",
      secure: process.env.NODE_ENV === "production",
      maxAge: 60 * 60 * 8,
    });
    return res;
  } catch {
    return NextResponse.json({ error: "Invalid request payload." }, { status: 400 });
  }
}
