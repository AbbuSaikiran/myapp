import { NextResponse } from "next/server";
import {
  authenticateDemoAccount,
  DEMO_ACCOUNTS,
  encodeSessionToken,
  SESSION_COOKIE_NAME,
  type SybraiSession,
} from "@/lib/auth/session";
import { appendAudit, getTenantPolicy } from "@/lib/cbie/store";
import { areDemoAccountsEnabled } from "@/lib/security/env";
import { checkRateLimit, getClientIp } from "@/lib/security/rate-limit";

export async function POST(req: Request) {
  const ip = getClientIp(req);
  const rl = checkRateLimit(`auth:login:${ip}`, 10, 60_000);
  if (!rl.allowed) {
    return NextResponse.json(
      { error: "Too many login attempts. Try again later." },
      { status: 429, headers: { "Retry-After": String(rl.retryAfterSec) } },
    );
  }

  try {
    const body = (await req.json()) as {
      mode?: "password" | "provider";
      email?: string;
      password?: string;
      provider?: SybraiSession["authProvider"];
      tenantId?: string;
      skipMfaForDemo?: boolean;
    };

    let session: SybraiSession | null = null;

    if (body.mode === "provider") {
      if (!areDemoAccountsEnabled()) {
        return NextResponse.json(
          { error: "Simulated OAuth/SSO demo login is disabled in production." },
          { status: 403 },
        );
      }
      const provider = body.provider ?? "google";
      const targetTenant = body.tenantId ?? "tenant-sme-in-01";
      const account =
        DEMO_ACCOUNTS.find((a) => a.tenantId === targetTenant) ?? DEMO_ACCOUNTS[0];

      session = {
        userId: `usr-${provider}-${account.role}`,
        email: account.email,
        displayName: account.displayName,
        role: account.role,
        tenantId: account.tenantId,
        tenantName: account.tenantName,
        authProvider: provider,
        mfaVerified: Boolean(body.skipMfaForDemo),
        expiresAt: Date.now() + 1000 * 60 * 60 * 8,
      };
    } else {
      const auth = authenticateDemoAccount(body.email ?? "", body.password ?? "");
      if (!auth.ok || !auth.account) {
        return NextResponse.json(
          { error: auth.error ?? "Invalid email or password." },
          { status: areDemoAccountsEnabled() ? 401 : 403 },
        );
      }

      session = {
        userId: `usr-${auth.account.email}`,
        email: auth.account.email,
        displayName: auth.account.displayName,
        role: auth.account.role,
        tenantId: auth.account.tenantId,
        tenantName: auth.account.tenantName,
        authProvider: "password",
        mfaVerified: Boolean(body.skipMfaForDemo) && areDemoAccountsEnabled(),
        expiresAt: Date.now() + 1000 * 60 * 60 * 8,
      };
    }

    appendAudit({
      tenantId: session.tenantId,
      actor: session.email,
      actorRole: session.role,
      eventType: "auth_login",
      modelVersion: getTenantPolicy(session.tenantId).modelVersion,
      summary: `Authenticated via ${session.authProvider} (mfaVerified=${session.mfaVerified}).`,
    });

    const token = encodeSessionToken(session);
    const res = NextResponse.json({ session });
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
