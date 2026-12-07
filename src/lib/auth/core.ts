import { areDemoAccountsEnabled, resolveSecret } from "../security/env";
import type { UserRole } from "../cbie/types";

export const SESSION_COOKIE_NAME = "sybrai_session";

function getSessionSecret(): string {
  return resolveSecret(
    "SYBRAI_SESSION_SECRET",
    "sybrai-dev-session-secret-change-in-production",
  );
}

export interface SybraiSession {
  userId: string;
  email: string;
  displayName: string;
  role: UserRole;
  tenantId: string;
  tenantName: string;
  authProvider: "password" | "google" | "github" | "microsoft_sso" | "okta_sso";
  mfaVerified: boolean;
  expiresAt: number;
}

export interface DemoAccount {
  email: string;
  password: string;
  displayName: string;
  role: UserRole;
  tenantId: string;
  tenantName: string;
}

export const DEMO_ACCOUNTS: DemoAccount[] = [
  {
    email: "admin@sybrai.in",
    password: "Sybrai!Admin2026",
    displayName: "Ananya Rao (Founder / SecAdmin)",
    role: "admin",
    tenantId: "tenant-sme-in-01",
    tenantName: "Sybrai Pilot SME — Hyderabad",
  },
  {
    email: "analyst@sybrai.in",
    password: "Sybrai!Analyst2026",
    displayName: "Karthik Nair (SOC Analyst)",
    role: "analyst",
    tenantId: "tenant-sme-in-01",
    tenantName: "Sybrai Pilot SME — Hyderabad",
  },
  {
    email: "msp-admin@partner.in",
    password: "Sybrai!Msp2026",
    displayName: "Meera Joshi (MSP Tenant Admin)",
    role: "admin",
    tenantId: "tenant-msp-02",
    tenantName: "Deccan Managed IT (MSP)",
  },
];

export function authenticateDemoAccount(
  email: string,
  password: string,
  nodeEnv = process.env.NODE_ENV,
): { ok: boolean; account?: DemoAccount; error?: string } {
  if (!areDemoAccountsEnabled(nodeEnv)) {
    return {
      ok: false,
      error: "Demo accounts are disabled in production.",
    };
  }

  const normalized = email.trim().toLowerCase();
  const found = DEMO_ACCOUNTS.find(
    (acc) => acc.email.toLowerCase() === normalized && acc.password === password,
  );
  if (!found) {
    return { ok: false, error: "Invalid email or password." };
  }
  return { ok: true, account: found };
}

function signPayload(encoded: string): string {
  const secret = getSessionSecret();
  return createHmac("sha256", secret).update(encoded).digest("base64url");
}

import { createHmac, timingSafeEqual } from "node:crypto";

export function encodeSessionToken(session: SybraiSession): string {
  const encoded = Buffer.from(JSON.stringify(session), "utf8").toString("base64url");
  const sig = signPayload(encoded);
  return `${encoded}.${sig}`;
}

export function decodeSessionToken(token: string | undefined): SybraiSession | null {
  if (!token) return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;
  if (!encoded || !sig) return null;

  const expected = signPayload(encoded);
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(sig, "utf8");
  if (a.length !== b.length || !timingSafeEqual(a, b)) return null;

  try {
    const parsed = JSON.parse(Buffer.from(encoded, "base64url").toString("utf8")) as SybraiSession;
    if (!parsed.expiresAt || parsed.expiresAt < Date.now()) return null;
    return parsed;
  } catch {
    return null;
  }
}

export function decodeSessionFromCookieHeader(
  cookieHeader: string | null | undefined,
): SybraiSession | null {
  if (!cookieHeader) return null;
  const parts = cookieHeader.split(";");
  for (const part of parts) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const name = part.slice(0, idx).trim();
    if (name === SESSION_COOKIE_NAME) {
      const val = decodeURIComponent(part.slice(idx + 1).trim());
      return decodeSessionToken(val);
    }
  }
  return null;
}

export function canPerformContainment(session: SybraiSession): {
  allowed: boolean;
  reason?: string;
} {
  if (session.role === "viewer") {
    return { allowed: false, reason: "Viewer role is read-only (RBAC)." };
  }
  if (!session.mfaVerified) {
    return {
      allowed: false,
      reason: "MFA verification is required before containment, rollback, or policy changes.",
    };
  }
  return { allowed: true };
}

export function canModifyPolicy(session: SybraiSession): {
  allowed: boolean;
  reason?: string;
} {
  if (session.role !== "admin") {
    return { allowed: false, reason: "Only admin role can modify tenant security policy." };
  }
  if (!session.mfaVerified) {
    return {
      allowed: false,
      reason: "MFA verification is required to modify tenant policy or decoy allowlists.",
    };
  }
  return { allowed: true };
}
