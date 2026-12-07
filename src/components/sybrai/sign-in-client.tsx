"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { CheckCircle2, KeyRound, Lock, LogOut, ShieldCheck } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import type { SybraiSession } from "@/lib/auth/core";

export function SignInClient({ initialSession }: { initialSession: SybraiSession | null }) {
  const router = useRouter();
  const [session, setSession] = useState(initialSession);
  const [email, setEmail] = useState("admin@sybrai.in");
  const [password, setPassword] = useState("Sybrai!Admin2026");
  const [mfaCode, setMfaCode] = useState("123456");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handlePasswordSignIn(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mode: "password", email, password }),
      });
      const data = (await res.json()) as { session?: SybraiSession; error?: string };
      if (!res.ok) {
        setError(data.error ?? "Sign in failed.");
      } else if (data.session) {
        setSession(data.session);
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleProviderSignIn(provider: "google" | "github") {
    setBusy(true);
    setError(null);
    try {
      const res = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mode: "provider",
          provider,
          tenantId: "tenant-sme-in-01",
        }),
      });
      const data = (await res.json()) as { session?: SybraiSession; error?: string };
      if (!res.ok) {
        setError(data.error ?? "Provider sign-in failed.");
      } else if (data.session) {
        setSession(data.session);
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleVerifyMfa(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await fetch("/api/auth/mfa", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code: mfaCode }),
      });
      const data = (await res.json()) as { session?: SybraiSession; error?: string };
      if (!res.ok) {
        setError(data.error ?? "MFA check failed.");
      } else if (data.session) {
        setSession(data.session);
        router.push("/dashboard");
        router.refresh();
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleLogout() {
    setBusy(true);
    try {
      await fetch("/api/auth/logout", { method: "POST" });
      setSession(null);
      router.refresh();
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card className="w-full max-w-md">
      <CardHeader className="space-y-2 text-center">
        <div className="mx-auto flex size-10 items-center justify-center rounded-xl bg-primary text-primary-foreground">
          <ShieldCheck className="size-5" />
        </div>
        <CardTitle className="text-xl">Sign in to SYBRAI</CardTitle>
        <CardDescription>
          Tenant-isolated security console with RBAC and MFA step-up (PDR Section 14).
        </CardDescription>
      </CardHeader>

      <CardContent className="space-y-5">
        {error && (
          <div className="rounded-lg border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive">
            {error}
          </div>
        )}

        {session ? (
          <div className="space-y-4">
            <div className="rounded-lg border border-border bg-muted/40 p-4 text-sm space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="font-medium">{session.displayName}</span>
                <Badge variant={session.mfaVerified ? "success" : "warning"}>
                  {session.mfaVerified ? "MFA Verified" : "MFA Pending"}
                </Badge>
              </div>
              <p className="text-xs text-muted-foreground">
                {session.email} · Role: <span className="font-medium">{session.role}</span> · Tenant:{" "}
                <code className="font-mono">{session.tenantId}</code>
              </p>
            </div>

            {!session.mfaVerified ? (
              <form onSubmit={handleVerifyMfa} className="space-y-3">
                <div className="space-y-1">
                  <label className="text-xs font-medium" htmlFor="mfa-code">
                    Enter 6-digit MFA code (demo: <code className="font-mono">123456</code>)
                  </label>
                  <Input
                    id="mfa-code"
                    value={mfaCode}
                    onChange={(e) => setMfaCode(e.target.value)}
                    className="font-mono tracking-widest"
                  />
                </div>
                <Button type="submit" className="w-full" disabled={busy}>
                  <Lock className="size-4" />
                  Verify MFA &amp; Open Console
                </Button>
              </form>
            ) : (
              <div className="flex items-center gap-2 text-xs text-emerald-700 dark:text-emerald-400">
                <CheckCircle2 className="size-4" />
                Session is MFA-verified and ready for containment &amp; policy controls.
              </div>
            )}

            <div className="flex gap-2">
              <Button className="flex-1" nativeButton={false} render={<Link href="/dashboard" />}>
                Open CBIE Console
              </Button>
              <Button variant="outline" onClick={handleLogout} disabled={busy}>
                <LogOut className="size-4" />
                Sign out
              </Button>
            </div>
          </div>
        ) : (
          <>
            <div className="grid grid-cols-2 gap-3">
              <Button
                type="button"
                variant="outline"
                disabled={busy}
                onClick={() => handleProviderSignIn("google")}
              >
                Google
              </Button>
              <Button
                type="button"
                variant="outline"
                disabled={busy}
                onClick={() => handleProviderSignIn("github")}
              >
                GitHub
              </Button>
            </div>

            <div className="relative flex items-center py-1">
              <div className="flex-grow border-t border-border" />
              <span className="mx-3 shrink text-xs uppercase text-muted-foreground">
                Or continue with email
              </span>
              <div className="flex-grow border-t border-border" />
            </div>

            <form onSubmit={handlePasswordSignIn} className="space-y-3">
              <div className="space-y-1">
                <label className="text-xs font-medium" htmlFor="login-email">
                  Work email
                </label>
                <Input
                  id="login-email"
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  required
                />
              </div>
              <div className="space-y-1">
                <label className="text-xs font-medium" htmlFor="login-password">
                  Password
                </label>
                <Input
                  id="login-password"
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                />
              </div>
              <Button type="submit" className="w-full" disabled={busy}>
                <KeyRound className="size-4" />
                Sign in
              </Button>
            </form>

            <div className="rounded-lg border border-border bg-muted/40 p-3 text-xs space-y-1 text-muted-foreground">
              <p className="font-medium text-foreground">Demo Accounts (RBAC + Tenant Isolation)</p>
              <p>• Admin (SME): <code className="font-mono">admin@sybrai.in</code> / <code className="font-mono">Sybrai!Admin2026</code></p>
              <p>• Analyst (SME): <code className="font-mono">analyst@sybrai.in</code> / <code className="font-mono">Sybrai!Analyst2026</code></p>
              <p>• MSP Admin: <code className="font-mono">msp-admin@partner.in</code> / <code className="font-mono">Sybrai!Msp2026</code></p>
            </div>
          </>
        )}
      </CardContent>

      <CardFooter className="justify-center border-t border-border pt-4 text-xs text-muted-foreground">
        Using corporate SAML/OIDC?{" "}
        <Link href="/sso" className="ml-1 font-medium text-foreground underline underline-offset-4">
          Sign in with Enterprise SSO
        </Link>
      </CardFooter>
    </Card>
  );
}
