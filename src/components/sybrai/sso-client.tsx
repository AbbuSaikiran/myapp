"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { Building2, Lock, Shield } from "lucide-react";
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

const TENANTS = [
  { id: "tenant-sme-in-01", label: "Sybrai Pilot SME — Hyderabad" },
  { id: "tenant-msp-02", label: "Deccan Managed IT (MSP)" },
];

export function SsoClient({ initialSession }: { initialSession: SybraiSession | null }) {
  const router = useRouter();
  const [tenantId, setTenantId] = useState(initialSession?.tenantId ?? "tenant-sme-in-01");
  const [workDomain, setWorkDomain] = useState("sybrai.in");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleSsoProvider(provider: "microsoft_sso" | "okta_sso" | "google") {
    setBusy(true);
    setError(null);
    try {
      const res = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mode: "provider",
          provider,
          tenantId,
          skipMfaForDemo: true,
        }),
      });
      const data = (await res.json()) as { error?: string };
      if (!res.ok) {
        setError(data.error ?? "SSO sign-in failed.");
      } else {
        router.push("/dashboard");
        router.refresh();
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card className="w-full max-w-md">
      <CardHeader className="space-y-2 text-center">
        <div className="mx-auto flex size-10 items-center justify-center rounded-xl bg-primary text-primary-foreground">
          <Building2 className="size-5" />
        </div>
        <div className="flex justify-center">
          <Badge variant="outline">Provider-First Enterprise SSO</Badge>
        </div>
        <CardTitle className="text-xl">Enterprise SSO Sign-in</CardTitle>
        <CardDescription>
          Authenticate with your identity provider and bind to an isolated SYBRAI tenant.
        </CardDescription>
      </CardHeader>

      <CardContent className="space-y-4">
        {error && (
          <div className="rounded-lg border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive">
            {error}
          </div>
        )}

        <div className="space-y-1.5">
          <label className="text-xs font-medium" htmlFor="sso-tenant">
            Target Tenant Boundary (Section 14 Isolation)
          </label>
          <select
            id="sso-tenant"
            value={tenantId}
            onChange={(e) => setTenantId(e.target.value)}
            className="flex h-9 w-full rounded-lg border border-input bg-background px-3 text-sm"
          >
            {TENANTS.map((t) => (
              <option key={t.id} value={t.id}>
                {t.label} ({t.id})
              </option>
            ))}
          </select>
        </div>

        <div className="space-y-2">
          <Button
            className="w-full"
            disabled={busy}
            onClick={() => handleSsoProvider("microsoft_sso")}
          >
            <Shield className="size-4" />
            Continue with Microsoft Entra ID (SSO + MFA)
          </Button>
          <Button
            variant="outline"
            className="w-full"
            disabled={busy}
            onClick={() => handleSsoProvider("okta_sso")}
          >
            <Lock className="size-4" />
            Continue with Okta Workforce SSO
          </Button>
          <Button
            variant="outline"
            className="w-full"
            disabled={busy}
            onClick={() => handleSsoProvider("google")}
          >
            Continue with Google Workspace SSO
          </Button>
        </div>

        <div className="relative flex items-center py-1">
          <div className="flex-grow border-t border-border" />
          <span className="mx-3 shrink text-xs uppercase text-muted-foreground">
            Or lookup SSO domain
          </span>
          <div className="flex-grow border-t border-border" />
        </div>

        <div className="flex gap-2">
          <Input
            value={workDomain}
            onChange={(e) => setWorkDomain(e.target.value)}
            placeholder="company.in"
            aria-label="Corporate SSO domain"
          />
          <Button
            variant="secondary"
            disabled={busy || !workDomain.trim()}
            onClick={() => handleSsoProvider("microsoft_sso")}
          >
            Launch
          </Button>
        </div>
      </CardContent>

      <CardFooter className="justify-center border-t border-border pt-4 text-xs text-muted-foreground">
        Prefer email &amp; password?{" "}
        <Link href="/sign-in" className="ml-1 font-medium text-foreground underline underline-offset-4">
          Standard Sign-in
        </Link>
      </CardFooter>
    </Card>
  );
}
