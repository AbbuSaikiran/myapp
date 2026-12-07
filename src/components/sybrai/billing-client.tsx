"use client";

import Link from "next/link";
import { useState } from "react";
import { AlertTriangle, Check, CheckCircle2, CreditCard } from "lucide-react";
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
import type { SybraiSession } from "@/lib/auth/core";
import type { PlanTier, TenantEntitlements } from "@/lib/cbie/store";

const PLANS: Array<{
  tier: PlanTier;
  name: string;
  priceLabel: string;
  description: string;
  entitlements: string[];
}> = [
  {
    tier: "pilot_free",
    name: "Phase 0 Pilot",
    priceLabel: "₹0 / pilot",
    description: "Dry-run validation for up to 10 SME endpoints with consent & DPDP terms.",
    entitlements: [
      "Up to 10 Windows endpoints",
      "14-day minimized telemetry retention",
      "L0 + L1 + L2 + L3 Dry-Run mode",
      "SYBRAI-Bench export",
    ],
  },
  {
    tier: "sme_standard",
    name: "SME Defense",
    priceLabel: "₹14,999 / mo",
    description: "Reversibility ladder containment + SMB share protection for Indian SMEs.",
    entitlements: [
      "Up to 100 endpoints",
      "30-day audit & incident retention",
      "Enterprise SSO + MFA step-up",
      "SMB file-server detection",
    ],
  },
  {
    tier: "msp_enterprise",
    name: "MSP Multi-Tenant",
    priceLabel: "Custom / endpoint",
    description: "Multi-tenant isolation, cross-host correlation, and 90-day compliance logs.",
    entitlements: [
      "Up to 1,000 endpoints per tenant",
      "90-day signed audit retention",
      "Dedicated SIEM export & L4 correlation",
      "Custom decoy allowlist policies",
    ],
  },
];

export function BillingClient({
  session,
  initialEntitlements,
}: {
  session: SybraiSession | null;
  initialEntitlements: TenantEntitlements | null;
}) {
  const [entitlements, setEntitlements] = useState(initialEntitlements);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);

  async function handleSelectPlan(planTier: PlanTier) {
    setBusy(true);
    setError(null);
    setFeedback(null);
    try {
      const res = await fetch("/api/billing", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ planTier }),
      });
      const data = (await res.json()) as {
        entitlements?: TenantEntitlements;
        error?: string;
      };
      if (!res.ok) {
        setError(data.error ?? "Unable to update plan.");
      } else if (data.entitlements) {
        setEntitlements(data.entitlements);
        setFeedback(`Updated tenant entitlement tier to ${data.entitlements.planTier}.`);
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="mx-auto flex w-full max-w-6xl flex-1 flex-col gap-6 px-6 py-10">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <CreditCard className="size-5 text-muted-foreground" />
            <h1 className="text-2xl font-semibold tracking-tight">
              Plan Manager &amp; Entitlements
            </h1>
          </div>
          <p className="text-sm text-muted-foreground">
            Manage endpoint capacity, retention periods, and SSO entitlements per tenant (PDR Section 15 &amp; 18).
          </p>
        </div>

        {entitlements && (
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant="default">Active: {entitlements.planTier}</Badge>
            <Badge variant="outline">{entitlements.maxEndpoints} max endpoints</Badge>
            <Badge variant="outline">{entitlements.retentionDays}d retention</Badge>
          </div>
        )}
      </div>

      {!session && (
        <div className="flex flex-col gap-3 rounded-xl border border-border bg-muted/40 p-4 sm:flex-row sm:items-center sm:justify-between">
          <p className="text-sm text-muted-foreground">
            Sign in as an MFA-verified tenant admin to switch plans and persist entitlement changes.
          </p>
          <Button size="sm" nativeButton={false} render={<Link href="/sign-in" />}>
            Sign in
          </Button>
        </div>
      )}

      {error && (
        <div className="flex items-center gap-2 rounded-lg border border-destructive/40 bg-destructive/10 px-4 py-3 text-sm text-destructive">
          <AlertTriangle className="size-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {feedback && (
        <div className="flex items-center gap-2 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-4 py-3 text-sm text-emerald-700 dark:text-emerald-400">
          <CheckCircle2 className="size-4 shrink-0" />
          <span>{feedback}</span>
        </div>
      )}

      <div className="grid gap-6 md:grid-cols-3">
        {PLANS.map((plan) => {
          const isCurrent = entitlements?.planTier === plan.tier;
          return (
            <Card key={plan.tier} className={isCurrent ? "border-primary" : ""}>
              <CardHeader>
                <div className="flex items-center justify-between">
                  <CardTitle>{plan.name}</CardTitle>
                  {isCurrent && <Badge variant="success">Current</Badge>}
                </div>
                <div className="pt-2 text-2xl font-bold">{plan.priceLabel}</div>
                <CardDescription>{plan.description}</CardDescription>
              </CardHeader>
              <CardContent className="flex-1">
                <ul className="space-y-2 text-sm">
                  {plan.entitlements.map((item) => (
                    <li key={item} className="flex items-center gap-2 text-muted-foreground">
                      <Check className="size-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
                      <span>{item}</span>
                    </li>
                  ))}
                </ul>
              </CardContent>
              <CardFooter>
                <Button
                  className="w-full"
                  variant={isCurrent ? "secondary" : "default"}
                  disabled={busy || isCurrent || !session}
                  onClick={() => handleSelectPlan(plan.tier)}
                >
                  {isCurrent ? "Active Plan" : "Select Plan"}
                </Button>
              </CardFooter>
            </Card>
          );
        })}
      </div>
    </div>
  );
}
