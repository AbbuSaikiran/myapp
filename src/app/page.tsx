import Link from "next/link";
import { Suspense } from "react";
import {
  ArrowRight,
  BarChart3,
  EyeOff,
  Layers,
  Lock,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { Navbar } from "@/components/sybrai/navbar";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { getServerSession } from "@/lib/auth/session";

async function NavbarSlot() {
  const session = await getServerSession();
  return <Navbar session={session} />;
}

export default function Home() {
  return (
    <div className="flex flex-1 flex-col bg-background text-foreground">
      <Suspense fallback={<div className="h-16 border-b border-border" />}>
        <NavbarSlot />
      </Suspense>

      <main className="mx-auto flex w-full max-w-6xl flex-1 flex-col gap-12 px-6 py-12">
        {/* Hero */}
        <section className="space-y-6">
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant="default">SYBRAI PRIVATE LIMITED · PDR v1.2</Badge>
            <Badge variant="success">IMPLEMENTED: CBIE Cascade &amp; Security Model</Badge>
            <Badge variant="secondary">TESTED: Unit Suite + Synthetic Bench</Badge>
            <Badge variant="outline">PROPOSED: Phase 3 Minifilter &amp; L4 GNN</Badge>
          </div>

          <div className="max-w-3xl space-y-4">
            <h1 className="text-4xl font-semibold tracking-tight sm:text-5xl">
              CyberBehavior Intelligence Engine (CBIE)
            </h1>
            <p className="text-base leading-relaxed text-muted-foreground sm:text-lg">
              Ransomware defense console for SMEs and MSPs built around cost-gated detection (L0–L3),
              calibrated abstention, a 7-rung reversibility ladder with Dry-Run default, decoy allowlisting,
              Section 15 data minimization, and tenant-isolated RBAC + MFA.
            </p>
          </div>

          <div className="flex flex-wrap gap-3">
            <Button size="lg" nativeButton={false} render={<Link href="/dashboard" />}>
              Open CBIE Console
              <ArrowRight className="size-4" />
            </Button>
            <Button size="lg" variant="outline" nativeButton={false} render={<Link href="/sign-in" />}>
              Sign in (Provider + MFA)
            </Button>
            <Button size="lg" variant="outline" nativeButton={false} render={<Link href="/sso" />}>
              Enterprise SSO
            </Button>
            <Button size="lg" variant="ghost" nativeButton={false} render={<Link href="/billing" />}>
              Plan Manager
            </Button>
          </div>
        </section>

        {/* Architecture & Security Cards */}
        <section className="grid gap-5 md:grid-cols-2 lg:grid-cols-3">
          <Card>
            <CardHeader>
              <div className="flex items-center justify-between">
                <Layers className="size-5 text-muted-foreground" />
                <Badge variant="success">IMPLEMENTED</Badge>
              </div>
              <CardTitle className="pt-2">4-Layer Cost-Gated Cascade</CardTitle>
              <CardDescription>
                L0 Rules (&lt;5ms) → L1 Static Triage → L2 Anomaly (Observe-only) → Gated L3 Sequence Model.
              </CardDescription>
            </CardHeader>
            <CardContent className="text-xs text-muted-foreground">
              Watchdog degrades automatically to L0-only if agent CPU/RAM exceeds budget (Section 13).
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <div className="flex items-center justify-between">
                <ShieldAlert className="size-5 text-muted-foreground" />
                <Badge variant="success">IMPLEMENTED</Badge>
              </div>
              <CardTitle className="pt-2">7-Rung Reversibility Ladder</CardTitle>
              <CardDescription>
                Dry-Run default, &ge;2 independent signals for suspension, and Critical Server Guard for DCs/DBs.
              </CardDescription>
            </CardHeader>
            <CardContent className="text-xs text-muted-foreground">
              Rung 7 process kill requires admin RBAC + MFA verification + documented rollback.
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <div className="flex items-center justify-between">
                <EyeOff className="size-5 text-muted-foreground" />
                <Badge variant="success">IMPLEMENTED</Badge>
              </div>
              <CardTitle className="pt-2">Data Minimization (Section 15)</CardTitle>
              <CardDescription>
                Raw file contents are stripped on ingest; CLI arguments are SHA-256 tokenized; paths can be redacted.
              </CardDescription>
            </CardHeader>
            <CardContent className="text-xs text-muted-foreground">
              Signed telemetry envelopes and signed model artifact manifests prevent tampering (Section 14).
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <div className="flex items-center justify-between">
                <ShieldCheck className="size-5 text-muted-foreground" />
                <Badge variant="success">IMPLEMENTED</Badge>
              </div>
              <CardTitle className="pt-2">Deception &amp; Abstention</CardTitle>
              <CardDescription>
                Per-tenant decoy allowlist suppresses backup/AV/indexer false positives; ambiguous signals trigger Abstain / Escalate.
              </CardDescription>
            </CardHeader>
          </Card>

          <Card>
            <CardHeader>
              <div className="flex items-center justify-between">
                <BarChart3 className="size-5 text-muted-foreground" />
                <Badge variant="secondary">TESTED (Synthetic)</Badge>
              </div>
              <CardTitle className="pt-2">SYBRAI-Bench Harness</CardTitle>
              <CardDescription>
                Chronological + family holdout + benign app holdout proving CBIE beats L0 Baseline while reporting weaknesses.
              </CardDescription>
            </CardHeader>
          </Card>

          <Card>
            <CardHeader>
              <div className="flex items-center justify-between">
                <Lock className="size-5 text-muted-foreground" />
                <Badge variant="outline">PROPOSED (Phase 3–4)</Badge>
              </div>
              <CardTitle className="pt-2">Kernel Minifilter &amp; L4 GNN</CardTitle>
              <CardDescription>
                EV-signed Rust/C++ Windows minifilter, live ETW collector, and server-side L4 provenance correlation remain roadmap phases.
              </CardDescription>
            </CardHeader>
          </Card>
        </section>
      </main>
    </div>
  );
}
