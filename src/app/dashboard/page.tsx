import { redirect } from "next/navigation";
import { Suspense } from "react";
import { ConsoleClient } from "@/components/sybrai/console-client";
import { Navbar } from "@/components/sybrai/navbar";
import { getServerSession } from "@/lib/auth/session";
import { getDemoScenarios } from "@/lib/cbie/scenarios";
import {
  getArtifactsWithVerification,
  getTenantEntitlements,
  getTenantPolicy,
  listTenantAuditLog,
  listTenantIncidents,
} from "@/lib/cbie/store";

async function DashboardLoader() {
  const session = await getServerSession();
  if (!session) {
    redirect("/sign-in");
  }

  const policy = getTenantPolicy(session.tenantId);
  const entitlements = getTenantEntitlements(session.tenantId);
  const incidents = listTenantIncidents(session.tenantId);
  const auditLog = listTenantAuditLog(session.tenantId);
  const artifacts = getArtifactsWithVerification();
  const scenarios = getDemoScenarios(session.tenantId);

  return (
    <>
      <Navbar session={session} />
      <ConsoleClient
        initialSession={session}
        initialPolicy={policy}
        initialEntitlements={entitlements}
        initialIncidents={incidents}
        initialAuditLog={auditLog}
        initialArtifacts={artifacts}
        scenarios={scenarios}
      />
    </>
  );
}

export default function DashboardPage() {
  return (
    <div className="flex flex-1 flex-col bg-background text-foreground">
      <Suspense fallback={<div className="flex flex-1 items-center justify-center p-6 text-sm text-muted-foreground">Loading SYBRAI CBIE Console...</div>}>
        <DashboardLoader />
      </Suspense>
    </div>
  );
}
