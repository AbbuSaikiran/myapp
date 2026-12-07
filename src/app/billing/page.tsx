import { Suspense } from "react";
import { BillingClient } from "@/components/sybrai/billing-client";
import { Navbar } from "@/components/sybrai/navbar";
import { getServerSession } from "@/lib/auth/session";
import { getTenantEntitlements } from "@/lib/cbie/store";

async function BillingLoader() {
  const session = await getServerSession();
  const entitlements = session ? getTenantEntitlements(session.tenantId) : null;

  return (
    <>
      <Navbar session={session} />
      <BillingClient session={session} initialEntitlements={entitlements} />
    </>
  );
}

export default function BillingPage() {
  return (
    <div className="flex flex-1 flex-col bg-background text-foreground">
      <Suspense fallback={<div className="flex flex-1 items-center justify-center p-6 text-sm text-muted-foreground">Loading plans...</div>}>
        <BillingLoader />
      </Suspense>
    </div>
  );
}
