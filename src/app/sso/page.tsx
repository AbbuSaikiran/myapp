import { Suspense } from "react";
import { Navbar } from "@/components/sybrai/navbar";
import { SsoClient } from "@/components/sybrai/sso-client";
import { getServerSession } from "@/lib/auth/session";

async function SsoLoader() {
  const session = await getServerSession();
  return (
    <>
      <Navbar session={session} />
      <main className="flex flex-1 items-center justify-center p-6">
        <SsoClient initialSession={session} />
      </main>
    </>
  );
}

export default function SsoPage() {
  return (
    <div className="flex flex-1 flex-col bg-background text-foreground">
      <Suspense fallback={<div className="flex flex-1 items-center justify-center p-6 text-sm text-muted-foreground">Loading SSO...</div>}>
        <SsoLoader />
      </Suspense>
    </div>
  );
}
