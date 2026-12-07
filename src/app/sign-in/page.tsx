import { Suspense } from "react";
import { Navbar } from "@/components/sybrai/navbar";
import { SignInClient } from "@/components/sybrai/sign-in-client";
import { getServerSession } from "@/lib/auth/session";

async function SignInLoader() {
  const session = await getServerSession();
  return (
    <>
      <Navbar session={session} />
      <main className="flex flex-1 items-center justify-center p-6">
        <SignInClient initialSession={session} />
      </main>
    </>
  );
}

export default function SignInPage() {
  return (
    <div className="flex flex-1 flex-col bg-background text-foreground">
      <Suspense fallback={<div className="flex flex-1 items-center justify-center p-6 text-sm text-muted-foreground">Loading sign-in...</div>}>
        <SignInLoader />
      </Suspense>
    </div>
  );
}
