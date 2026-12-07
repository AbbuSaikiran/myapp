import Link from "next/link";
import { Shield } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import type { SybraiSession } from "@/lib/auth/core";

export function Navbar({ session }: { session: SybraiSession | null }) {
  return (
    <header className="border-b border-border bg-background/95 backdrop-blur-xs">
      <div className="mx-auto flex h-16 max-w-7xl items-center justify-between gap-4 px-6">
        <div className="flex items-center gap-3">
          <Link href="/" className="flex items-center gap-2.5 font-semibold tracking-tight">
            <span className="flex size-8 items-center justify-center rounded-lg bg-primary text-primary-foreground">
              <Shield className="size-4" />
            </span>
            <span>SYBRAI</span>
          </Link>
          <Badge variant="outline" className="hidden sm:inline-flex">
            CBIE · PDR v1.2
          </Badge>
        </div>

        <nav className="flex flex-wrap items-center gap-2">
          <Button variant="ghost" size="sm" nativeButton={false} render={<Link href="/dashboard" />}>
            Console
          </Button>
          <Button variant="ghost" size="sm" nativeButton={false} render={<Link href="/billing" />}>
            Billing
          </Button>
          {session ? (
            <div className="flex items-center gap-2 pl-2">
              <Badge variant={session.mfaVerified ? "success" : "warning"}>
                {session.role.toUpperCase()} {session.mfaVerified ? "· MFA" : "· No MFA"}
              </Badge>
              <Button size="sm" variant="outline" nativeButton={false} render={<Link href="/sign-in" />}>
                Account
              </Button>
            </div>
          ) : (
            <>
              <Button variant="ghost" size="sm" nativeButton={false} render={<Link href="/sign-in" />}>
                Sign in
              </Button>
              <Button size="sm" nativeButton={false} render={<Link href="/sso" />}>
                Enterprise SSO
              </Button>
            </>
          )}
        </nav>
      </div>
    </header>
  );
}
