import { NextResponse } from "next/server";
import { getRequestSession } from "@/lib/auth/session";
import { runSybraiBench } from "@/lib/cbie/bench";

export async function GET(req: Request) {
  const session = await getRequestSession(req);
  if (!session) {
    return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  }

  const report = runSybraiBench();
  return NextResponse.json({ report });
}
