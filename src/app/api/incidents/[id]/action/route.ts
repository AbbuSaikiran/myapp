import { NextResponse } from "next/server";
import { canPerformContainment, getRequestSession } from "@/lib/auth/session";
import { applyIncidentAction } from "@/lib/cbie/store";

export async function POST(
  req: Request,
  context: { params: Promise<{ id: string }> },
) {
  const session = await getRequestSession(req);
  if (!session) {
    return NextResponse.json({ error: "Authentication required." }, { status: 401 });
  }

  const gate = canPerformContainment(session);
  if (!gate.allowed) {
    return NextResponse.json({ error: gate.reason }, { status: 403 });
  }

  const { id } = await context.params;
  try {
    const body = (await req.json()) as {
      action?: "approve_rung7" | "rollback" | "dismiss";
    };

    if (
      body.action !== "approve_rung7" &&
      body.action !== "rollback" &&
      body.action !== "dismiss"
    ) {
      return NextResponse.json({ error: "Invalid action." }, { status: 400 });
    }

    const result = applyIncidentAction(session.tenantId, id, body.action, {
      email: session.email,
      role: session.role,
    });

    if (!result.ok) {
      return NextResponse.json({ error: result.error }, { status: 404 });
    }

    return NextResponse.json({ incident: result.incident });
  } catch {
    return NextResponse.json({ error: "Invalid action payload." }, { status: 400 });
  }
}
