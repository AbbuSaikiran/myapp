import { cookies } from "next/headers";
import {
  decodeSessionFromCookieHeader,
  decodeSessionToken,
  SESSION_COOKIE_NAME,
  type SybraiSession,
} from "./core";

export * from "./core";

export async function getServerSession(): Promise<SybraiSession | null> {
  const store = await cookies();
  const raw = store.get(SESSION_COOKIE_NAME)?.value;
  return decodeSessionToken(raw);
}

export async function getRequestSession(req: Request): Promise<SybraiSession | null> {
  const fromHeader = decodeSessionFromCookieHeader(req.headers.get("cookie"));
  if (fromHeader) return fromHeader;
  try {
    return await getServerSession();
  } catch {
    return null;
  }
}
