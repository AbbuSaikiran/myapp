import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import Module from "node:module";
import path from "node:path";
import test from "node:test";

// Register `@/` path alias resolution against compiled `.test-dist/src` for route-handler tests.
const distSrcRoot = path.resolve(__dirname, "..", "src");
const originalResolve = (
  Module as unknown as {
    _resolveFilename: (
      request: string,
      parent: unknown,
      isMain: boolean,
      options: unknown,
    ) => string;
  }
)._resolveFilename;

(
  Module as unknown as {
    _resolveFilename: (
      request: string,
      parent: unknown,
      isMain: boolean,
      options: unknown,
    ) => string;
  }
)._resolveFilename = function (request, parent, isMain, options) {
  if (request.startsWith("@/")) {
    const mapped = path.join(distSrcRoot, request.slice(2));
    return originalResolve.call(this, mapped, parent, isMain, options);
  }
  return originalResolve.call(this, request, parent, isMain, options);
};

import { POST as loginPOST } from "../src/app/api/auth/login/route";
import { POST as mfaPOST } from "../src/app/api/auth/mfa/route";
import { POST as incidentActionPOST } from "../src/app/api/incidents/[id]/action/route";
import { POST as ingestPOST } from "../src/app/api/ingest/route";
import { GET as policyGET, PATCH as policyPATCH } from "../src/app/api/policy/route";
import {
  authenticateDemoAccount,
  encodeSessionToken,
  SESSION_COOKIE_NAME,
  type SybraiSession,
} from "../src/lib/auth/core";
import { validateTelemetryEnvelope } from "../src/lib/cbie/schema";
import { getDemoScenarios } from "../src/lib/cbie/scenarios";
import {
  checkAndRecordTelemetryReplay,
  clearReplayCacheForTest,
  getTenantTelemetryKey,
  signTelemetryPayload,
  verifyTelemetrySignature,
} from "../src/lib/cbie/security";
import { resolveSecret } from "../src/lib/security/env";
import { clearRateLimitsForTest } from "../src/lib/security/rate-limit";

function makeCookieHeader(session: SybraiSession): string {
  return `${SESSION_COOKIE_NAME}=${encodeURIComponent(encodeSessionToken(session))}`;
}

function makeSession(overrides: Partial<SybraiSession>): SybraiSession {
  return {
    userId: "u-test",
    email: "admin@sybrai.in",
    displayName: "Test Admin",
    role: "admin",
    tenantId: "tenant-sme-in-01",
    tenantName: "Sybrai Pilot SME",
    authProvider: "password",
    mfaVerified: true,
    expiresAt: Date.now() + 60 * 60 * 1000,
    ...overrides,
  };
}

test("Hardening 1: fail-closed secrets throw in production when missing or weak", () => {
  assert.throws(
    () => resolveSecret("SYBRAI_SESSION_SECRET", "dev-fallback", { nodeEnv: "production", envValue: "" }),
    /Missing or weak required secret/,
  );
  assert.throws(
    () => resolveSecret("SYBRAI_SESSION_SECRET", "dev-fallback", { nodeEnv: "production", envValue: "short" }),
    /Missing or weak required secret/,
  );
  const strong = "a".repeat(32);
  assert.equal(
    resolveSecret("SYBRAI_SESSION_SECRET", "dev-fallback", { nodeEnv: "production", envValue: strong }),
    strong,
  );
});

test("Hardening 2: demo accounts are disabled in production", () => {
  const devResult = authenticateDemoAccount("admin@sybrai.in", "Sybrai!Admin2026", "development");
  assert.equal(devResult.ok, true);

  const prodResult = authenticateDemoAccount("admin@sybrai.in", "Sybrai!Admin2026", "production");
  assert.equal(prodResult.ok, false);
  assert.match(prodResult.error ?? "", /disabled in production/i);
});

test("Hardening 3: per-tenant telemetry keys prevent cross-tenant signature reuse", () => {
  const keyA = getTenantTelemetryKey("tenant-sme-in-01");
  const keyB = getTenantTelemetryKey("tenant-msp-02");
  assert.notEqual(keyA, keyB);

  const payload = {
    schemaVersion: "1.0.0",
    tenantId: "tenant-sme-in-01",
    endpointId: "ep-fin-04",
    timestamp: new Date().toISOString(),
    nonce: "nonce-tenant-key-check",
  };
  const sigForB = signTelemetryPayload({ ...payload, tenantId: "tenant-msp-02" });
  assert.equal(verifyTelemetrySignature(payload, sigForB), false);

  const sigForA = signTelemetryPayload(payload);
  assert.equal(verifyTelemetrySignature(payload, sigForA), true);
});

test("Hardening 4: replay protection blocks duplicate nonces and stale timestamps", () => {
  clearReplayCacheForTest();
  const now = Date.now();
  const freshIso = new Date(now).toISOString();

  const first = checkAndRecordTelemetryReplay("tenant-sme-in-01", "ep-1", freshIso, "nonce-unique-1", now);
  assert.equal(first.ok, true);

  const replay = checkAndRecordTelemetryReplay("tenant-sme-in-01", "ep-1", freshIso, "nonce-unique-1", now + 1000);
  assert.equal(replay.ok, false);
  assert.match(replay.error ?? "", /Replay detected/i);

  const staleIso = new Date(now - 6 * 60 * 1000).toISOString();
  const stale = checkAndRecordTelemetryReplay("tenant-sme-in-01", "ep-1", staleIso, "nonce-unique-2", now);
  assert.equal(stale.ok, false);
  assert.match(stale.error ?? "", /expired/i);
});

test("Hardening 5: rate limiting returns 429 on /api/auth/login and /api/auth/mfa", async () => {
  clearRateLimitsForTest();
  for (let i = 0; i < 10; i++) {
    const res = await loginPOST(
      new Request("http://localhost/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json", "x-forwarded-for": "10.0.0.99" },
        body: JSON.stringify({ mode: "password", email: "wrong@sybrai.in", password: "bad" }),
      }),
    );
    assert.equal(res.status, 401);
  }

  const limitedLogin = await loginPOST(
    new Request("http://localhost/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-forwarded-for": "10.0.0.99" },
      body: JSON.stringify({ mode: "password", email: "wrong@sybrai.in", password: "bad" }),
    }),
  );
  assert.equal(limitedLogin.status, 429);
  assert.ok(limitedLogin.headers.get("Retry-After"));

  const session = makeSession({ mfaVerified: false });
  for (let i = 0; i < 5; i++) {
    const res = await mfaPOST(
      new Request("http://localhost/api/auth/mfa", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-forwarded-for": "10.0.0.50",
          cookie: makeCookieHeader(session),
        },
        body: JSON.stringify({ code: "999999" }),
      }),
    );
    assert.equal(res.status, 400);
  }

  const limitedMfa = await mfaPOST(
    new Request("http://localhost/api/auth/mfa", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-forwarded-for": "10.0.0.50",
        cookie: makeCookieHeader(session),
      },
      body: JSON.stringify({ code: "123456" }),
    }),
  );
  assert.equal(limitedMfa.status, 429);
});

test("Step 2: JSON Schema v1.0.0 file exists and server rejects malformed telemetry", async () => {
  const schemaPath = path.resolve(process.cwd(), "schemas", "telemetry-envelope.v1.json");
  const parsedSchema = JSON.parse(readFileSync(schemaPath, "utf8")) as {
    properties?: { schemaVersion?: { const?: string } };
  };
  assert.equal(parsedSchema.properties?.schemaVersion?.const, "1.0.0");

  const valid = getDemoScenarios("tenant-sme-in-01")[0].envelope;
  assert.equal(validateTelemetryEnvelope(valid).valid, true);

  // Reject wrong schemaVersion, out-of-range entropy, invalid windowSec, extra property
  const malformed = {
    ...valid,
    schemaVersion: "2.0.0",
    unexpectedField: "should_fail",
    fileOps: {
      ...valid.fileOps,
      windowSec: 15,
      writeBlockEntropyMean: 9.2,
    },
  };
  const check = validateTelemetryEnvelope(malformed);
  assert.equal(check.valid, false);
  assert.ok(check.errors.length >= 4);

  // Route-level rejection (400)
  clearRateLimitsForTest();
  const adminSession = makeSession({ tenantId: "tenant-sme-in-01", mfaVerified: true });
  const res = await ingestPOST(
    new Request("http://localhost/api/ingest", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        cookie: makeCookieHeader(adminSession),
      },
      body: JSON.stringify({ envelope: malformed }),
    }),
  );
  assert.equal(res.status, 400);
  const body = (await res.json()) as { validationErrors?: string[] };
  assert.ok(Array.isArray(body.validationErrors) && body.validationErrors.length >= 4);
});

test("Hardening 6: route-level tenant isolation, RBAC, MFA, and replay rejection", async () => {
  clearRateLimitsForTest();
  clearReplayCacheForTest();

  // 1. Unauthenticated requests return 401
  const unauthPolicy = await policyGET(new Request("http://localhost/api/policy"));
  assert.equal(unauthPolicy.status, 401);

  const tenantAAdmin = makeSession({
    tenantId: "tenant-sme-in-01",
    role: "admin",
    mfaVerified: true,
  });
  const tenantBAdmin = makeSession({
    userId: "u-msp",
    email: "msp-admin@partner.in",
    tenantId: "tenant-msp-02",
    role: "admin",
    mfaVerified: true,
  });

  // 2. Tenant B cannot ingest telemetry tagged for Tenant A (403)
  const scenarioA = getDemoScenarios("tenant-sme-in-01")[0].envelope;
  const crossTenantRes = await ingestPOST(
    new Request("http://localhost/api/ingest", {
      method: "POST",
      headers: { "Content-Type": "application/json", cookie: makeCookieHeader(tenantBAdmin) },
      body: JSON.stringify({ envelope: scenarioA }),
    }),
  );
  assert.equal(crossTenantRes.status, 403);

  // 3. Valid signed ingest by Tenant A succeeds; replay of same envelope fails (409)
  const timestamp = new Date().toISOString();
  const nonce = randomUUID();
  const signedEnv = {
    ...scenarioA,
    timestamp,
    nonce,
    signature: signTelemetryPayload({
      schemaVersion: scenarioA.schemaVersion,
      tenantId: scenarioA.tenantId,
      endpointId: scenarioA.endpointId,
      timestamp,
      nonce,
    }),
  };

  const firstIngest = await ingestPOST(
    new Request("http://localhost/api/ingest", {
      method: "POST",
      headers: { "Content-Type": "application/json", cookie: makeCookieHeader(tenantAAdmin) },
      body: JSON.stringify({ envelope: signedEnv, requireSignedEnvelope: true }),
    }),
  );
  assert.equal(firstIngest.status, 200);
  const { incident } = (await firstIngest.json()) as { incident: { id: string } };
  assert.ok(incident.id);

  const replayIngest = await ingestPOST(
    new Request("http://localhost/api/ingest", {
      method: "POST",
      headers: { "Content-Type": "application/json", cookie: makeCookieHeader(tenantAAdmin) },
      body: JSON.stringify({ envelope: signedEnv, requireSignedEnvelope: true }),
    }),
  );
  assert.equal(replayIngest.status, 409);

  // 4. Tenant B cannot act on Tenant A's incident (404)
  const crossAction = await incidentActionPOST(
    new Request(`http://localhost/api/incidents/${incident.id}/action`, {
      method: "POST",
      headers: { "Content-Type": "application/json", cookie: makeCookieHeader(tenantBAdmin) },
      body: JSON.stringify({ action: "rollback" }),
    }),
    { params: Promise.resolve({ id: incident.id }) },
  );
  assert.equal(crossAction.status, 404);

  // 5. Non-MFA admin cannot modify policy or perform containment (403)
  const noMfaAdmin = makeSession({ tenantId: "tenant-sme-in-01", role: "admin", mfaVerified: false });
  const noMfaPolicy = await policyPATCH(
    new Request("http://localhost/api/policy", {
      method: "PATCH",
      headers: { "Content-Type": "application/json", cookie: makeCookieHeader(noMfaAdmin) },
      body: JSON.stringify({ dryRunDefault: false }),
    }),
  );
  assert.equal(noMfaPolicy.status, 403);

  const noMfaAction = await incidentActionPOST(
    new Request(`http://localhost/api/incidents/${incident.id}/action`, {
      method: "POST",
      headers: { "Content-Type": "application/json", cookie: makeCookieHeader(noMfaAdmin) },
      body: JSON.stringify({ action: "rollback" }),
    }),
    { params: Promise.resolve({ id: incident.id }) },
  );
  assert.equal(noMfaAction.status, 403);

  // 6. Analyst (non-admin) with MFA cannot modify tenant policy (403)
  const analystMfa = makeSession({ tenantId: "tenant-sme-in-01", role: "analyst", mfaVerified: true });
  const analystPolicy = await policyPATCH(
    new Request("http://localhost/api/policy", {
      method: "PATCH",
      headers: { "Content-Type": "application/json", cookie: makeCookieHeader(analystMfa) },
      body: JSON.stringify({ dryRunDefault: false }),
    }),
  );
  assert.equal(analystPolicy.status, 403);
});
