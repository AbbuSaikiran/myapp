export function isProductionMode(nodeEnv: string | undefined = process.env.NODE_ENV): boolean {
  return nodeEnv === "production";
}

/**
 * Fail-closed secret loader (Hardening Step 1):
 * - In production, missing or weak (<32 char) secrets throw immediately.
 * - Outside production, a deterministic dev fallback may be used for local testing.
 */
export function resolveSecret(
  envVarName: string,
  devFallback: string,
  options?: { nodeEnv?: string; envValue?: string },
): string {
  const nodeEnv = options?.nodeEnv ?? process.env.NODE_ENV;
  const rawValue = options?.envValue ?? process.env[envVarName];

  if (isProductionMode(nodeEnv)) {
    if (!rawValue || rawValue.trim().length < 32) {
      throw new Error(
        `[SYBRAI Security] Missing or weak required secret "${envVarName}" in production (minimum 32 characters).`,
      );
    }
    return rawValue.trim();
  }

  return rawValue && rawValue.trim().length > 0 ? rawValue.trim() : devFallback;
}

export function areDemoAccountsEnabled(nodeEnv: string | undefined = process.env.NODE_ENV): boolean {
  return !isProductionMode(nodeEnv);
}
