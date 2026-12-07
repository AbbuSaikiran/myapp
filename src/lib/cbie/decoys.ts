import type { TenantPolicy } from "./types";

export const DEFAULT_DECOY_ALLOWLIST = [
  "veeamagent.exe",
  "wbengine.exe",
  "searchindexer.exe",
  "msmpeng.exe",
  "onedrive.exe",
  "googledrivesync.exe",
];

export interface DecoyEvaluation {
  touchedDecoy: boolean;
  allowlistedProcess: boolean;
  validDecoyAlert: boolean;
  matchedAllowlistEntry?: string;
}

/**
 * Evaluates Section 8 decoy touch events against the tenant allowlist.
 * Without allowlisting, backup/indexer/AV/sync tools generate decoy false positives.
 */
export function evaluateDecoyTouch(
  decoyTouchFlag: boolean,
  processName: string,
  policy: TenantPolicy,
): DecoyEvaluation {
  if (!decoyTouchFlag) {
    return {
      touchedDecoy: false,
      allowlistedProcess: false,
      validDecoyAlert: false,
    };
  }

  const normalized = processName.trim().toLowerCase();
  const matched = policy.decoyAllowlistProcesses.find(
    (entry) => entry.trim().toLowerCase() === normalized,
  );

  if (matched) {
    return {
      touchedDecoy: true,
      allowlistedProcess: true,
      validDecoyAlert: false,
      matchedAllowlistEntry: matched,
    };
  }

  return {
    touchedDecoy: true,
    allowlistedProcess: false,
    validDecoyAlert: true,
  };
}
