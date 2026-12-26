/**
 * Centralized operational limits confirmed for the SeefPatchPulse v1.0.0 revised workflow.
 */
export const WORKFLOW_LIMITS = {
  /** Maximum download/hash-verification retries before terminal Download failed (Fix #27). */
  MAX_DOWNLOAD_RETRIES: 3,
  /** Maximum remote credential attempts per target to prevent AD account lockouts (Fix #17). */
  MAX_LOGIN_ATTEMPTS_PER_TARGET: 2,
  /** Maximum time to wait for an offline host after Wake-on-LAN before marking Failed (Fix #20). */
  WOL_WAIT_TIMEOUT_MS: 3 * 60_000,
  /** Interval between reachability polls while waiting for Wake-on-LAN. */
  WOL_POLL_INTERVAL_MS: 10_000,
} as const;
