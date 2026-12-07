/** Version of this package. Kept in sync with `package.json`. */
export const VERSION = "0.0.0";

/**
 * The FIPS 204 context string every Starseal signature is made with: the
 * UTF-8 bytes of `"nido-mldsa-v1"`.
 *
 * The verifier contract passes the same bytes to the host's ML-DSA check, so a
 * signature made with any other context (or none) is rejected on-chain. Treat
 * this array as read-only.
 */
export const CONTEXT: Uint8Array = new TextEncoder().encode("nido-mldsa-v1");
