/**
 * Sign Soroban smart account authorizations with post-quantum ML-DSA keys.
 *
 * Signatures are wire-compatible with the Starseal verifier contract and with
 * Perch's nido verifier: pure ML-DSA (FIPS 204) over a 32-byte auth digest,
 * using the {@link CONTEXT} string.
 *
 * @packageDocumentation
 */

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

export {
  type AuthDigestInput,
  authDigest,
  DIGEST_LENGTH,
  encodeAuthDigestPreimage,
} from "./digest.js";
export {
  decodeSigData,
  EncodingError,
  encodeSigData,
  KEY_DATA_LENGTH,
  keyData,
  levelFromPublicKey,
  ML_DSA_SIZES,
  type MlDsaLevel,
  type MlDsaSizes,
  type SigData,
} from "./encoding.js";
