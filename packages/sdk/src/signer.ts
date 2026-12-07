import { DIGEST_LENGTH } from "./digest.js";
import type { MlDsaLevel } from "./encoding.js";

/**
 * An ML-DSA key that can sign Starseal auth digests, wherever the key lives.
 *
 * Every backend (keys in memory, OpenBao Transit, and later cloud KMS and
 * HSMs) implements this, so the rest of the SDK doesn't care where the key
 * is. Signatures must be pure ML-DSA (FIPS 204) over the 32-byte digest with
 * the `nido-mldsa-v1` context string (the `CONTEXT` constant).
 */
export interface MlDsaSigner {
  /** The key's ML-DSA parameter set. */
  readonly level: MlDsaLevel;
  /** Returns the encoded public key. */
  publicKey(): Promise<Uint8Array>;
  /**
   * Signs a 32-byte auth digest and returns the encoded signature.
   *
   * @throws {TypeError} if `digest` isn't 32 bytes.
   */
  signDigest(digest: Uint8Array): Promise<Uint8Array>;
}

/**
 * Throws unless `digest` is a 32-byte `Uint8Array`. Signer backends call this
 * before signing so that nothing but an auth digest is ever signed.
 *
 * @throws {TypeError} if `digest` isn't 32 bytes.
 */
export function assertDigest(digest: unknown): asserts digest is Uint8Array {
  if (!(digest instanceof Uint8Array) || digest.length !== DIGEST_LENGTH) {
    const got = digest instanceof Uint8Array ? `${digest.length} bytes` : typeof digest;
    throw new TypeError(`digest must be ${DIGEST_LENGTH} bytes, got ${got}`);
  }
}
