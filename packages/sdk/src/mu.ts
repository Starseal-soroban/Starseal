import { shake256 } from "@noble/hashes/sha3.js";
import { levelFromPublicKey } from "./encoding.js";

/** Length of μ and of `tr`, in bytes (FIPS 204: 512 bits each). */
export const MU_LENGTH = 64;

/** Longest context string FIPS 204 allows, in bytes. */
export const MAX_CONTEXT_LENGTH = 255;

/**
 * Computes the ML-DSA message representative μ for pure ML-DSA with a
 * context string, exactly as FIPS 204 does inside `ML-DSA.Sign`:
 *
 * ```text
 * tr = SHAKE256(pk, 64)                          // ML-DSA.KeyGen_internal (Algorithm 6)
 * M' = 0x00 || len(ctx) || ctx || M              // ML-DSA.Sign (Algorithm 2)
 * μ  = SHAKE256(tr || M', 64)                    // ML-DSA.Sign_internal (Algorithm 7)
 * ```
 *
 * Key services such as OpenBao Transit and AWS KMS can sign a caller-supplied
 * μ ("external μ", FIPS 204 section 6.2). Computing μ here is how Starseal
 * applies the `nido-mldsa-v1` context when the service can't, and how the
 * service ends up producing the same signature a local pure ML-DSA signer
 * would.
 *
 * @param publicKey - The signer's ML-DSA public key (44, 65 or 87).
 * @param message - The message to sign; for Starseal, the 32-byte auth digest.
 * @param context - The context string, at most 255 bytes; for Starseal, `CONTEXT`.
 * @returns The 64-byte μ.
 * @throws {RangeError} if `context` is longer than 255 bytes.
 * @throws {EncodingError} if `publicKey` isn't an ML-DSA public key length.
 * @see https://csrc.nist.gov/pubs/fips/204/final
 */
export function externalMu(
  publicKey: Uint8Array,
  message: Uint8Array,
  context: Uint8Array,
): Uint8Array {
  levelFromPublicKey(publicKey);
  if (!(message instanceof Uint8Array)) {
    throw new TypeError("message must be a Uint8Array");
  }
  if (!(context instanceof Uint8Array)) {
    throw new TypeError("context must be a Uint8Array");
  }
  if (context.length > MAX_CONTEXT_LENGTH) {
    throw new RangeError(
      `context must be at most ${MAX_CONTEXT_LENGTH} bytes, got ${context.length}`,
    );
  }

  const tr = shake256(publicKey, { dkLen: MU_LENGTH });
  return shake256
    .create({ dkLen: MU_LENGTH })
    .update(tr)
    .update(new Uint8Array([0, context.length]))
    .update(context)
    .update(message)
    .digest();
}
