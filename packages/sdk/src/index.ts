/**
 * Sign Soroban smart account authorizations with post-quantum ML-DSA keys.
 *
 * Signatures are wire-compatible with the Starseal verifier contract and with
 * Perch's nido verifier: pure ML-DSA (FIPS 204) over a 32-byte auth digest,
 * using the {@link CONTEXT} string.
 *
 * @packageDocumentation
 */

export { CONTEXT, VERSION } from "./constants.js";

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
export { externalMu, MAX_CONTEXT_LENGTH, MU_LENGTH } from "./mu.js";
export { assertDigest, type MlDsaSigner } from "./signer.js";
export { LocalSigner, type LocalSignerOptions, SEED_LENGTH } from "./signers/local.js";
