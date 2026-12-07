import { sha256 } from "@noble/hashes/sha2.js";
import { xdr } from "@stellar/stellar-sdk";

/** An ML-DSA parameter set (FIPS 204). */
export type MlDsaLevel = "ml-dsa-44" | "ml-dsa-65" | "ml-dsa-87";

/** Byte lengths of an ML-DSA public key and signature. */
export interface MlDsaSizes {
  readonly publicKeyLength: number;
  readonly signatureLength: number;
}

/** Public key and signature lengths for each ML-DSA level, from FIPS 204 table 2. */
export const ML_DSA_SIZES: Readonly<Record<MlDsaLevel, MlDsaSizes>> = Object.freeze({
  "ml-dsa-44": Object.freeze({ publicKeyLength: 1312, signatureLength: 2420 }),
  "ml-dsa-65": Object.freeze({ publicKeyLength: 1952, signatureLength: 3309 }),
  "ml-dsa-87": Object.freeze({ publicKeyLength: 2592, signatureLength: 4627 }),
});

/** Length of `key_data`, the SHA-256 commitment to a public key. */
export const KEY_DATA_LENGTH = 32;

const LEVELS = Object.keys(ML_DSA_SIZES) as MlDsaLevel[];
const PUBLIC_KEY_FIELD = "public_key";
const SIGNATURE_FIELD = "signature";

/** Thrown when a key, signature or `sig_data` doesn't match the Starseal format. */
export class EncodingError extends Error {
  override name = "EncodingError";
}

/** A public key and signature, as carried in `sig_data`. */
export interface SigData {
  readonly publicKey: Uint8Array;
  readonly signature: Uint8Array;
}

/**
 * Returns the ML-DSA level of a public key, identified by its length.
 *
 * @throws {EncodingError} if the length isn't 1312, 1952 or 2592 bytes.
 */
export function levelFromPublicKey(publicKey: Uint8Array): MlDsaLevel {
  assertBytes(publicKey, "publicKey");
  const level = LEVELS.find((l) => ML_DSA_SIZES[l].publicKeyLength === publicKey.length);
  if (level === undefined) {
    throw new EncodingError(
      `unsupported ML-DSA public key length ${publicKey.length} bytes; expected ${describeLengths("publicKeyLength")}`,
    );
  }
  return level;
}

/**
 * Computes `key_data`, the value a smart account stores for an ML-DSA signer:
 * `sha256(publicKey)`.
 *
 * The full public key is too large for OpenZeppelin's 256-byte signer limit,
 * so accounts store this commitment and each `sig_data` carries the key.
 *
 * @throws {EncodingError} if `publicKey` isn't a valid ML-DSA public key length.
 */
export function keyData(publicKey: Uint8Array): Uint8Array {
  levelFromPublicKey(publicKey);
  return sha256(publicKey);
}

/**
 * Encodes `sig_data`, the per-authorization payload the verifier contract
 * reads: the XDR of an `ScVal` map `{ public_key: bytes, signature: bytes }`,
 * with keys in that (ascending) order.
 *
 * This matches the contract's `MlDsaSigData` type and Perch's nido format.
 *
 * @throws {EncodingError} if the key length is unknown or the signature length
 * doesn't match the key's level.
 */
export function encodeSigData(publicKey: Uint8Array, signature: Uint8Array): Uint8Array {
  checkPair(publicKey, signature);
  const value = xdr.ScVal.scvMap([
    new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol(PUBLIC_KEY_FIELD),
      val: xdr.ScVal.scvBytes(publicKey.slice()),
    }),
    new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol(SIGNATURE_FIELD),
      val: xdr.ScVal.scvBytes(signature.slice()),
    }),
  ]);
  return value.toXdr();
}

/**
 * Decodes `sig_data` produced by {@link encodeSigData} (or any encoder of the
 * same format) and checks the key and signature lengths.
 *
 * Decoding is strict: trailing bytes, extra or reordered map entries and
 * non-bytes values are rejected, as they would be on-chain.
 *
 * @throws {EncodingError} if `sigData` isn't valid `sig_data`.
 */
export function decodeSigData(sigData: Uint8Array): SigData {
  assertBytes(sigData, "sigData");
  let value: xdr.ScVal;
  try {
    value = xdr.ScVal.fromXdr(sigData);
  } catch (cause) {
    const reason = cause instanceof Error ? cause.message : String(cause);
    throw new EncodingError(`sig_data is not valid XDR: ${reason}`, { cause });
  }
  if (value.type !== "scvMap" || value.map === null) {
    throw new EncodingError(`sig_data must be an ScVal map, got ${value.type}`);
  }
  if (value.map.length !== 2) {
    throw new EncodingError(`sig_data map must have 2 entries, got ${value.map.length}`);
  }
  const [first, second] = value.map as [xdr.ScMapEntry, xdr.ScMapEntry];
  const publicKey = bytesField(first, PUBLIC_KEY_FIELD);
  const signature = bytesField(second, SIGNATURE_FIELD);
  checkPair(publicKey, signature);
  return { publicKey, signature };
}

function bytesField(entry: xdr.ScMapEntry, name: string): Uint8Array {
  if (entry.key.type !== "scvSymbol" || entry.key.value !== name) {
    throw new EncodingError(
      `sig_data entries must be "${PUBLIC_KEY_FIELD}" then "${SIGNATURE_FIELD}"; expected "${name}"`,
    );
  }
  if (entry.val.type !== "scvBytes") {
    throw new EncodingError(`sig_data "${name}" must be bytes, got ${entry.val.type}`);
  }
  return entry.val.bytes.toBytes().slice();
}

function checkPair(publicKey: Uint8Array, signature: Uint8Array): void {
  const level = levelFromPublicKey(publicKey);
  assertBytes(signature, "signature");
  const expected = ML_DSA_SIZES[level].signatureLength;
  if (signature.length !== expected) {
    throw new EncodingError(
      `signature is ${signature.length} bytes but a ${level} signature is ${expected} bytes`,
    );
  }
}

function assertBytes(value: unknown, name: string): asserts value is Uint8Array {
  if (!(value instanceof Uint8Array)) {
    throw new TypeError(`${name} must be a Uint8Array`);
  }
}

function describeLengths(field: keyof MlDsaSizes): string {
  const parts = LEVELS.map((l) => `${ML_DSA_SIZES[l][field]} (${l.toUpperCase()})`);
  return `${parts.slice(0, -1).join(", ")} or ${parts.at(-1)}`;
}
