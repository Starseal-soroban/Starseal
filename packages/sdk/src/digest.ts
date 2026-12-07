import { sha256 } from "@noble/hashes/sha2.js";
import { Address, xdr } from "@stellar/stellar-sdk";

/** Length of the host's `signature_payload` and of the auth digest. */
export const DIGEST_LENGTH = 32;

const MAX_U32 = 0xffff_ffff;

/**
 * The structured message an OpenZeppelin smart account (stellar-accounts
 * 0.8.0) binds every external signature to.
 */
export interface AuthDigestInput {
  /** The smart account being authorized, as a strkey or {@link Address}. */
  readonly account: string | Address;
  /** The 32-byte payload the host passes to `__check_auth`. */
  readonly signaturePayload: Uint8Array;
  /** The context rule chosen for each auth context, aligned by index. */
  readonly contextRuleIds: readonly number[];
}

/**
 * Encodes OpenZeppelin's `AuthDigestPreimage` as XDR: an `ScVal` map with
 * the fields `account`, `context_rule_ids` and `signature_payload`, in that
 * (ascending) order, as `#[contracttype]` structs encode.
 *
 * Most callers want {@link authDigest}; this is exposed for debugging and for
 * checking against the account's `auth_digest` view.
 *
 * @throws {TypeError} if the payload isn't 32 bytes or a rule ID isn't a u32.
 * @throws if `account` isn't a valid address strkey.
 */
export function encodeAuthDigestPreimage(input: AuthDigestInput): Uint8Array {
  const { account, signaturePayload, contextRuleIds } = input;
  if (!(signaturePayload instanceof Uint8Array) || signaturePayload.length !== DIGEST_LENGTH) {
    throw new TypeError(`signaturePayload must be ${DIGEST_LENGTH} bytes`);
  }
  for (const id of contextRuleIds) {
    if (!Number.isInteger(id) || id < 0 || id > MAX_U32) {
      throw new TypeError(`context rule ID ${id} is not a u32`);
    }
  }
  const address = typeof account === "string" ? Address.fromString(account) : account;

  return xdr.ScVal.scvMap([
    field("account", address.toScVal()),
    field("context_rule_ids", xdr.ScVal.scvVec(contextRuleIds.map((id) => xdr.ScVal.scvU32(id)))),
    field("signature_payload", xdr.ScVal.scvBytes(signaturePayload.slice())),
  ]).toXdr();
}

/**
 * Computes the digest an OpenZeppelin smart account (stellar-accounts 0.8.0)
 * asks external signers such as the ML-DSA verifier to sign:
 * `sha256(xdr(AuthDigestPreimage { account, signature_payload, context_rule_ids }))`.
 *
 * This replaced signing the raw `signature_payload` in 0.8.0, so signatures
 * made for 0.7.x accounts don't verify on 0.8.0 accounts and vice versa.
 *
 * @throws {TypeError} if the payload isn't 32 bytes or a rule ID isn't a u32.
 * @throws if `account` isn't a valid address strkey.
 */
export function authDigest(input: AuthDigestInput): Uint8Array {
  return sha256(encodeAuthDigestPreimage(input));
}

function field(name: string, val: xdr.ScVal): xdr.ScMapEntry {
  return new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol(name), val });
}
