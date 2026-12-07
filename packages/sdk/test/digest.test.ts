import { readFileSync } from "node:fs";
import { hexToBytes } from "@noble/hashes/utils.js";
import { Address } from "@stellar/stellar-sdk";
import { describe, expect, it } from "vitest";
import { authDigest, DIGEST_LENGTH, encodeAuthDigestPreimage } from "../src/index.js";

interface RawVector {
  name: string;
  account: string;
  signature_payload: string;
  context_rule_ids: number[];
  preimage_xdr: string;
  digest: string;
}

const doc = JSON.parse(
  readFileSync(new URL("../../../test-vectors/auth-digest.json", import.meta.url), "utf8"),
) as { generator: string; vectors: RawVector[] };

const cases = doc.vectors.map((v) => [v.name, v] as const);

function input(v: RawVector) {
  return {
    account: v.account,
    signaturePayload: hexToBytes(v.signature_payload),
    contextRuleIds: v.context_rule_ids,
  };
}

describe("authDigest", () => {
  it("is checked against OpenZeppelin's own stellar-accounts 0.8.0 output", () => {
    expect(doc.generator).toMatch(/^stellar-accounts 0\.8\.0 /);
    expect(doc.vectors.length).toBeGreaterThanOrEqual(5);
  });

  it.each(cases)("encodes the preimage for %s", (_name, v) => {
    expect(encodeAuthDigestPreimage(input(v))).toEqual(hexToBytes(v.preimage_xdr));
  });

  it.each(cases)("matches the digest for %s", (_name, v) => {
    const digest = authDigest(input(v));
    expect(digest).toHaveLength(DIGEST_LENGTH);
    expect(digest).toEqual(hexToBytes(v.digest));
  });

  it("accepts an Address object", () => {
    const [, v] = cases[0] ?? [];
    if (!v) throw new Error("no vectors");
    const fromAddress = authDigest({ ...input(v), account: Address.fromString(v.account) });
    expect(fromAddress).toEqual(hexToBytes(v.digest));
  });

  it("binds the account, the payload and the rule IDs", () => {
    const [, v] = cases[0] ?? [];
    if (!v) throw new Error("no vectors");
    const base = authDigest(input(v));
    const otherPayload = hexToBytes(v.signature_payload);
    otherPayload[0] = (otherPayload[0] ?? 0) ^ 1;

    expect(authDigest({ ...input(v), signaturePayload: otherPayload })).not.toEqual(base);
    expect(authDigest({ ...input(v), contextRuleIds: [1] })).not.toEqual(base);
    expect(
      authDigest({
        ...input(v),
        account: "CCKN34H5KFTQPMZHNSVE6G3IRTIAHWRWWTQ3W7URYTQFBSQOLK7FR3NN",
      }),
    ).not.toEqual(base);
  });

  it("rejects a payload that isn't 32 bytes", () => {
    const [, v] = cases[0] ?? [];
    if (!v) throw new Error("no vectors");
    for (const length of [0, 31, 33, 64]) {
      expect(() => authDigest({ ...input(v), signaturePayload: new Uint8Array(length) })).toThrow(
        "signaturePayload must be 32 bytes",
      );
    }
  });

  it("rejects rule IDs that aren't u32", () => {
    const [, v] = cases[0] ?? [];
    if (!v) throw new Error("no vectors");
    for (const id of [-1, 1.5, 2 ** 32, Number.NaN]) {
      expect(() => authDigest({ ...input(v), contextRuleIds: [id] })).toThrow(/is not a u32/);
    }
  });

  it("rejects an invalid account", () => {
    const [, v] = cases[0] ?? [];
    if (!v) throw new Error("no vectors");
    expect(() => authDigest({ ...input(v), account: "not-an-address" })).toThrow();
  });
});
