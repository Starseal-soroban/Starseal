import { sha256 } from "@noble/hashes/sha2.js";
import { shake256 } from "@noble/hashes/sha3.js";
import { utf8ToBytes } from "@noble/hashes/utils.js";
import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { describe, expect, it } from "vitest";
import {
  CONTEXT,
  EncodingError,
  externalMu,
  MAX_CONTEXT_LENGTH,
  type MlDsaLevel,
  MU_LENGTH,
} from "../src/index.js";
import { mlDsaVectors } from "./vectors.js";

const SCHEMES = { "ml-dsa-44": ml_dsa44, "ml-dsa-65": ml_dsa65, "ml-dsa-87": ml_dsa87 };
const LEVELS = Object.keys(SCHEMES) as MlDsaLevel[];

function keys(level: MlDsaLevel) {
  return SCHEMES[level].keygen(sha256(utf8ToBytes(`starseal key seed ${level}`)));
}

// Deterministic signature over a caller-computed mu.
function signMu(level: MlDsaLevel, mu: Uint8Array, secretKey: Uint8Array) {
  return SCHEMES[level].internal.sign(mu, secretKey, { externalMu: true, extraEntropy: false });
}

const contexts: [string, Uint8Array][] = [
  ["nido-mldsa-v1", CONTEXT],
  ["empty", new Uint8Array()],
  ["255-byte", new Uint8Array(MAX_CONTEXT_LENGTH).map((_, i) => i)],
];

describe("externalMu", () => {
  describe.each(LEVELS)("%s", (level) => {
    const scheme = SCHEMES[level];
    const { publicKey, secretKey } = keys(level);
    const digest = sha256(utf8ToBytes(`starseal auth digest ${level}`));

    it.each(contexts)("signing mu equals pure ML-DSA with the %s context", (_name, context) => {
      const mu = externalMu(publicKey, digest, context);
      expect(mu).toHaveLength(MU_LENGTH);

      const viaMu = signMu(level, mu, secretKey);
      const pure = scheme.sign(digest, secretKey, { context, extraEntropy: false });
      expect(viaMu).toEqual(pure);
      expect(scheme.verify(viaMu, digest, publicKey, { context })).toBe(true);
      expect(scheme.internal.verify(viaMu, mu, publicKey, { externalMu: true })).toBe(true);
    });

    it("reproduces the committed vectors", () => {
      const withContext = mlDsaVectors.find((v) => v.name === `${level} deterministic`);
      const without = mlDsaVectors.find(
        (v) => v.name === `${level} signed without the context string`,
      );
      expect(signMu(level, externalMu(publicKey, digest, CONTEXT), secretKey)).toEqual(
        withContext?.signature,
      );
      expect(signMu(level, externalMu(publicKey, digest, new Uint8Array()), secretKey)).toEqual(
        without?.signature,
      );
    });

    it("works for messages of any length", () => {
      for (const length of [0, 1, 32, 1000]) {
        const message = new Uint8Array(length).fill(0xa5);
        const viaMu = signMu(level, externalMu(publicKey, message, CONTEXT), secretKey);
        expect(viaMu).toEqual(
          scheme.sign(message, secretKey, { context: CONTEXT, extraEntropy: false }),
        );
      }
    });
  });

  it("follows the FIPS 204 formula", () => {
    const { publicKey } = keys("ml-dsa-65");
    const message = utf8ToBytes("message");
    const tr = shake256(publicKey, { dkLen: 64 });
    const formatted = new Uint8Array([0x00, CONTEXT.length, ...CONTEXT, ...message]);
    const expected = shake256(new Uint8Array([...tr, ...formatted]), { dkLen: 64 });
    expect(externalMu(publicKey, message, CONTEXT)).toEqual(expected);
  });

  it("binds the public key, the message and the context", () => {
    const a = keys("ml-dsa-44").publicKey;
    const b = ml_dsa44.keygen(new Uint8Array(32)).publicKey;
    const m = utf8ToBytes("m");
    const base = externalMu(a, m, CONTEXT);
    expect(externalMu(b, m, CONTEXT)).not.toEqual(base);
    expect(externalMu(a, utf8ToBytes("n"), CONTEXT)).not.toEqual(base);
    expect(externalMu(a, m, utf8ToBytes("nido-mldsa-v2"))).not.toEqual(base);
  });

  it("rejects contexts longer than 255 bytes", () => {
    const { publicKey } = keys("ml-dsa-44");
    expect(() => externalMu(publicKey, new Uint8Array(32), new Uint8Array(256))).toThrow(
      "context must be at most 255 bytes, got 256",
    );
    expect(() => externalMu(publicKey, new Uint8Array(32), new Uint8Array(256))).toThrow(
      RangeError,
    );
  });

  it("rejects public keys of an unknown length", () => {
    expect(() => externalMu(new Uint8Array(32), new Uint8Array(32), CONTEXT)).toThrow(
      EncodingError,
    );
  });

  it("rejects inputs that aren't bytes", () => {
    const { publicKey } = keys("ml-dsa-44");
    expect(() => externalMu(publicKey, "m" as unknown as Uint8Array, CONTEXT)).toThrow(TypeError);
    expect(() => externalMu(publicKey, new Uint8Array(), "c" as unknown as Uint8Array)).toThrow(
      TypeError,
    );
  });
});
