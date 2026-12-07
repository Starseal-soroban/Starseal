import { inspect } from "node:util";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils.js";
import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { describe, expect, it } from "vitest";
import {
  CONTEXT,
  encodeSigData,
  LocalSigner,
  levelFromPublicKey,
  ML_DSA_SIZES,
  type MlDsaLevel,
  type MlDsaSigner,
} from "../src/index.js";
import { mlDsaVectors } from "./vectors.js";

const LEVELS: MlDsaLevel[] = ["ml-dsa-44", "ml-dsa-65", "ml-dsa-87"];
const SCHEMES = { "ml-dsa-44": ml_dsa44, "ml-dsa-65": ml_dsa65, "ml-dsa-87": ml_dsa87 };

// The seeds test-vectors/generate.mjs derives its keys from.
const vectorSeed = (level: MlDsaLevel) => sha256(utf8ToBytes(`starseal key seed ${level}`));

function vector(level: MlDsaLevel, kind: "deterministic" | "hedged") {
  const v = mlDsaVectors.find((x) => x.name === `${level} ${kind}`);
  if (!v) throw new Error(`missing vector ${level} ${kind}`);
  return v;
}

describe("LocalSigner", () => {
  it.each(LEVELS)("reproduces the committed %s key and deterministic signature", async (level) => {
    const v = vector(level, "deterministic");
    const signer = LocalSigner.fromSeed(level, vectorSeed(level), { deterministic: true });

    expect(signer.level).toBe(level);
    expect(await signer.publicKey()).toEqual(v.publicKey);
    expect(await signer.signDigest(v.digest)).toEqual(v.signature);
    expect(encodeSigData(await signer.publicKey(), await signer.signDigest(v.digest))).toEqual(
      v.sigData,
    );
  });

  it.each(LEVELS)("makes hedged %s signatures by default", async (level) => {
    const v = vector(level, "hedged");
    const signer = LocalSigner.fromSeed(level, vectorSeed(level));
    const a = await signer.signDigest(v.digest);
    const b = await signer.signDigest(v.digest);

    expect(a).toHaveLength(ML_DSA_SIZES[level].signatureLength);
    expect(a).not.toEqual(b);
    expect(a).not.toEqual(vector(level, "deterministic").signature);
    for (const sig of [a, b]) {
      expect(SCHEMES[level].verify(sig, v.digest, v.publicKey, { context: CONTEXT })).toBe(true);
      expect(SCHEMES[level].verify(sig, v.digest, v.publicKey)).toBe(false);
    }
  });

  it.each(LEVELS)("generates random %s keys", async (level) => {
    const a = LocalSigner.generate(level);
    const b = LocalSigner.generate(level);
    const publicKey = await a.publicKey();

    expect(levelFromPublicKey(publicKey)).toBe(level);
    expect(publicKey).not.toEqual(await b.publicKey());

    const digest = sha256(utf8ToBytes("any digest"));
    const sig = await a.signDigest(digest);
    expect(SCHEMES[level].verify(sig, digest, publicKey, { context: CONTEXT })).toBe(true);
  });

  it("works through the MlDsaSigner interface", async () => {
    const signer: MlDsaSigner = LocalSigner.generate("ml-dsa-65");
    const digest = new Uint8Array(32).fill(7);
    const sig = await signer.signDigest(digest);
    expect(ml_dsa65.verify(sig, digest, await signer.publicKey(), { context: CONTEXT })).toBe(true);
  });

  it("rejects digests that aren't 32 bytes", async () => {
    const signer = LocalSigner.generate("ml-dsa-44");
    for (const length of [0, 31, 33, 64]) {
      await expect(signer.signDigest(new Uint8Array(length))).rejects.toThrow(
        `digest must be 32 bytes, got ${length} bytes`,
      );
    }
    await expect(signer.signDigest("digest" as unknown as Uint8Array)).rejects.toThrow(TypeError);
  });

  it("rejects seeds that aren't 32 bytes", () => {
    for (const length of [0, 16, 31, 33, 64]) {
      expect(() => LocalSigner.fromSeed("ml-dsa-44", new Uint8Array(length))).toThrow(
        "seed must be 32 bytes",
      );
    }
  });

  it("rejects unknown levels", () => {
    expect(() => LocalSigner.generate("ml-dsa-128" as MlDsaLevel)).toThrow(TypeError);
  });

  it("returns a copy of the public key", async () => {
    const signer = LocalSigner.fromSeed("ml-dsa-44", vectorSeed("ml-dsa-44"));
    const publicKey = await signer.publicKey();
    publicKey.fill(0);
    expect(await signer.publicKey()).toEqual(vector("ml-dsa-44", "deterministic").publicKey);
  });

  it("keeps the secret key out of logs, JSON and errors", async () => {
    for (const level of LEVELS) {
      const seed = vectorSeed(level);
      const { secretKey } = SCHEMES[level].keygen(seed);
      // The encoded secret key starts with rho, which the public key shares.
      // K (bytes 32..64) and the s1 vector (from byte 128) are secret.
      const secrets = [
        bytesToHex(seed),
        bytesToHex(secretKey.subarray(32, 64)),
        bytesToHex(secretKey.subarray(128, 160)),
      ];
      const signer = LocalSigner.fromSeed(level, seed);

      const json = JSON.stringify(signer);
      expect(JSON.parse(json)).toEqual({
        level,
        publicKey: bytesToHex(vector(level, "deterministic").publicKey),
      });
      expect(inspect(signer, { depth: 10, showHidden: true })).toBe(
        `LocalSigner { level: '${level}' }`,
      );
      expect(Object.keys(signer)).toEqual(["level"]);

      const error = await signer.signDigest(new Uint8Array(1)).catch((e: Error) => e);
      for (const secret of secrets) {
        expect(json).not.toContain(secret);
        expect(inspect(signer)).not.toContain(secret);
        expect(String((error as Error).message)).not.toContain(secret);
      }
    }
  });
});
