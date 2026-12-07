import { xdr } from "@stellar/stellar-sdk";
import { describe, expect, it } from "vitest";
import {
  decodeSigData,
  EncodingError,
  encodeSigData,
  KEY_DATA_LENGTH,
  keyData,
  levelFromPublicKey,
  ML_DSA_SIZES,
  type MlDsaLevel,
} from "../src/index.js";
import { mlDsaVectors } from "./vectors.js";

const LEVELS: MlDsaLevel[] = ["ml-dsa-44", "ml-dsa-65", "ml-dsa-87"];

function vectorFor(level: MlDsaLevel) {
  const v = mlDsaVectors.find((x) => x.level === level && x.valid);
  if (!v) throw new Error(`no valid vector for ${level}`);
  return v;
}

function entry(key: string, val: xdr.ScVal) {
  return new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol(key), val });
}

describe("committed vectors", () => {
  it("cover every level", () => {
    expect(mlDsaVectors).toHaveLength(9);
    expect(new Set(mlDsaVectors.map((v) => v.level))).toEqual(new Set(LEVELS));
  });
});

describe("levelFromPublicKey", () => {
  it.each(LEVELS)("identifies %s keys by length", (level) => {
    expect(levelFromPublicKey(vectorFor(level).publicKey)).toBe(level);
    expect(levelFromPublicKey(new Uint8Array(ML_DSA_SIZES[level].publicKeyLength))).toBe(level);
  });

  it("rejects unknown lengths", () => {
    for (const length of [0, 32, 1311, 1313, 2000, 4096]) {
      expect(() => levelFromPublicKey(new Uint8Array(length))).toThrow(EncodingError);
    }
    expect(() => levelFromPublicKey(new Uint8Array(100))).toThrow(
      /unsupported ML-DSA public key length 100 bytes; expected 1312 \(ML-DSA-44\), 1952 \(ML-DSA-65\) or 2592 \(ML-DSA-87\)/,
    );
  });

  it("rejects values that aren't bytes", () => {
    expect(() => levelFromPublicKey("00" as unknown as Uint8Array)).toThrow(TypeError);
  });
});

describe("keyData", () => {
  it.each(mlDsaVectors.map((v) => [v.name, v] as const))("matches %s", (_name, v) => {
    const kd = keyData(v.publicKey);
    expect(kd).toHaveLength(KEY_DATA_LENGTH);
    expect(kd).toEqual(v.keyData);
  });

  it("rejects keys of an unknown length", () => {
    expect(() => keyData(new Uint8Array(32))).toThrow(EncodingError);
  });
});

describe("encodeSigData", () => {
  it.each(mlDsaVectors.map((v) => [v.name, v] as const))(
    "reproduces the committed bytes for %s",
    (_name, v) => {
      expect(encodeSigData(v.publicKey, v.signature)).toEqual(v.sigData);
    },
  );

  it("rejects a signature from another level", () => {
    const key44 = vectorFor("ml-dsa-44").publicKey;
    const sig65 = vectorFor("ml-dsa-65").signature;
    expect(() => encodeSigData(key44, sig65)).toThrow(
      "signature is 3309 bytes but a ml-dsa-44 signature is 2420 bytes",
    );
  });

  it("rejects an unknown key length", () => {
    expect(() => encodeSigData(new Uint8Array(64), new Uint8Array(2420))).toThrow(EncodingError);
  });

  it("doesn't alias the caller's buffers", () => {
    const v = vectorFor("ml-dsa-65");
    const publicKey = v.publicKey.slice();
    const encoded = encodeSigData(publicKey, v.signature);
    publicKey.fill(0);
    expect(encoded).toEqual(v.sigData);
  });
});

describe("decodeSigData", () => {
  it.each(mlDsaVectors.map((v) => [v.name, v] as const))("round-trips %s", (_name, v) => {
    const decoded = decodeSigData(v.sigData);
    expect(decoded.publicKey).toEqual(v.publicKey);
    expect(decoded.signature).toEqual(v.signature);
    expect(encodeSigData(decoded.publicKey, decoded.signature)).toEqual(v.sigData);
  });

  it("rejects bytes that aren't XDR", () => {
    expect(() => decodeSigData(new Uint8Array())).toThrow(/sig_data is not valid XDR/);
    expect(() => decodeSigData(new Uint8Array([0xff, 0xff, 0xff, 0xff]))).toThrow(EncodingError);
  });

  it("rejects truncated and padded input", () => {
    const { sigData } = vectorFor("ml-dsa-44");
    expect(() => decodeSigData(sigData.subarray(0, sigData.length - 1))).toThrow(EncodingError);
    expect(() => decodeSigData(new Uint8Array([...sigData, 0, 0, 0, 0]))).toThrow(/trailing/);
  });

  it("rejects values that aren't a map", () => {
    const bytes = xdr.ScVal.scvBytes(new Uint8Array(4)).toXdr();
    expect(() => decodeSigData(bytes)).toThrow("sig_data must be an ScVal map, got scvBytes");
  });

  it("rejects maps with missing, extra or reordered entries", () => {
    const { publicKey, signature } = vectorFor("ml-dsa-44");
    const pk = entry("public_key", xdr.ScVal.scvBytes(publicKey));
    const sig = entry("signature", xdr.ScVal.scvBytes(signature));
    const extra = entry("z", xdr.ScVal.scvBytes(new Uint8Array(1)));

    for (const entries of [[pk], [pk, sig, extra], [sig, pk]]) {
      const bytes = xdr.ScVal.scvMap(entries).toXdr();
      expect(() => decodeSigData(bytes)).toThrow(EncodingError);
    }
  });

  it("rejects entries with the wrong key or value type", () => {
    const { publicKey, signature } = vectorFor("ml-dsa-44");
    const cases = [
      [
        entry("publicKey", xdr.ScVal.scvBytes(publicKey)),
        entry("signature", xdr.ScVal.scvBytes(signature)),
      ],
      [
        new xdr.ScMapEntry({
          key: xdr.ScVal.scvString("public_key"),
          val: xdr.ScVal.scvBytes(publicKey),
        }),
        entry("signature", xdr.ScVal.scvBytes(signature)),
      ],
      [entry("public_key", xdr.ScVal.scvU32(1)), entry("signature", xdr.ScVal.scvBytes(signature))],
    ];
    for (const entries of cases) {
      expect(() => decodeSigData(xdr.ScVal.scvMap(entries).toXdr())).toThrow(EncodingError);
    }
  });

  it("rejects well-formed XDR with the wrong lengths", () => {
    const { publicKey } = vectorFor("ml-dsa-87");
    const bytes = xdr.ScVal.scvMap([
      entry("public_key", xdr.ScVal.scvBytes(publicKey)),
      entry("signature", xdr.ScVal.scvBytes(new Uint8Array(4626))),
    ]).toXdr();
    expect(() => decodeSigData(bytes)).toThrow(
      "signature is 4626 bytes but a ml-dsa-87 signature is 4627 bytes",
    );
  });
});
