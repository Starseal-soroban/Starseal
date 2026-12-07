import { readFileSync } from "node:fs";
import { hexToBytes } from "@noble/hashes/utils.js";
import type { MlDsaLevel } from "../src/encoding.js";

/** One entry of test-vectors/ml-dsa.json. */
export interface MlDsaVector {
  name: string;
  level: MlDsaLevel;
  publicKey: Uint8Array;
  keyData: Uint8Array;
  digest: Uint8Array;
  signature: Uint8Array;
  sigData: Uint8Array;
  valid: boolean;
}

interface RawVector {
  name: string;
  level: MlDsaLevel;
  public_key: string;
  key_data: string;
  digest: string;
  signature: string;
  sig_data: string;
  valid: boolean;
}

const raw = JSON.parse(
  readFileSync(new URL("../../../test-vectors/ml-dsa.json", import.meta.url), "utf8"),
) as { vectors: RawVector[] };

/** The committed ML-DSA vectors, shared with the contract's Rust tests. */
export const mlDsaVectors: MlDsaVector[] = raw.vectors.map((v) => ({
  name: v.name,
  level: v.level,
  publicKey: hexToBytes(v.public_key),
  keyData: hexToBytes(v.key_data),
  digest: hexToBytes(v.digest),
  signature: hexToBytes(v.signature),
  sigData: hexToBytes(v.sig_data),
  valid: v.valid,
}));
