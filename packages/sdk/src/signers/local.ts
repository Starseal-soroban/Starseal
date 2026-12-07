import { bytesToHex, randomBytes } from "@noble/hashes/utils.js";
import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { CONTEXT } from "../constants.js";
import type { MlDsaLevel } from "../encoding.js";
import { assertDigest, type MlDsaSigner } from "../signer.js";

const SCHEMES = {
  "ml-dsa-44": ml_dsa44,
  "ml-dsa-65": ml_dsa65,
  "ml-dsa-87": ml_dsa87,
} as const;

/** Length of the key-generation seed (FIPS 204 `ξ`). */
export const SEED_LENGTH = 32;

/** Options for {@link LocalSigner}. */
export interface LocalSignerOptions {
  /**
   * Sign deterministically, with no fresh randomness, so the same digest
   * always gives the same signature. Meant for tests and reproducible
   * vectors. The default, hedged signing, mixes in randomness and is what
   * FIPS 204 recommends.
   */
  readonly deterministic?: boolean;
}

/**
 * An ML-DSA key held in memory, signing with `@noble/post-quantum`.
 *
 * Suited to tests, scripts and development. For keys that hold value, prefer
 * a backend that keeps the secret key out of the process, such as OpenBao.
 * The secret key is kept in a private field and never appears in logs,
 * `JSON.stringify` output or error messages.
 */
export class LocalSigner implements MlDsaSigner {
  readonly level: MlDsaLevel;
  readonly #publicKey: Uint8Array;
  readonly #secretKey: Uint8Array;
  readonly #deterministic: boolean;

  private constructor(level: MlDsaLevel, seed: Uint8Array, options: LocalSignerOptions) {
    const scheme = SCHEMES[level];
    if (scheme === undefined) {
      throw new TypeError(`unsupported ML-DSA level: ${String(level)}`);
    }
    const { publicKey, secretKey } = scheme.keygen(seed);
    this.level = level;
    this.#publicKey = publicKey;
    this.#secretKey = secretKey;
    this.#deterministic = options.deterministic === true;
  }

  /** Generates a new key from a random seed. */
  static generate(level: MlDsaLevel, options: LocalSignerOptions = {}): LocalSigner {
    return new LocalSigner(level, randomBytes(SEED_LENGTH), options);
  }

  /**
   * Derives a key from a 32-byte seed, as FIPS 204 `ML-DSA.KeyGen_internal`
   * does. The same seed always gives the same key, so treat the seed as the
   * secret key.
   *
   * @throws {TypeError} if `seed` isn't 32 bytes.
   */
  static fromSeed(
    level: MlDsaLevel,
    seed: Uint8Array,
    options: LocalSignerOptions = {},
  ): LocalSigner {
    if (!(seed instanceof Uint8Array) || seed.length !== SEED_LENGTH) {
      throw new TypeError(`seed must be ${SEED_LENGTH} bytes`);
    }
    return new LocalSigner(level, seed, options);
  }

  async publicKey(): Promise<Uint8Array> {
    return this.#publicKey.slice();
  }

  async signDigest(digest: Uint8Array): Promise<Uint8Array> {
    assertDigest(digest);
    const scheme = SCHEMES[this.level];
    return this.#deterministic
      ? scheme.sign(digest, this.#secretKey, { context: CONTEXT, extraEntropy: false })
      : scheme.sign(digest, this.#secretKey, { context: CONTEXT });
  }

  /** Serializes the public parts only. */
  toJSON(): { level: MlDsaLevel; publicKey: string } {
    return { level: this.level, publicKey: bytesToHex(this.#publicKey) };
  }

  [Symbol.for("nodejs.util.inspect.custom")](): string {
    return `LocalSigner { level: '${this.level}' }`;
  }
}
