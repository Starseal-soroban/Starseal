# Test vectors

Fixed inputs and expected outputs that the Rust contracts and the TypeScript SDK are both tested against. If the two sides read the same bytes and both pass, they agree on the format.

The files are generated, never hand-edited. Regenerating with the same tool versions reproduces them byte for byte, so a diff after regenerating means something changed.

| File | Generator | Checked by |
| --- | --- | --- |
| `ml-dsa.json` | `generate.mjs` (`@noble/post-quantum`, `@stellar/stellar-sdk`) | `contracts/mldsa-verifier/tests/vectors.rs`, `packages/sdk/test/encoding.test.ts` |
| `auth-digest.json` | `auth-digest/` (OpenZeppelin `stellar-accounts` 0.8.0) | `packages/sdk/test/digest.test.ts` |

## `ml-dsa.json`

ML-DSA-44, -65 and -87 keys derived from fixed seeds, each with:

- a deterministic and a hedged signature over a fixed 32-byte digest with the `nido-mldsa-v1` context (valid)
- a signature made without the context string (must be rejected)
- `key_data` (`sha256(public_key)`) and the encoded `sig_data` the verifier reads

Regenerate from the repository root after `pnpm install`:

```sh
node test-vectors/generate.mjs
```

## `auth-digest.json`

Auth digests that OpenZeppelin smart accounts ask external signers to sign, computed by OpenZeppelin's own `AuthDigestPreimage::digest` from `stellar-accounts` 0.8.0. Each vector has the inputs, the preimage XDR and the digest. The cases cover one and several context rules, two contract accounts, a G account and rule IDs up to `u32::MAX`.

`stellar-accounts` 0.8.0 pins soroban-sdk 28 while the contracts here use 30, so the generator is a separate Cargo project with its own `[workspace]` table and `Cargo.lock`. It isn't part of the root workspace, and `cargo test` at the root doesn't build it.

Regenerate from the repository root:

```sh
cargo run --manifest-path test-vectors/auth-digest/Cargo.toml
```

When OpenZeppelin releases a version that changes the digest, add a new generator next to this one rather than editing it, so vectors for each supported version stay reproducible.
