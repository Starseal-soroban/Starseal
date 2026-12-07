//! Writes `test-vectors/auth-digest.json`: auth digests computed by
//! OpenZeppelin's own `AuthDigestPreimage::digest` from stellar-accounts 0.8.0,
//! the value an OpenZeppelin smart account asks external signers to sign.
//!
//! Run from the repository root:
//!
//! ```sh
//! cargo run --manifest-path test-vectors/auth-digest/Cargo.toml
//! ```

use serde_json::{json, Value};
use soroban_sdk::{xdr::ToXdr, Address, Bytes, BytesN, Env, Vec as SorobanVec};
use stellar_accounts::smart_account::AuthDigestPreimage;

// Arbitrary fixed addresses: two contract (C...) accounts, the kind a smart
// account is, and one G... account to cover the other address type.
const SMART_ACCOUNT_1: &str = "CCP2YZQSV6R5EHRXHRQUNMT5KP7WJSULOIX2UZJW4Q4FVEFLNPSR4UAP";
const SMART_ACCOUNT_2: &str = "CCKN34H5KFTQPMZHNSVE6G3IRTIAHWRWWTQ3W7URYTQFBSQOLK7FR3NN";
const CLASSIC_ACCOUNT: &str = "GDPKTGSGZND67RK5LYPKMX6BDK42WFPLRO6WWXHWR26RLQ5DZIHTL7CV";

struct Case {
    name: &'static str,
    account: &'static str,
    /// The signature payload is sha256 of this label.
    payload_label: &'static str,
    context_rule_ids: &'static [u32],
}

const CASES: &[Case] = &[
    Case {
        name: "contract account, one context rule",
        account: SMART_ACCOUNT_1,
        payload_label: "starseal signature payload 1",
        context_rule_ids: &[0],
    },
    Case {
        name: "contract account, several context rules",
        account: SMART_ACCOUNT_1,
        payload_label: "starseal signature payload 2",
        context_rule_ids: &[1, 2, 3],
    },
    Case {
        name: "another contract account, same payload and rule",
        account: SMART_ACCOUNT_2,
        payload_label: "starseal signature payload 1",
        context_rule_ids: &[0],
    },
    Case {
        name: "context rule IDs at the u32 limit",
        account: SMART_ACCOUNT_2,
        payload_label: "starseal signature payload 3",
        context_rule_ids: &[u32::MAX, 0, 65_536],
    },
    Case {
        name: "G account",
        account: CLASSIC_ACCOUNT,
        payload_label: "starseal signature payload 4",
        context_rule_ids: &[7],
    },
];

fn main() {
    let env = Env::default();

    let vectors: Vec<Value> = CASES
        .iter()
        .map(|case| {
            let label = Bytes::from_slice(&env, case.payload_label.as_bytes());
            let signature_payload: BytesN<32> = env.crypto().sha256(&label).to_bytes();
            let preimage = AuthDigestPreimage {
                account: Address::from_str(&env, case.account),
                signature_payload: signature_payload.clone(),
                context_rule_ids: SorobanVec::from_slice(&env, case.context_rule_ids),
            };
            let preimage_xdr: Vec<u8> = preimage.clone().to_xdr(&env).iter().collect();
            let digest = preimage.digest(&env);

            json!({
                "name": case.name,
                "account": case.account,
                "signature_payload": hex::encode(signature_payload.to_array()),
                "context_rule_ids": case.context_rule_ids,
                "preimage_xdr": hex::encode(preimage_xdr),
                "digest": hex::encode(digest.to_array()),
            })
        })
        .collect();

    let doc = json!({
        "generator": "stellar-accounts 0.8.0 AuthDigestPreimage::digest",
        "vectors": vectors,
    });
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../auth-digest.json");
    let text = serde_json::to_string_pretty(&doc).expect("vectors serialize");
    std::fs::write(path, format!("{text}\n")).expect("write auth-digest.json");
    println!(
        "wrote {} vectors to test-vectors/auth-digest.json",
        CASES.len()
    );
}
