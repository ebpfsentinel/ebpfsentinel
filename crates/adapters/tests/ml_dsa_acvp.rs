//! `RustCrypto` `ml-dsa`, the implementation the agent-token cosignature runs
//! on, held to NIST's own FIPS 204 vectors (ACVP,
//! `tests/vectors/ml-dsa-65-acvp.json`).
//!
//! The crate is pre-1.0 and kept only because the cosignature is signed under
//! a FIPS 204 context string, which the validated implementation in aws-lc-rs
//! does not expose yet. These cases are what lets it stay: keyGen (seed to
//! public key), sigVer under a context and without one, accepted and refused,
//! and sigGen both deterministic and hedged, compared byte for byte.

use ml_dsa::{
    B32, EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, ExpandedSigningKeyBytes,
    MlDsa65, Seed, Signature, VerifyingKey,
};
use serde_json::Value;

const VECTORS: &str = include_str!("vectors/ml-dsa-65-acvp.json");

fn vectors() -> Value {
    serde_json::from_str(VECTORS).expect("the committed vectors parse")
}

fn hex(field: &Value) -> Vec<u8> {
    let text = field.as_str().expect("a hex string");
    assert!(text.len().is_multiple_of(2), "hex of even length");
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex digits"))
        .collect()
}

fn cases<'a>(vectors: &'a Value, kind: &str) -> &'a Vec<Value> {
    let cases = vectors[kind].as_array().expect("cases");
    assert!(!cases.is_empty(), "at least one {kind} case");
    cases
}

fn verifying_key(pk: &[u8]) -> VerifyingKey<MlDsa65> {
    let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(pk).expect("a 1952 byte key");
    VerifyingKey::<MlDsa65>::decode(&encoded)
}

fn signing_key(sk: &[u8]) -> ExpandedSigningKey<MlDsa65> {
    let encoded = ExpandedSigningKeyBytes::<MlDsa65>::try_from(sk).expect("an expanded key");
    // The expanded form is what ACVP publishes for sigGen; production code
    // only ever loads a seed.
    #[allow(deprecated)]
    ExpandedSigningKey::<MlDsa65>::from_expanded(&encoded)
}

#[test]
fn a_seed_expands_to_the_public_key_nist_computed() {
    let vectors = vectors();
    for case in cases(&vectors, "key_gen") {
        let seed = Seed::try_from(hex(&case["seed"]).as_slice()).expect("a 32 byte seed");
        let key = ExpandedSigningKey::<MlDsa65>::from_seed(&seed);
        assert_eq!(
            key.verifying_key().encode().as_slice(),
            hex(&case["pk"]).as_slice(),
            "keyGen tc {}",
            case["tc_id"]
        );
    }
}

#[test]
fn the_verifier_agrees_with_every_sigver_verdict() {
    let vectors = vectors();
    for case in cases(&vectors, "sig_ver") {
        let expected = case["passed"].as_bool().expect("a verdict");
        let signature = hex(&case["signature"]);
        let verdict = EncodedSignature::<MlDsa65>::try_from(signature.as_slice())
            .ok()
            .and_then(|encoded| Signature::<MlDsa65>::decode(&encoded))
            .is_some_and(|signature| {
                verifying_key(&hex(&case["pk"])).verify_with_context(
                    &hex(&case["message"]),
                    &hex(&case["context"]),
                    &signature,
                )
            });
        assert_eq!(verdict, expected, "sigVer tc {}", case["tc_id"]);
    }
}

#[test]
fn signing_reproduces_every_siggen_signature_byte_for_byte() {
    let vectors = vectors();
    for case in cases(&vectors, "sig_gen") {
        let key = signing_key(&hex(&case["sk"]));
        assert_eq!(
            key.verifying_key().encode().as_slice(),
            hex(&case["pk"]).as_slice(),
            "sigGen tc {} public key",
            case["tc_id"]
        );
        let message = hex(&case["message"]);
        let context = hex(&case["context"]);
        let signature = if case["rnd"].is_null() {
            key.sign_deterministic(&message, &context)
                .expect("a context under 256 bytes")
        } else {
            // Hedged: FIPS 204 ML-DSA.Sign with the vector's randomness,
            // M' = 0 || len(ctx) || ctx || M.
            let rnd = B32::try_from(hex(&case["rnd"]).as_slice()).expect("32 bytes of rnd");
            let length = [u8::try_from(context.len()).expect("a context under 256 bytes")];
            key.sign_internal(&[&[0], &length, &context, &message], &rnd)
        };
        assert_eq!(
            signature.encode().as_slice(),
            hex(&case["signature"]).as_slice(),
            "sigGen tc {}",
            case["tc_id"]
        );
    }
}
