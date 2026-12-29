//! Native reference tests for the `authorized_input` leaf-guest decision.
//! Ground truth: `cutthrough-v1.json` (finalized tx bytes + authenticated
//! protected records) and `cutthrough-witnesses-v1.json` (private derivation
//! witnesses generated from the pinned Epic keychain).

use epic_stark_logic::effect::{Anchor, EffectError, Limits};
use epic_stark_logic::{
    authorize_input, authorized_input_journal, evaluate, AuthorizeError, Witness,
    AUTHORIZED_INPUT_GUEST_VERSION,
};
use serde_json::Value;

const VECTORS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors");

fn load(name: &str) -> Value {
    let path = format!("{VECTORS}/{name}");
    serde_json::from_str(&std::fs::read_to_string(path).expect("fixture readable")).unwrap()
}

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

fn bytes<const N: usize>(v: &Value, field: &str) -> [u8; N] {
    unhex(v[field].as_str().unwrap())
        .try_into()
        .unwrap_or_else(|_| panic!("{field} wrong length"))
}

fn witness(v: &Value) -> Witness {
    Witness {
        root: bytes(v, "root_secret_hex"),
        chain: bytes(v, "root_chain_code_hex"),
        id: bytes(v, "identifier_witness_hex"),
        blind: bytes(v, "blind_hex"),
        amount: v["amount"].as_u64().unwrap(),
        switch: u8::from(v["switch_type"] == "Regular"),
    }
}

fn wallet(v: &Value, name: &str) -> Value {
    v["witnesses"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["name"] == name)
        .cloned()
        .expect("wallet present")
}

fn anchors(v: &Value) -> Vec<Anchor> {
    v["protected_records"]
        .as_object()
        .unwrap()
        .values()
        .map(|r| {
            Anchor {
                record: unhex(r["record"].as_str().unwrap())
                    .try_into()
                    .expect("record is 98 bytes"),
            }
        })
        .collect()
}

fn record(v: &Value, name: &str) -> [u8; 98] {
    unhex(v["protected_records"][name]["record"].as_str().unwrap())
        .try_into()
        .expect("record is 98 bytes")
}

fn tx(v: &Value, name: &str) -> Vec<u8> {
    unhex(v[name]["bytes_hex"].as_str().unwrap())
}

fn fx() -> Value {
    load("cutthrough-v1.json")
}
fn wit() -> Value {
    load("cutthrough-witnesses-v1.json")
}

#[test]
fn witnesses_reproduce_authenticated_records() {
    let f = fx();
    let w = wit();
    for name in ["alice", "bob", "charlie"] {
        let out = evaluate(&witness(&wallet(&w, name))).expect("witness evaluates");
        assert_eq!(
            hex::encode(out.commitment),
            f["protected_records"][name]["commitment_hex"]
                .as_str()
                .unwrap(),
            "{name} commitment"
        );
        assert_eq!(
            hex::encode(out.anchor),
            f["protected_records"][name]["anchor_p_hex"].as_str().unwrap(),
            "{name} anchor"
        );
    }
}

#[test]
fn a_t1_and_b_t2_authorized() {
    let f = fx();
    let w = wit();
    let anchors = anchors(&f);
    let limits = Limits::default();

    let t1 = tx(&f, "t1");
    let d1 = authorize_input(
        &witness(&wallet(&w, "alice")),
        &record(&f, "alice"),
        &t1,
        &anchors,
        &limits,
    )
    .expect("A/T1 authorized");
    assert_eq!(hex::encode(d1), f["t1"]["sha256_hex"].as_str().unwrap());

    let t2 = tx(&f, "t2");
    let d2 = authorize_input(
        &witness(&wallet(&w, "bob")),
        &record(&f, "bob"),
        &t2,
        &anchors,
        &limits,
    )
    .expect("B/T2 authorized");
    assert_eq!(hex::encode(d2), f["t2"]["sha256_hex"].as_str().unwrap());
    assert_ne!(d1, d2, "distinct transactions bind distinct digests");
}

#[test]
fn cross_wallet_claims_rejected() {
    let f = fx();
    let w = wit();
    let anchors = anchors(&f);
    let limits = Limits::default();
    // Alice claims coverage in T2 (her output there, not an input).
    assert_eq!(
        authorize_input(
            &witness(&wallet(&w, "alice")),
            &record(&f, "alice"),
            &tx(&f, "t2"),
            &anchors,
            &limits
        ),
        Err(AuthorizeError::Coverage)
    );
    // Bob claims coverage in T1 (his output there, not an input).
    assert_eq!(
        authorize_input(
            &witness(&wallet(&w, "bob")),
            &record(&f, "bob"),
            &tx(&f, "t1"),
            &anchors,
            &limits
        ),
        Err(AuthorizeError::Coverage)
    );
}

#[test]
fn wrong_p_and_wrong_witness_rejected() {
    let f = fx();
    let w = wit();
    let anchors = anchors(&f);
    let limits = Limits::default();
    let t1 = tx(&f, "t1");

    // Corrupt the claimed anchor: derivation yields the true P, mismatch.
    let mut bad = record(&f, "alice");
    bad[97] ^= 0x01;
    assert_eq!(
        authorize_input(&witness(&wallet(&w, "alice")), &bad, &t1, &anchors, &limits),
        Err(AuthorizeError::ClaimMismatch)
    );

    // Corrupt the blinding factor: evaluation fails outright.
    let mut walice = wallet(&w, "alice");
    let mut blind = unhex(walice["blind_hex"].as_str().unwrap());
    blind[0] ^= 0x01;
    walice["blind_hex"] = Value::from(hex::encode(blind));
    assert_eq!(
        authorize_input(&witness(&walice), &record(&f, "alice"), &t1, &anchors, &limits),
        Err(AuthorizeError::Derivation)
    );
}

#[test]
fn absent_input_and_malformed_tx_rejected() {
    let f = fx();
    let w = wit();
    let anchors = anchors(&f);
    let limits = Limits::default();
    let t1 = tx(&f, "t1");

    // Charlie is not an input of T1 (he is its output's wallet).
    assert_eq!(
        authorize_input(
            &witness(&wallet(&w, "charlie")),
            &record(&f, "charlie"),
            &t1,
            &anchors,
            &limits
        ),
        Err(AuthorizeError::Coverage)
    );

    // Truncated transaction never parses.
    let mut short = t1.clone();
    short.truncate(short.len() - 1);
    assert_eq!(
        authorize_input(
            &witness(&wallet(&w, "alice")),
            &record(&f, "alice"),
            &short,
            &anchors,
            &limits
        ),
        Err(AuthorizeError::Effect(EffectError::Truncated))
    );

    // Alternative destination: retargeting T1's output commitment breaks the
    // authenticated anchor lookup, so the effect can never be produced.
    // T1 layout: offset[0..32] | counts[32..56] | input[56..90] | output
    // features[90] | output commitment[91..124] | proof-len[124..132] | proof.
    let mut retargeted = t1.clone();
    let out_commit = 56 + 34 + 1; // skip offset, counts, input record, output features
    retargeted[out_commit] ^= 0x01;
    assert!(matches!(
        authorize_input(
            &witness(&wallet(&w, "alice")),
            &record(&f, "alice"),
            &retargeted,
            &anchors,
            &limits
        ),
        Err(AuthorizeError::Effect(
            EffectError::MissingAnchor | EffectError::NotSorted | EffectError::Duplicate
        ))
    ));
}

#[test]
fn journal_layout_is_typed_and_domain_separated() {
    let chain = [0xAAu8; 32];
    let digest = [0x11u8; 32];
    let c = [0x22u8; 33];
    let p = [0x33u8; 64];
    let j = authorized_input_journal(&chain, AUTHORIZED_INPUT_GUEST_VERSION, &digest, &c, &p);
    assert_eq!(j.len(), 23 + 32 + 8 + 32 + 33 + 64);
    assert_eq!(&j[..23], b"MWID:EPIC:AUTHINPUT:v1\0");
    assert_eq!(&j[23..55], &chain);
    assert_eq!(&j[55..63], &AUTHORIZED_INPUT_GUEST_VERSION.to_be_bytes());
    assert_eq!(&j[63..95], &digest);
    assert_eq!(&j[95..128], &c);
    assert_eq!(&j[128..], &p);
}
