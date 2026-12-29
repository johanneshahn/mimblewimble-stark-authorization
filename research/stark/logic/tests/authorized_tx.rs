//! Native reference tests for the task-4 decision functions.
//!
//! `authorize_tx` binds exactly one leaf claim per protected input of a
//! finalized transaction; `cutthrough` binds two `AuthorizedTx` child journals
//! to their transactions and reproduces Epic's pinned aggregation/cut-through
//! result. Ground truth: `cutthrough-v1.json`.

use epic_stark_logic::effect::{Anchor, EffectError, Limits};
use epic_stark_logic::{
    anchor_set_digest, authorized_tx_journal, authorize_tx, claims_digest, cutthrough,
    cutthrough_journal, AuthTxError, CutthroughError, AUTHORIZED_INPUT_GUEST_VERSION,
    AUTHORIZED_INPUT_LEN, AUTHORIZED_TX, AUTHORIZED_TX_GUEST_VERSION, AUTHORIZED_TX_LEN,
    CUTTHROUGH, CUTTHROUGH_GUEST_VERSION,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

const CHAIN: [u8; 32] = [0x42; 32];
const LEAF_IMAGE: [u8; 32] = [0x11; 32];
const TX_IMAGE: [u8; 32] = [0x22; 32];

fn load() -> Value {
    serde_json::from_str(&std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vectors/cutthrough-v1.json"
    ))
    .expect("fixture readable"))
    .unwrap()
}

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

fn tx_bytes(f: &Value, name: &str) -> Vec<u8> {
    unhex(f[name]["bytes_hex"].as_str().unwrap())
}

fn tx_sha(f: &Value, name: &str) -> [u8; 32] {
    unhex(f[name]["sha256_hex"].as_str().unwrap())
        .try_into()
        .unwrap()
}

fn anchors(f: &Value) -> Vec<Anchor> {
    f["protected_records"]
        .as_object()
        .unwrap()
        .values()
        .map(|r| Anchor {
            record: unhex(r["record"].as_str().unwrap())
                .try_into()
                .expect("record is 98 bytes"),
        })
        .collect()
}

/// Leaf claim reconstructed from raw fixture fields, independent of the
/// journal builders under test.
fn leaf_claim(f: &Value, tx: &str, wallet: &str) -> [u8; AUTHORIZED_INPUT_LEN] {
    let mut j = Vec::new();
    j.extend_from_slice(b"MWID:EPIC:AUTHINPUT:v1\0");
    j.extend_from_slice(&CHAIN);
    j.extend_from_slice(&AUTHORIZED_INPUT_GUEST_VERSION.to_be_bytes());
    j.extend_from_slice(&tx_sha(f, tx));
    j.extend_from_slice(&unhex(
        f["protected_records"][wallet]["commitment_hex"]
            .as_str()
            .unwrap(),
    ));
    j.extend_from_slice(&unhex(
        f["protected_records"][wallet]["anchor_p_hex"]
            .as_str()
            .unwrap(),
    ));
    assert_eq!(j.len(), AUTHORIZED_INPUT_LEN);
    j.try_into().unwrap()
}

/// `AuthorizedTx` child journal reconstructed from raw fixture fields.
fn tx_claim(f: &Value, tx: &str, wallet: &str) -> [u8; AUTHORIZED_TX_LEN] {
    let claim = leaf_claim(f, tx, wallet);
    let digest: [u8; 32] = Sha256::digest(claim).into();
    let mut j = Vec::new();
    j.extend_from_slice(b"MWID:EPIC:AUTHTX:v1\0");
    j.extend_from_slice(&CHAIN);
    j.extend_from_slice(&AUTHORIZED_TX_GUEST_VERSION.to_be_bytes());
    j.extend_from_slice(&tx_sha(f, tx));
    j.extend_from_slice(&LEAF_IMAGE);
    j.extend_from_slice(&digest);
    assert_eq!(j.len(), AUTHORIZED_TX_LEN);
    j.try_into().unwrap()
}

#[test]
fn authorize_tx_binds_effect_and_claims() {
    let f = load();
    let anchors = anchors(&f);
    let limits = Limits::default();
    for (tx, wallet) in [("t1", "alice"), ("t2", "bob")] {
        let claim = leaf_claim(&f, tx, wallet);
        let (digest, cd) =
            authorize_tx(&tx_bytes(&f, tx), &anchors, &limits, &CHAIN, &[claim])
                .expect("exact coverage authorizes");
        assert_eq!(digest, tx_sha(&f, tx));
        let cd_expect: [u8; 32] = Sha256::digest(claim).into();
        assert_eq!(cd, cd_expect);
        let journal = authorized_tx_journal(
            &CHAIN,
            AUTHORIZED_TX_GUEST_VERSION,
            &digest,
            &LEAF_IMAGE,
            &cd,
        );
        let mut manual = Vec::new();
        manual.extend_from_slice(AUTHORIZED_TX);
        manual.extend_from_slice(&CHAIN);
        manual.extend_from_slice(&AUTHORIZED_TX_GUEST_VERSION.to_be_bytes());
        manual.extend_from_slice(&digest);
        manual.extend_from_slice(&LEAF_IMAGE);
        manual.extend_from_slice(&cd);
        assert_eq!(journal, manual);
        assert_eq!(journal.len(), AUTHORIZED_TX_LEN);
    }
}

#[test]
fn authorize_tx_requires_all_and_only_inputs() {
    let f = load();
    let anchors = anchors(&f);
    let limits = Limits::default();
    let t1 = tx_bytes(&f, "t1");
    let alice = leaf_claim(&f, "t1", "alice");
    let bob = leaf_claim(&f, "t2", "bob");
    // Missing claim for the single protected input.
    assert_eq!(
        authorize_tx(&t1, &anchors, &limits, &CHAIN, &[]),
        Err(AuthTxError::Coverage)
    );
    // Duplicate claim: two claims covering one input.
    assert_eq!(
        authorize_tx(&t1, &anchors, &limits, &CHAIN, &[alice, alice]),
        Err(AuthTxError::Coverage)
    );
    // Foreign claim bound to T2: rejected by the transaction binding check
    // before coverage is even reached.
    assert_eq!(
        authorize_tx(&t1, &anchors, &limits, &CHAIN, &[bob]),
        Err(AuthTxError::Claim)
    );
}

#[test]
fn authorize_tx_binds_every_claim_field() {
    let f = load();
    let anchors = anchors(&f);
    let limits = Limits::default();
    let t1 = tx_bytes(&f, "t1");
    // Wrong anchor P: the (C, P) pair matches no input record.
    let mut wrong_p = leaf_claim(&f, "t1", "alice");
    wrong_p[128] ^= 1;
    assert_eq!(
        authorize_tx(&t1, &anchors, &limits, &CHAIN, &[wrong_p]),
        Err(AuthTxError::Coverage)
    );
    // Wrong commitment C: likewise.
    let mut wrong_c = leaf_claim(&f, "t1", "alice");
    wrong_c[95] ^= 1;
    assert_eq!(
        authorize_tx(&t1, &anchors, &limits, &CHAIN, &[wrong_c]),
        Err(AuthTxError::Coverage)
    );
    let mut claim = leaf_claim(&f, "t1", "alice");
    // Wrong transaction binding (effect digest field).
    claim[63] ^= 1;
    assert_eq!(
        authorize_tx(&t1, &anchors, &limits, &CHAIN, &[claim]),
        Err(AuthTxError::Claim)
    );
    claim[63] ^= 1;
    // Wrong chain context.
    claim[23] ^= 1;
    assert_eq!(
        authorize_tx(&t1, &anchors, &limits, &CHAIN, &[claim]),
        Err(AuthTxError::Claim)
    );
    claim[23] ^= 1;
    // Wrong guest version.
    claim[55] ^= 1;
    assert_eq!(
        authorize_tx(&t1, &anchors, &limits, &CHAIN, &[claim]),
        Err(AuthTxError::Claim)
    );
    claim[55] ^= 1;
    // Wrong domain tag.
    claim[0] ^= 1;
    assert_eq!(
        authorize_tx(&t1, &anchors, &limits, &CHAIN, &[claim]),
        Err(AuthTxError::Claim)
    );
}

#[test]
fn claims_digest_is_order_free() {
    let f = load();
    let a = leaf_claim(&f, "t1", "alice");
    let b = leaf_claim(&f, "t2", "bob");
    let mut c = b;
    c[191] ^= 1;
    assert_eq!(claims_digest(&[a, b]), claims_digest(&[b, a]));
    assert_ne!(claims_digest(&[a, b]), claims_digest(&[a]));
    assert_ne!(claims_digest(&[a, b]), claims_digest(&[a, c]));
    assert_ne!(claims_digest(&[a, b]), claims_digest(&[b]));
    // Single claim: digest over the raw claim bytes.
    let expect: [u8; 32] = Sha256::digest(a).into();
    assert_eq!(claims_digest(&[a]), expect);
}

#[test]
fn anchor_set_digest_is_an_order_free_set_digest() {
    let f = load();
    let rec = |name: &str| -> [u8; 98] {
        unhex(f["protected_records"][name]["record"].as_str().unwrap())
            .try_into()
            .expect("record is 98 bytes")
    };
    let (a, b, c) = (rec("alice"), rec("bob"), rec("charlie"));
    // Order independence and deduplication: a set, not a list.
    assert_eq!(anchor_set_digest(&[a, b, c]), anchor_set_digest(&[c, b, a]));
    assert_eq!(anchor_set_digest(&[a, b, b, c]), anchor_set_digest(&[a, b, c]));
    // Every byte of every record is bound.
    let mut flipped = b;
    flipped[97] ^= 1;
    assert_ne!(anchor_set_digest(&[a, flipped, c]), anchor_set_digest(&[a, b, c]));
    let mut flipped = c;
    flipped[0] ^= 1;
    assert_ne!(anchor_set_digest(&[a, b, flipped]), anchor_set_digest(&[a, b, c]));
    // Membership and cardinality are bound.
    assert_ne!(anchor_set_digest(&[a, b]), anchor_set_digest(&[a, b, c]));
    assert_ne!(anchor_set_digest(&[a]), anchor_set_digest(&[b]));
    // Empty set: SHA-256 of no bytes; single record: SHA-256 of the record.
    let empty: [u8; 32] = Sha256::digest(&[] as &[u8]).into();
    let single: [u8; 32] = Sha256::digest(a).into();
    assert_eq!(anchor_set_digest(&[]), empty);
    assert_eq!(anchor_set_digest(&[a]), single);
}

#[test]
fn cutthrough_journal_v2_binds_the_anchor_set() {
    let digest = [0x33; 32];
    let anchor_set = [0x44; 32];
    let journal = cutthrough_journal(
        &CHAIN,
        CUTTHROUGH_GUEST_VERSION,
        &LEAF_IMAGE,
        &TX_IMAGE,
        &digest,
        &anchor_set,
    );
    let mut manual = Vec::new();
    manual.extend_from_slice(b"MWID:EPIC:CUTTHROUGH:v2\0");
    manual.extend_from_slice(&CHAIN);
    manual.extend_from_slice(&2u64.to_be_bytes());
    manual.extend_from_slice(&LEAF_IMAGE);
    manual.extend_from_slice(&TX_IMAGE);
    manual.extend_from_slice(&digest);
    manual.extend_from_slice(&anchor_set);
    assert_eq!(journal, manual);
    assert_eq!(journal.len(), 192);
    assert_eq!(CUTTHROUGH_GUEST_VERSION, 2);
    assert_eq!(CUTTHROUGH, b"MWID:EPIC:CUTTHROUGH:v2\0");
}

#[test]
fn cutthrough_reproduces_pinned_aggregate() {
    let f = load();
    let anchors = anchors(&f);
    let limits = Limits::default();
    let digest = cutthrough(
        &tx_bytes(&f, "t1"),
        &tx_bytes(&f, "t2"),
        &anchors,
        &limits,
        &CHAIN,
        &LEAF_IMAGE,
        &tx_claim(&f, "t1", "alice"),
        &tx_claim(&f, "t2", "bob"),
    )
    .expect("authorized pair aggregates");
    assert_eq!(digest, tx_sha(&f, "aggregate"));
    let records: Vec<[u8; 98]> = anchors.iter().map(|a| a.record).collect();
    let anchor_set = anchor_set_digest(&records);
    let journal = cutthrough_journal(
        &CHAIN,
        CUTTHROUGH_GUEST_VERSION,
        &LEAF_IMAGE,
        &TX_IMAGE,
        &digest,
        &anchor_set,
    );
    let mut manual = Vec::new();
    manual.extend_from_slice(CUTTHROUGH);
    manual.extend_from_slice(&CHAIN);
    manual.extend_from_slice(&CUTTHROUGH_GUEST_VERSION.to_be_bytes());
    manual.extend_from_slice(&LEAF_IMAGE);
    manual.extend_from_slice(&TX_IMAGE);
    manual.extend_from_slice(&digest);
    manual.extend_from_slice(&anchor_set);
    assert_eq!(journal, manual);
    assert_eq!(journal.len(), 192);
}

#[test]
fn cutthrough_rejects_swapped_or_foreign_claims() {
    let f = load();
    let anchors = anchors(&f);
    let limits = Limits::default();
    let t1 = tx_bytes(&f, "t1");
    let t2 = tx_bytes(&f, "t2");
    let c1 = tx_claim(&f, "t1", "alice");
    let c2 = tx_claim(&f, "t2", "bob");
    // Swapped child journals bind the wrong transactions.
    assert_eq!(
        cutthrough(&t1, &t2, &anchors, &limits, &CHAIN, &LEAF_IMAGE, &c2, &c1),
        Err(CutthroughError::Claim)
    );
    // Wrong domain tag on the second claim.
    let mut bad = c2;
    bad[0] ^= 1;
    assert_eq!(
        cutthrough(&t1, &t2, &anchors, &limits, &CHAIN, &LEAF_IMAGE, &c1, &bad),
        Err(CutthroughError::Claim)
    );
    // Wrong guest version.
    let mut bad = c2;
    bad[52] ^= 1;
    assert_eq!(
        cutthrough(&t1, &t2, &anchors, &limits, &CHAIN, &LEAF_IMAGE, &c1, &bad),
        Err(CutthroughError::Claim)
    );
    // Wrong leaf image binding.
    let mut bad = c2;
    bad[92] ^= 1;
    assert_eq!(
        cutthrough(&t1, &t2, &anchors, &limits, &CHAIN, &LEAF_IMAGE, &c1, &bad),
        Err(CutthroughError::Claim)
    );
    // Wrong chain context.
    assert_eq!(
        cutthrough(&t1, &t2, &anchors, &limits, &[0x43; 32], &LEAF_IMAGE, &c1, &c2),
        Err(CutthroughError::Claim)
    );
}

#[test]
fn cutthrough_rejects_tampered_transactions() {
    let f = load();
    let anchors = anchors(&f);
    let limits = Limits::default();
    let t1 = tx_bytes(&f, "t1");
    let c1 = tx_claim(&f, "t1", "alice");
    let c2 = tx_claim(&f, "t2", "bob");
    // Changed T2 output commitment: no authenticated anchor resolves.
    let mut t2 = tx_bytes(&f, "t2");
    t2[91] ^= 1;
    assert_eq!(
        cutthrough(&t1, &t2, &anchors, &limits, &CHAIN, &LEAF_IMAGE, &c1, &c2),
        Err(CutthroughError::Effect(EffectError::MissingAnchor))
    );
    // Changed kernel fee: parse succeeds, effect digest no longer matches.
    let mut t2 = tx_bytes(&f, "t2");
    let k = t2.len() - 106;
    t2[k + 1] ^= 1;
    assert_eq!(
        cutthrough(&t1, &t2, &anchors, &limits, &CHAIN, &LEAF_IMAGE, &c1, &c2),
        Err(CutthroughError::Claim)
    );
    // Changed offset (first byte stays below the field prime, so canonical).
    let mut t2 = tx_bytes(&f, "t2");
    t2[0] ^= 1;
    assert_eq!(
        cutthrough(&t1, &t2, &anchors, &limits, &CHAIN, &LEAF_IMAGE, &c1, &c2),
        Err(CutthroughError::Claim)
    );
    // Changed range-proof payload: record intact, wire digest changes.
    let mut t2 = tx_bytes(&f, "t2");
    t2[132] ^= 1;
    assert_eq!(
        cutthrough(&t1, &t2, &anchors, &limits, &CHAIN, &LEAF_IMAGE, &c1, &c2),
        Err(CutthroughError::Claim)
    );
}
