//! Native reference tests for the credential-split (corrected Option B) chain.
//!
//! Ground truth: the frozen golden vectors `credential-split-golden-v1.json`,
//! generated independently of this crate by
//! `research/vectors/generate_split_golden.py` (Python `hashlib`/`hmac`/
//! `struct`, no Rust builders), plus the `cutthrough-v1.json` fixtures. The
//! tests only read frozen expected values; nothing here re-derives them with
//! the code under test.

use epic_stark_logic::effect::{Anchor, Limits};
use epic_stark_logic::{
    anchor_set_digest, authorize_credential, authorize_input, authorize_input_v2,
    authorize_input_v2_journal, authorize_tx, authorize_tx_v2, authorized_tx_v2_journal,
    check_tx_claim_v2, claims_digest_v2, credential_journal, cutthrough_journal,
    cutthrough_v3, cutthrough_v3_journal, auth_hash, derive_auth_secret, AuthTxV2Error,
    AuthTxError, CredError, CutthroughV3Error, InputV2Error, Witness, AUTH_CREDENTIAL,
    AUTH_CREDENTIAL_GUEST_VERSION, AUTH_CREDENTIAL_LEN, AUTH_DOMAIN, AUTH_INPUT_V2,
    AUTH_INPUT_V2_GUEST_VERSION, AUTH_INPUT_V2_LEN, AUTH_TX_V2, AUTH_TX_V2_GUEST_VERSION,
    AUTH_TX_V2_LEN, CUTTHROUGH_V3, CUTTHROUGH_V3_GUEST_VERSION, CUTTHROUGH_V3_LEN, DOMAIN,
};
use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::{Digest, Sha512};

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

fn golden() -> Value {
    load("credential-split-golden-v1.json")
}
fn fx() -> Value {
    load("cutthrough-v1.json")
}
fn wit() -> Value {
    load("cutthrough-witnesses-v1.json")
}

/// Research chain id, taken from the frozen golden constants.
fn chain() -> [u8; 32] {
    bytes(&golden()["constants"], "chain_id_hex")
}

/// Synthetic golden image ids (frozen in the golden file).
fn leaf_image() -> [u8; 32] {
    bytes(&golden()["images"], "leaf")
}
fn tx_image() -> [u8; 32] {
    bytes(&golden()["images"], "tx")
}
fn cred_image() -> [u8; 32] {
    bytes(&golden()["images"], "cred")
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

fn witness(v: &Value, name: &str) -> Witness {
    let w = wallet(v, name);
    Witness {
        root: bytes(&w, "root_secret_hex"),
        chain: bytes(&w, "root_chain_code_hex"),
        id: bytes(&w, "identifier_witness_hex"),
        blind: bytes(&w, "blind_hex"),
        amount: w["amount"].as_u64().unwrap(),
        switch: u8::from(w["switch_type"] == "Regular"),
    }
}

fn anchors(v: &Value) -> Vec<Anchor> {
    v["protected_records"]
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

fn record(v: &Value, name: &str) -> [u8; 98] {
    unhex(v["protected_records"][name]["record"].as_str().unwrap())
        .try_into()
        .expect("record is 98 bytes")
}

fn record_c(v: &Value, name: &str) -> [u8; 33] {
    unhex(v["protected_records"][name]["commitment_hex"].as_str().unwrap())
        .try_into()
        .unwrap()
}

fn record_p(v: &Value, name: &str) -> [u8; 64] {
    unhex(v["protected_records"][name]["anchor_p_hex"].as_str().unwrap())
        .try_into()
        .unwrap()
}

fn record_features(v: &Value, name: &str) -> u8 {
    u64::from_str_radix(
        v["protected_records"][name]["features_hex"].as_str().unwrap(),
        16,
    )
    .unwrap() as u8
}

fn tx_bytes(v: &Value, name: &str) -> Vec<u8> {
    unhex(v[name]["bytes_hex"].as_str().unwrap())
}

fn tx_digest(v: &Value, name: &str) -> [u8; 32] {
    unhex(v[name]["sha256_hex"].as_str().unwrap())
        .try_into()
        .unwrap()
}

fn golden_hex(g: &Value, path: &[&str]) -> Vec<u8> {
    let mut node = g;
    for p in path {
        node = &node[p];
    }
    unhex(node.as_str().unwrap())
}

fn sha512(data: &[u8]) -> [u8; 64] {
    Sha512::digest(data).into()
}

/// L1 — golden vectors: complete bytes for secrets, hashes and all four
/// journal layouts, straight from the independently generated golden file.
#[test]
fn l1_split_golden_vectors() {
    let g = golden();
    let f = fx();
    let w = wit();
    let chain = chain();

    // Constants agree with the generator's frozen constants.
    assert_eq!(AUTH_DOMAIN, b"MWID:EPIC:AUTHSECRET:v1\0");
    assert_eq!(AUTH_CREDENTIAL, b"MWID:EPIC:AUTHCRED:v1\0");
    assert_eq!(AUTH_INPUT_V2, b"MWID:EPIC:AUTHINPUT:v2\0");
    assert_eq!(AUTH_TX_V2, b"MWID:EPIC:AUTHTX:v2\0");
    assert_eq!(CUTTHROUGH_V3, b"MWID:EPIC:CUTTHROUGH:v3\0");
    assert_eq!(AUTH_CREDENTIAL.len(), 22);
    assert_eq!(AUTH_INPUT_V2.len(), 23);
    assert_eq!(AUTH_TX_V2.len(), 20);
    assert_eq!(CUTTHROUGH_V3.len(), 24);

    // Per-wallet derivation: auth_secret, h_auth, credential journal.
    for name in ["alice", "bob", "charlie"] {
        let root: [u8; 32] = bytes(&wallet(&w, name), "root_secret_hex");
        let c = record_c(&f, name);
        let p = record_p(&f, name);
        let secret = derive_auth_secret(&root, &c, &p);
        assert_eq!(
            secret.to_vec(),
            golden_hex(&g, &["wallets", name, "auth_secret_hex"]),
            "{name} auth_secret"
        );
        assert_eq!(
            auth_hash(&secret).to_vec(),
            golden_hex(&g, &["wallets", name, "h_auth_hex"]),
            "{name} h_auth"
        );
        let journal = credential_journal(
            &chain,
            AUTH_CREDENTIAL_GUEST_VERSION,
            record_features(&f, name),
            &c,
            &p,
            &auth_hash(&secret),
        );
        assert_eq!(
            journal.to_vec(),
            golden_hex(&g, &["wallets", name, "credential_journal_hex"]),
            "{name} credential journal"
        );
    }

    // Leaf journals: alice/T1 and bob/T2.
    let leaf_alice_t1 = authorize_input_v2_journal(
        &chain,
        AUTH_INPUT_V2_GUEST_VERSION,
        &tx_digest(&f, "t1"),
        &record_c(&f, "alice"),
        &record_p(&f, "alice"),
        &cred_image(),
    );
    assert_eq!(
        leaf_alice_t1.to_vec(),
        golden_hex(&g, &["leaf_journals", "alice_t1_hex"]),
        "alice/T1 leaf journal"
    );
    let leaf_bob_t2 = authorize_input_v2_journal(
        &chain,
        AUTH_INPUT_V2_GUEST_VERSION,
        &tx_digest(&f, "t2"),
        &record_c(&f, "bob"),
        &record_p(&f, "bob"),
        &cred_image(),
    );
    assert_eq!(
        leaf_bob_t2.to_vec(),
        golden_hex(&g, &["leaf_journals", "bob_t2_hex"]),
        "bob/T2 leaf journal"
    );

    // Transaction journals over the respective single leaf claims.
    let claims_t1 = claims_digest_v2(&[leaf_alice_t1]);
    assert_eq!(
        claims_t1.to_vec(),
        golden_hex(&g, &["claims_digest", "t1_hex"]),
        "t1 claims digest"
    );
    let tx1 = authorized_tx_v2_journal(
        &chain,
        AUTH_TX_V2_GUEST_VERSION,
        &tx_digest(&f, "t1"),
        &leaf_image(),
        &cred_image(),
        &claims_t1,
    );
    assert_eq!(
        tx1.to_vec(),
        golden_hex(&g, &["tx_journals", "t1_hex"]),
        "t1 tx journal"
    );
    let claims_t2 = claims_digest_v2(&[leaf_bob_t2]);
    let tx2 = authorized_tx_v2_journal(
        &chain,
        AUTH_TX_V2_GUEST_VERSION,
        &tx_digest(&f, "t2"),
        &leaf_image(),
        &cred_image(),
        &claims_t2,
    );
    assert_eq!(
        tx2.to_vec(),
        golden_hex(&g, &["tx_journals", "t2_hex"]),
        "t2 tx journal"
    );

    // Root journal over the full authenticated anchor set.
    let records: Vec<[u8; 98]> = ["alice", "bob", "charlie"]
        .into_iter()
        .map(|n| record(&f, n))
        .collect();
    let root = cutthrough_v3_journal(
        &chain,
        CUTTHROUGH_V3_GUEST_VERSION,
        &leaf_image(),
        &tx_image(),
        &cred_image(),
        &tx_digest(&f, "aggregate"),
        &anchor_set_digest(&records),
    );
    assert_eq!(
        root.to_vec(),
        golden_hex(&g, &["root_journal_hex"]),
        "root journal"
    );
}

/// L2 — journal layouts: exact field offsets, big-endian versions, exact
/// lengths 224/224/188/224.
#[test]
fn l2_journal_layouts() {
    assert_eq!(AUTH_CREDENTIAL_LEN, 224);
    assert_eq!(AUTH_INPUT_V2_LEN, 224);
    assert_eq!(AUTH_TX_V2_LEN, 188);
    assert_eq!(CUTTHROUGH_V3_LEN, 224);

    let g = golden();
    let f = fx();
    let chain = chain();

    // AUTHCRED:v1 — tag(22) || chain(32) || ver(8) || features(1) || C(33)
    //              || P(64) || h_auth(64).
    let cred = golden_hex(&g, &["wallets", "alice", "credential_journal_hex"]);
    assert_eq!(cred.len(), 224);
    assert_eq!(&cred[..22], AUTH_CREDENTIAL);
    assert_eq!(&cred[22..54], &chain[..]);
    assert_eq!(u64::from_be_bytes(cred[54..62].try_into().unwrap()), 1);
    assert_eq!(cred[62], record_features(&f, "alice"));
    assert_eq!(&cred[63..96], &record_c(&f, "alice")[..]);
    assert_eq!(&cred[96..160], &record_p(&f, "alice")[..]);
    assert_eq!(&cred[160..], &golden_hex(&g, &["wallets", "alice", "h_auth_hex"])[..]);

    // AUTHINPUT:v2 — tag(23) || chain(32) || ver(8) || effect(32) || C(33)
    //                || P(64) || cred_image(32).
    let leaf = golden_hex(&g, &["leaf_journals", "alice_t1_hex"]);
    assert_eq!(leaf.len(), 224);
    assert_eq!(&leaf[..23], AUTH_INPUT_V2);
    assert_eq!(&leaf[23..55], &chain[..]);
    assert_eq!(u64::from_be_bytes(leaf[55..63].try_into().unwrap()), 2);
    assert_eq!(&leaf[63..95], &tx_digest(&f, "t1")[..]);
    assert_eq!(&leaf[95..128], &record_c(&f, "alice")[..]);
    assert_eq!(&leaf[128..192], &record_p(&f, "alice")[..]);
    assert_eq!(&leaf[192..], &cred_image()[..]);

    // AUTHTX:v2 — tag(20) || chain(32) || ver(8) || effect(32) || leaf_image
    //             || cred_image || claims_digest(32).
    let txj = golden_hex(&g, &["tx_journals", "t1_hex"]);
    assert_eq!(txj.len(), 188);
    assert_eq!(&txj[..20], AUTH_TX_V2);
    assert_eq!(&txj[20..52], &chain[..]);
    assert_eq!(u64::from_be_bytes(txj[52..60].try_into().unwrap()), 2);
    assert_eq!(&txj[60..92], &tx_digest(&f, "t1")[..]);
    assert_eq!(&txj[92..124], &leaf_image()[..]);
    assert_eq!(&txj[124..156], &cred_image()[..]);
    assert_eq!(&txj[156..], &golden_hex(&g, &["claims_digest", "t1_hex"])[..]);

    // CUTTHROUGH:v3 — tag(24) || chain(32) || ver(8) || leaf_image || tx_image
    //                 || cred_image || agg_digest || anchor_set_digest.
    let rootj = golden_hex(&g, &["root_journal_hex"]);
    assert_eq!(rootj.len(), 224);
    assert_eq!(&rootj[..24], CUTTHROUGH_V3);
    assert_eq!(&rootj[24..56], &chain[..]);
    assert_eq!(u64::from_be_bytes(rootj[56..64].try_into().unwrap()), 3);
    assert_eq!(&rootj[64..96], &leaf_image()[..]);
    assert_eq!(&rootj[96..128], &tx_image()[..]);
    assert_eq!(&rootj[128..160], &cred_image()[..]);
    assert_eq!(&rootj[160..192], &tx_digest(&f, "aggregate")[..]);
    let records: Vec<[u8; 98]> = ["alice", "bob", "charlie"]
        .into_iter()
        .map(|n| record(&f, n))
        .collect();
    assert_eq!(&rootj[192..], &anchor_set_digest(&records)[..]);
}

/// L3 — happy path: credential + leaf + tx + root decisions succeed and the
/// leaf effect digest equals the fused leaf's digest for the same tx.
#[test]
fn l3_split_happy_path() {
    let g = golden();
    let f = fx();
    let w = wit();
    let chain = chain();
    let limits = Limits::default();
    let anchors = anchors(&f);

    for (name, tx_name) in [("alice", "t1"), ("bob", "t2")] {
        let rec = record(&f, name);
        let h_auth =
            authorize_credential(&witness(&w, name), &rec).expect("credential authorizes");
        assert_eq!(
            h_auth.to_vec(),
            golden_hex(&g, &["wallets", name, "h_auth_hex"]),
            "{name} h_auth via authorize_credential"
        );
        // Wrong claimed record rejects.
        let other = if name == "alice" { "bob" } else { "alice" };
        assert_eq!(
            authorize_credential(&witness(&w, name), &record(&f, other)),
            Err(CredError::ClaimMismatch),
            "{name} credential vs {other} record"
        );

        let presented: [u8; 64] = golden_hex(&g, &["wallets", name, "auth_secret_hex"])
            .try_into()
            .unwrap();
        let cred_journal = golden_hex(&g, &["wallets", name, "credential_journal_hex"]);
        let effect = authorize_input_v2(
            &presented,
            &cred_journal,
            &tx_bytes(&f, tx_name),
            &anchors,
            &limits,
            &chain,
        )
        .expect("leaf v2 authorizes");
        // Cross-check: identical digest to the fused leaf decision.
        let fused =
            authorize_input(&witness(&w, name), &rec, &tx_bytes(&f, tx_name), &anchors, &limits)
                .expect("fused leaf authorizes");
        assert_eq!(effect, fused, "{name}/{tx_name} effect digest parity");
        assert_eq!(effect, tx_digest(&f, tx_name), "{name}/{tx_name} fixture digest");
    }

    // Root tier: cut-through of the two txs under the v2/v3 images.
    let claim1: [u8; AUTH_TX_V2_LEN] = golden_hex(&g, &["tx_journals", "t1_hex"])
        .try_into()
        .unwrap();
    let claim2: [u8; AUTH_TX_V2_LEN] = golden_hex(&g, &["tx_journals", "t2_hex"])
        .try_into()
        .unwrap();
    let agg = cutthrough_v3(
        &tx_bytes(&f, "t1"),
        &tx_bytes(&f, "t2"),
        &anchors,
        &limits,
        &chain,
        &leaf_image(),
        &cred_image(),
        &claim1,
        &claim2,
    )
    .expect("root v3 authorizes");
    assert_eq!(agg, tx_digest(&f, "aggregate"), "root aggregate digest");

    // check_tx_claim_v2 accepts both well-formed claims.
    let e1 = epic_stark_logic::effect::parse_v2(
        &tx_bytes(&f, "t1"),
        &anchors,
        &limits,
    )
    .unwrap();
    check_tx_claim_v2(&claim1, &e1, &chain, &leaf_image(), &cred_image()).unwrap();
    let e2 = epic_stark_logic::effect::parse_v2(
        &tx_bytes(&f, "t2"),
        &anchors,
        &limits,
    )
    .unwrap();
    check_tx_claim_v2(&claim2, &e2, &chain, &leaf_image(), &cred_image()).unwrap();
}

/// L4 — wrong presented secret: flipped bit, zero-padded blind, another
/// output's secret, all-zero, and the h_auth itself — all reject.
#[test]
fn l4_wrong_presented_secret() {
    let g = golden();
    let f = fx();
    let limits = Limits::default();
    let anchors = anchors(&f);
    let chain = chain();
    let cred_journal = golden_hex(&g, &["wallets", "alice", "credential_journal_hex"]);
    let alice_secret: [u8; 64] = golden_hex(&g, &["wallets", "alice", "auth_secret_hex"])
        .try_into()
        .unwrap();
    let bob_secret: [u8; 64] = golden_hex(&g, &["wallets", "bob", "auth_secret_hex"])
        .try_into()
        .unwrap();
    let h_auth: [u8; 64] = golden_hex(&g, &["wallets", "alice", "h_auth_hex"])
        .try_into()
        .unwrap();
    let t1 = tx_bytes(&f, "t1");

    // Flipped last byte of the real secret.
    let mut flipped = alice_secret;
    flipped[63] ^= 1;
    assert_eq!(
        authorize_input_v2(&flipped, &cred_journal, &t1, &anchors, &limits, &chain),
        Err(InputV2Error::Presented)
    );

    // Zero-padded blinding factor (32-byte blind || 32 zero bytes).
    let blind = wallet(&wit(), "alice")["blind_hex"]
        .as_str()
        .unwrap()
        .to_string();
    let mut padded = [0u8; 64];
    padded[..32].copy_from_slice(&unhex(&blind)[..]);
    assert_eq!(
        authorize_input_v2(&padded, &cred_journal, &t1, &anchors, &limits, &chain),
        Err(InputV2Error::Presented)
    );

    // Another output's secret.
    assert_eq!(
        authorize_input_v2(&bob_secret, &cred_journal, &t1, &anchors, &limits, &chain),
        Err(InputV2Error::Presented)
    );

    // All-zero secret.
    assert_eq!(
        authorize_input_v2(&[0u8; 64], &cred_journal, &t1, &anchors, &limits, &chain),
        Err(InputV2Error::Presented)
    );

    // The h_auth itself (published hash is not the secret).
    assert_eq!(
        authorize_input_v2(&h_auth, &cred_journal, &t1, &anchors, &limits, &chain),
        Err(InputV2Error::Presented)
    );

    // Sanity: the real secret still authorizes (no false rejection).
    assert!(authorize_input_v2(
        &alice_secret,
        &cred_journal,
        &t1,
        &anchors,
        &limits,
        &chain
    )
    .is_ok());
}

/// L5 — credential-journal tampering: single-bit flip at every field
/// boundary rejects.
#[test]
fn l5_credential_journal_tampering() {
    let g = golden();
    let f = fx();
    let limits = Limits::default();
    let anchors = anchors(&f);
    let chain = chain();
    let t1 = tx_bytes(&f, "t1");
    let alice_secret: [u8; 64] = golden_hex(&g, &["wallets", "alice", "auth_secret_hex"])
        .try_into()
        .unwrap();

    // (offset, label, expected rejection)
    let cases: [(usize, &str, fn(&InputV2Error) -> bool); 7] = [
        (0, "tag", |e| *e == InputV2Error::Credential),
        (22, "chain", |e| *e == InputV2Error::Credential),
        (54, "version", |e| *e == InputV2Error::Credential),
        (62, "features", |e| *e == InputV2Error::Coverage),
        (63, "C", |e| *e == InputV2Error::Coverage),
        (96, "P", |e| *e == InputV2Error::InputAnchor),
        (160, "h_auth", |e| *e == InputV2Error::Presented),
    ];
    for (offset, label, expected) in cases {
        let mut journal = golden_hex(&g, &["wallets", "alice", "credential_journal_hex"]);
        journal[offset] ^= 1;
        let err = authorize_input_v2(
            &alice_secret,
            &journal,
            &t1,
            &anchors,
            &limits,
            &chain,
        )
        .expect_err(&format!("{label} flip must reject"));
        assert!(expected(&err), "{label} flip rejected as {err:?}");
    }
}

/// L6 — cross-tier structural invalidity: no v1 journal is accepted by any
/// v2/v3 check, and vice versa.
#[test]
fn l6_cross_tier_structural_invalidity() {
    let g = golden();
    let f = fx();
    let limits = Limits::default();
    let anchors = anchors(&f);
    let chain = chain();
    let t1 = tx_bytes(&f, "t1");
    let alice_secret: [u8; 64] = golden_hex(&g, &["wallets", "alice", "auth_secret_hex"])
        .try_into()
        .unwrap();

    // v1 AUTHINPUT journal (192 B) into authorize_input_v2: rejects.
    // Build a genuine v1 leaf journal and a zero-padded 224 B variant.
    let v1_journal = epic_stark_logic::authorized_input_journal(
        &chain,
        epic_stark_logic::AUTHORIZED_INPUT_GUEST_VERSION,
        &tx_digest(&f, "t1"),
        &record_c(&f, "alice"),
        &record_p(&f, "alice"),
    );
    assert_eq!(v1_journal.len(), 192);
    assert_eq!(
        authorize_input_v2(&alice_secret, &v1_journal, &t1, &anchors, &limits, &chain),
        Err(InputV2Error::Credential)
    );
    let mut padded = v1_journal.clone();
    padded.extend_from_slice(&[0u8; 32]);
    assert_eq!(
        authorize_input_v2(&alice_secret, &padded, &t1, &anchors, &limits, &chain),
        Err(InputV2Error::Credential)
    );

    // v2 leaf journal (224 B, first 192 B prefix) into fused authorize_tx:
    // the prefix carries the v2 tag, so the fused claim check rejects.
    let v2_leaf: [u8; AUTH_INPUT_V2_LEN] =
        golden_hex(&g, &["leaf_journals", "alice_t1_hex"]).try_into().unwrap();
    let prefix: [u8; epic_stark_logic::AUTHORIZED_INPUT_LEN] = v2_leaf[..192].try_into().unwrap();
    assert_eq!(
        authorize_tx(&t1, &anchors, &limits, &chain, &[prefix]),
        Err(AuthTxError::Claim)
    );

    // v1 tx claim (156 B AUTHTX:v1, zero-padded to 188 B) into
    // check_tx_claim_v2: rejects.
    let v1_tx = epic_stark_logic::authorized_tx_journal(
        &chain,
        epic_stark_logic::AUTHORIZED_TX_GUEST_VERSION,
        &tx_digest(&f, "t1"),
        &leaf_image(),
        &claims_digest_v2(&[v2_leaf]),
    );
    assert_eq!(v1_tx.len(), epic_stark_logic::AUTHORIZED_TX_LEN);
    let mut padded_claim = [0u8; AUTH_TX_V2_LEN];
    padded_claim[..156].copy_from_slice(&v1_tx);
    let e1 = epic_stark_logic::effect::parse_v2(&t1, &anchors, &limits).unwrap();
    assert_eq!(
        check_tx_claim_v2(&padded_claim, &e1, &chain, &leaf_image(), &cred_image()),
        Err(CutthroughV3Error::Claim)
    );

    // Fused root journal (CUTTHROUGH:v2, 192 B) vs the v3 expectation:
    // different tag, different length — byte-inequality holds structurally.
    let v2_root = cutthrough_journal(
        &chain,
        epic_stark_logic::CUTTHROUGH_GUEST_VERSION,
        &leaf_image(),
        &tx_image(),
        &tx_digest(&f, "aggregate"),
        &anchor_set_digest(&["alice", "bob", "charlie"].map(|n| record(&f, n))),
    );
    assert_eq!(v2_root.len(), 192);
    let v3_root = golden_hex(&g, &["root_journal_hex"]);
    assert_ne!(v2_root, v3_root);
    assert_eq!(&v2_root[..24], epic_stark_logic::CUTTHROUGH);
    assert_eq!(&v3_root[..24], CUTTHROUGH_V3);
}

/// L7 — coverage: duplicate `(features, C)`, absent `(features, C)`, and
/// anchor mismatch all reject (mirror of the fused tier's semantics).
#[test]
fn l7_coverage() {
    let g = golden();
    let f = fx();
    let limits = Limits::default();
    let anchors = anchors(&f);
    let chain = chain();
    let t1 = tx_bytes(&f, "t1");

    let leaf_alice_t1: [u8; AUTH_INPUT_V2_LEN] =
        golden_hex(&g, &["leaf_journals", "alice_t1_hex"]).try_into().unwrap();

    // Duplicate (features, C): the same leaf claimed twice.
    assert_eq!(
        authorize_tx_v2(&t1, &anchors, &limits, &chain, &cred_image(), &[leaf_alice_t1, leaf_alice_t1]),
        Err(AuthTxV2Error::Coverage)
    );

    // Absent (features, C): no claims at all.
    assert_eq!(
        authorize_tx_v2(&t1, &anchors, &limits, &chain, &cred_image(), &[]),
        Err(AuthTxV2Error::Coverage)
    );

    // Absent: a well-formed claim whose (C, P) is not an input of this tx.
    let foreign = authorize_input_v2_journal(
        &chain,
        AUTH_INPUT_V2_GUEST_VERSION,
        &tx_digest(&f, "t1"),
        &record_c(&f, "bob"),
        &record_p(&f, "bob"),
        &cred_image(),
    );
    assert_eq!(
        authorize_tx_v2(&t1, &anchors, &limits, &chain, &cred_image(), &[foreign]),
        Err(AuthTxV2Error::Coverage)
    );

    // Anchor/P mismatch: claim with bob's P under alice's C.
    let wrong_p = authorize_input_v2_journal(
        &chain,
        AUTH_INPUT_V2_GUEST_VERSION,
        &tx_digest(&f, "t1"),
        &record_c(&f, "alice"),
        &record_p(&f, "bob"),
        &cred_image(),
    );
    assert_eq!(
        authorize_tx_v2(&t1, &anchors, &limits, &chain, &cred_image(), &[wrong_p]),
        Err(AuthTxV2Error::Coverage)
    );

    // A claim committed to a different credential image rejects at the tx tier.
    let mut rogue_cred_image = cred_image();
    rogue_cred_image[0] ^= 1;
    assert_eq!(
        authorize_tx_v2(&t1, &anchors, &limits, &chain, &rogue_cred_image, &[leaf_alice_t1]),
        Err(AuthTxV2Error::Claim)
    );

    // Leaf-tier anchor mismatch: self-consistent credential journal carrying a
    // wrong P (presented secret hashes to the journal's own h_auth).
    let mut wrong_p_journal =
        golden_hex(&g, &["wallets", "alice", "credential_journal_hex"]);
    wrong_p_journal[96..160].copy_from_slice(&record_p(&f, "bob"));
    let zero_secret = [0u8; 64];
    wrong_p_journal[160..].copy_from_slice(&sha512(&zero_secret));
    assert_eq!(
        authorize_input_v2(&zero_secret, &wrong_p_journal, &t1, &anchors, &limits, &chain),
        Err(InputV2Error::InputAnchor)
    );
}

/// L8 — output specificity: same root, different `(C, P)` yields a different
/// secret; `AUTH_DOMAIN != DOMAIN`; message-order swap rejects.
#[test]
fn l8_output_specificity() {
    let f = fx();
    let w = wit();
    let root: [u8; 32] = bytes(&wallet(&w, "alice"), "root_secret_hex");

    let ca = record_c(&f, "alice");
    let pa = record_p(&f, "alice");
    let cb = record_c(&f, "bob");
    let pb = record_p(&f, "bob");

    let secret_a = derive_auth_secret(&root, &ca, &pa);
    let secret_b = derive_auth_secret(&root, &cb, &pb);
    assert_ne!(secret_a, secret_b, "same root, different outputs");
    assert_ne!(derive_auth_secret(&root, &ca, &pb), secret_a, "swapped P");
    assert_ne!(derive_auth_secret(&root, &cb, &pa), secret_b, "swapped C");

    // Domain separation against the v1 anchor domain.
    assert_ne!(AUTH_DOMAIN, DOMAIN);
    assert_eq!(AUTH_DOMAIN.len(), 24);
    assert_eq!(DOMAIN.len(), 32);

    // Message-order swap: C ‖ AUTH_DOMAIN ‖ P is not the canonical order.
    let mut swapped_msg = Vec::new();
    swapped_msg.extend_from_slice(&ca);
    swapped_msg.extend_from_slice(AUTH_DOMAIN);
    swapped_msg.extend_from_slice(&pa);
    let mut mac = Hmac::<Sha512>::new_from_slice(&root).unwrap();
    mac.update(&swapped_msg);
    let swapped = mac.finalize().into_bytes();
    assert_ne!(&swapped[..], &secret_a[..], "message-order swap");

    // AUTH_DOMAIN ‖ C ‖ P (canonical) must equal derive_auth_secret.
    let mut canonical_msg = Vec::new();
    canonical_msg.extend_from_slice(AUTH_DOMAIN);
    canonical_msg.extend_from_slice(&ca);
    canonical_msg.extend_from_slice(&pa);
    let mut mac = Hmac::<Sha512>::new_from_slice(&root).unwrap();
    mac.update(&canonical_msg);
    let canonical = mac.finalize().into_bytes();
    assert_eq!(&canonical[..], &secret_a[..], "canonical order");
}

/// L9 — publication sanity: the published hash is not the blinding factor's,
/// not of the commitment/anchor pair, and not the secret itself.
#[test]
fn l9_publication_sanity() {
    let g = golden();
    let f = fx();
    let w = wit();

    for name in ["alice", "bob", "charlie"] {
        let secret: [u8; 64] = golden_hex(&g, &["wallets", name, "auth_secret_hex"])
            .try_into()
            .unwrap();
        let h_auth: [u8; 64] = golden_hex(&g, &["wallets", name, "h_auth_hex"])
            .try_into()
            .unwrap();
        let witness = witness(&w, name);
        let c = record_c(&f, name);
        let p = record_p(&f, name);

        assert_ne!(h_auth, sha512(&witness.blind), "{name}: h_auth vs blind");
        let mut cp = Vec::new();
        cp.extend_from_slice(&c);
        cp.extend_from_slice(&p);
        assert_ne!(h_auth, sha512(&cp), "{name}: h_auth vs C‖P");
        assert_ne!(h_auth, secret, "{name}: h_auth vs secret");
    }
}
