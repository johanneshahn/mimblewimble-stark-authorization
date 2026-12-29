//! Task 5 integration tests: simulated consensus direct block import for the
//! credential-split (v2/v3) chain.
//!
//! The validator is included via `#[path]` so these tests exercise exactly the
//! code the `split-validate` demo runs. Fast tests use the pure `reconstruct`
//! plus the seal-stripped synthetic root wire (`cutthrough-v3-synthetic.json`)
//! and runtime journal swaps; the real-receipt tests are `#[ignore]`d and
//! require the artifacts in `target/cutthrough-demo-split` (built by
//! `split-credentials` → `split-leaves` → `split-txs` → `split-root`).
//!
//! The G3 regression (`split_rejects_unapproved_credential`) proves the full
//! rogue chain under the test-only `rogue_credential` guest and shows the
//! validator rejects it purely on credential-image approval.

#[path = "../src/cutthrough/validator.rs"]
mod validator;

use bincode::Options;
use epic_stark_logic::{
    anchor_set_digest, auth_hash, cutthrough_journal, cutthrough_v3_journal,
    CUTTHROUGH_GUEST_VERSION, CUTTHROUGH_V3_GUEST_VERSION,
};
use risc0_zkvm::sha::{Impl, Sha256};
use risc0_zkvm::{Digest, InnerReceipt, Prover, Receipt};
use serde_json::Value;
use std::path::PathBuf;
use validator::{
    ApprovedImages, AuthenticatedUtxos, Context, FinalEffect, Tier, ValidationError,
};

const FIXTURE: &str = include_str!("../../../vectors/cutthrough-v1.json");
/// Seal-stripped synthetic wire of the real split root receipt: the journal is
/// genuine, the seal is empty, so `Receipt::verify` cannot succeed — the fast
/// tests exercise journal equality and reconstruction only.
const SYNTHETIC: &str = include_str!("../../../vectors/cutthrough-v3-synthetic.json");
/// Research chain identifier, mirroring `cutthrough::CHAIN`.
const CHAIN: [u8; 32] = [0x42; 32];
/// Attacker-chosen "authorization secret" for the G3 rogue chain.
const ATTACKER_SECRET: [u8; 64] = [7u8; 64];

fn fixture() -> Value {
    serde_json::from_str(FIXTURE).unwrap()
}
fn synthetic() -> Value {
    serde_json::from_str(SYNTHETIC).unwrap()
}
fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}
fn tx(name: &str) -> Vec<u8> {
    unhex(fixture()[name]["bytes_hex"].as_str().unwrap())
}
fn record(name: &str) -> Vec<u8> {
    unhex(fixture()["protected_records"][name]["record"].as_str().unwrap())
}
fn record98(name: &str) -> [u8; 98] {
    record(name).try_into().expect("record is 98 bytes")
}
/// Canonical record key: the leading `features(1) || C(33)`.
fn key_of(name: &str) -> [u8; 34] {
    let mut k = [0u8; 34];
    k.copy_from_slice(&record(name)[..34]);
    k
}
/// The wallet that spends `tx_name` in the fixture (alice → t1, bob → t2).
fn wallet_of(tx_name: &str) -> &'static str {
    match tx_name {
        "t1" => "alice",
        "t2" => "bob",
        _ => panic!("fixture transaction"),
    }
}
/// The fixture's full authenticated anchor set: alice, bob, charlie.
fn anchor_records() -> Vec<[u8; 98]> {
    ["alice", "bob", "charlie"]
        .iter()
        .map(|n| record98(n))
        .collect()
}
fn anchors_bytes() -> Vec<u8> {
    anchor_records().iter().flat_map(|r| r.iter().copied()).collect()
}
fn artifact(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target/cutthrough-demo-split")
        .join(name)
}
fn read_artifact(name: &str) -> Vec<u8> {
    std::fs::read(artifact(name))
        .unwrap_or_else(|e| panic!("artifact missing (run the split chain first): {e}"))
}
fn guest_elf(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../guest/target/riscv32im-risc0-zkvm-elf/release")
        .join(name)
}
fn codec() -> impl Options {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(validator::MAX_PROOF_BYTES as u64)
        .reject_trailing_bytes()
}

fn digest32(d: &Digest) -> &[u8; 32] {
    d.as_bytes().try_into().expect("digest is 32 bytes")
}
fn image_of(elf_name: &str) -> Digest {
    let elf = std::fs::read(guest_elf(elf_name)).expect("guest ELF (run build_guest.sh)");
    let program =
        risc0_binfmt::ProgramBinary::new(&elf, risc0_zkos_v1compat::V1COMPAT_ELF).encode();
    risc0_zkvm::compute_image_id(&program).expect("compute image id")
}
fn leaf_image() -> Digest {
    image_of("auth_input_v2")
}
fn tx_image() -> Digest {
    image_of("authorized_tx_v2")
}
fn root_image() -> Digest {
    image_of("cutthrough_v3")
}
fn credential_image() -> Digest {
    image_of("auth_credential")
}
fn rogue_image() -> Digest {
    image_of("rogue_credential")
}

fn split_context() -> Context {
    Context {
        chain_id: CHAIN,
        guest_version: CUTTHROUGH_V3_GUEST_VERSION,
        tier: Tier::Split,
    }
}
fn fused_context() -> Context {
    Context {
        chain_id: CHAIN,
        guest_version: CUTTHROUGH_GUEST_VERSION,
        tier: Tier::Fused,
    }
}
fn split_images() -> ApprovedImages {
    ApprovedImages {
        leaf: leaf_image(),
        tx: tx_image(),
        root: root_image(),
        credential: credential_image(),
    }
}
fn fused_images() -> ApprovedImages {
    ApprovedImages {
        leaf: image_of("authorized_input"),
        tx: image_of("authorized_tx"),
        root: image_of("cutthrough"),
        credential: Digest::ZERO,
    }
}
fn final_effect() -> FinalEffect {
    FinalEffect {
        tx1: tx("t1"),
        tx2: tx("t2"),
        aggregate: unhex(fixture()["aggregate"]["bytes_hex"].as_str().unwrap()),
    }
}
fn utxos(names: &[&str]) -> AuthenticatedUtxos {
    AuthenticatedUtxos {
        records: names.iter().map(|n| record98(n)).collect(),
    }
}
fn full_utxos() -> AuthenticatedUtxos {
    utxos(&["alice", "bob", "charlie"])
}

/// The approved split root statement, reconstructed through the logic crate's
/// v3 journal builder from the frozen fixture and the approved guest images.
fn expected_split_journal() -> Vec<u8> {
    cutthrough_v3_journal(
        &CHAIN,
        CUTTHROUGH_V3_GUEST_VERSION,
        digest32(&leaf_image()),
        digest32(&tx_image()),
        digest32(&credential_image()),
        digest32(&Impl::hash_bytes(&final_effect().aggregate)),
        &anchor_set_digest(&anchor_records()),
    )
    .to_vec()
}

/// Independent public expectation for a v2 spend-leaf receipt:
/// tag || chain || version || SHA-256(tx) || C || P || cred_image.
fn expected_leaf_v2(tx_name: &str) -> Vec<u8> {
    let r = record(wallet_of(tx_name));
    let mut bytes = b"MWID:EPIC:AUTHINPUT:v2\0".to_vec();
    bytes.extend(CHAIN);
    bytes.extend(2u64.to_be_bytes());
    bytes.extend(unhex(fixture()[tx_name]["sha256_hex"].as_str().unwrap()));
    bytes.extend(&r[1..34]); // C
    bytes.extend(&r[34..98]); // P
    bytes.extend(credential_image().as_bytes());
    assert_eq!(bytes.len(), 224);
    bytes
}

/// Independent public expectation for a v2 transaction receipt:
/// tag || chain || version || SHA-256(tx) || leaf_image || cred_image
/// || SHA-256(leaf journal).
fn expected_tx_v2(tx_name: &str) -> Vec<u8> {
    let mut bytes = b"MWID:EPIC:AUTHTX:v2\0".to_vec();
    bytes.extend(CHAIN);
    bytes.extend(2u64.to_be_bytes());
    bytes.extend(unhex(fixture()[tx_name]["sha256_hex"].as_str().unwrap()));
    bytes.extend(leaf_image().as_bytes());
    bytes.extend(credential_image().as_bytes());
    bytes.extend(Impl::hash_bytes(&expected_leaf_v2(tx_name)).as_bytes());
    assert_eq!(bytes.len(), 188);
    bytes
}

/// Independent public expectation for the v3 root journal, assembled by hand
/// (the logic builder is cross-checked against it in the fast tests).
fn expected_root_v3() -> Vec<u8> {
    let mut bytes = b"MWID:EPIC:CUTTHROUGH:v3\0".to_vec();
    bytes.extend(CHAIN);
    bytes.extend(3u64.to_be_bytes());
    bytes.extend(leaf_image().as_bytes());
    bytes.extend(tx_image().as_bytes());
    bytes.extend(credential_image().as_bytes());
    bytes.extend(Impl::hash_bytes(&final_effect().aggregate).as_bytes());
    bytes.extend(anchor_set_digest(&anchor_records()));
    assert_eq!(bytes.len(), 224);
    bytes
}

/// The fused v2 root statement under the approved fused images — what a fused
/// node expects, and what the split context must reject.
fn expected_fused_journal(images: &ApprovedImages) -> Vec<u8> {
    cutthrough_journal(
        &CHAIN,
        CUTTHROUGH_GUEST_VERSION,
        digest32(&images.leaf),
        digest32(&images.tx),
        digest32(&Impl::hash_bytes(&final_effect().aggregate)),
        &anchor_set_digest(&anchor_records()),
    )
}

/// Verify a proven receipt under its actual image and the expected journal.
fn verify_receipt(receipt: &Receipt, image: Digest, journal: &[u8]) {
    assert!(
        matches!(receipt.inner, InnerReceipt::Succinct(_)),
        "succinct STARK only"
    );
    assert_eq!(receipt.journal.bytes, journal);
    receipt
        .verify(image)
        .expect("receipt must verify under its actual image");
}

/// Prove one guest run and return the succinct receipt.
fn prove(elf_name: &str, stdin: &[u8], assumptions: &[Receipt]) -> Receipt {
    let elf = std::fs::read(guest_elf(elf_name)).expect("guest ELF (run build_guest.sh)");
    let program =
        risc0_binfmt::ProgramBinary::new(&elf, risc0_zkos_v1compat::V1COMPAT_ELF).encode();
    let mut builder = risc0_zkvm::ExecutorEnv::builder();
    builder.write_slice(stdin);
    for r in assumptions {
        builder.add_assumption(r.clone());
    }
    risc0_zkvm::LocalProver::new("local")
        .prove_with_opts(
            builder.build().unwrap(),
            &program,
            &risc0_zkvm::ProverOpts::succinct(),
        )
        .expect("proving must succeed")
        .receipt
}

// ---------------------------------------------------------------------------
// Fast tests: the synthetic root wire pins the split root statement.
// ---------------------------------------------------------------------------

#[test]
fn synthetic_fixture_pins_the_split_root_journal() {
    let wire = unhex(synthetic()["wire_hex"].as_str().unwrap());
    let receipt: Receipt = codec().deserialize(&wire).unwrap();
    assert!(matches!(receipt.inner, InnerReceipt::Succinct(_)));
    assert_eq!(receipt.journal.bytes, expected_split_journal());
    assert_eq!(receipt.journal.bytes, expected_root_v3());
    assert_eq!(
        hex::encode(&receipt.journal.bytes),
        synthetic()["journal_hex"].as_str().unwrap(),
        "stored journal matches the independently reconstructed statement"
    );
}

#[test]
fn split_context_rejects_a_fused_root_journal() {
    // Cross-tier structural invalidity: the fused v2 root journal (192 B)
    // spliced into an otherwise-valid wire must be rejected by the split
    // context (tag, version, and length all differ).
    let wire = unhex(synthetic()["wire_hex"].as_str().unwrap());
    let mut receipt: Receipt = codec().deserialize(&wire).unwrap();
    receipt.journal.bytes = expected_fused_journal(&fused_images());
    let spliced = codec().serialize(&receipt).unwrap();
    let err = validator::validate_candidate(
        &split_context(),
        &final_effect(),
        &spliced,
        &full_utxos(),
        &split_images(),
    )
    .expect_err("split context must reject a fused v2 journal");
    assert_eq!(err, ValidationError::Journal);
}

#[test]
fn fused_context_rejects_the_split_root_wire() {
    // ... and vice versa: the v3 wire must not satisfy the fused context.
    let wire = unhex(synthetic()["wire_hex"].as_str().unwrap());
    let err = validator::validate_candidate(
        &fused_context(),
        &final_effect(),
        &wire,
        &full_utxos(),
        &fused_images(),
    )
    .expect_err("fused context must reject a v3 root wire");
    assert_eq!(err, ValidationError::Journal);
}

#[test]
fn split_context_rejects_a_substituted_credential_image() {
    // Review focus: the root journal pins the credential guest image. A
    // validator that approved a different credential image (here the rogue
    // guest's) computes a different expected journal and rejects.
    let wire = unhex(synthetic()["wire_hex"].as_str().unwrap());
    let mut images = split_images();
    images.credential = rogue_image();
    let err = validator::validate_candidate(
        &split_context(),
        &final_effect(),
        &wire,
        &full_utxos(),
        &images,
    )
    .expect_err("a substituted credential image must be rejected");
    assert_eq!(err, ValidationError::Journal);
}

#[test]
fn control_seal_stripped_wire_fails_as_journal_under_wrong_image() {
    // Check-order control: risc0-zkvm verifies the seal before comparing the
    // claim against the expected image, so a seal-stripped wire surfaces as
    // Journal even when the wrong root image is supplied. The image-
    // substitution mapping (ClaimDigestMismatch -> Image) is only observable
    // with a genuine seal; it is pinned by the ignored real-artifact test
    // `real_split_import_wrong_root_image_is_rejected`.
    let wire = unhex(synthetic()["wire_hex"].as_str().unwrap());
    let mut images = split_images();
    images.root = images.leaf;
    let err = validator::validate_candidate(
        &split_context(),
        &final_effect(),
        &wire,
        &full_utxos(),
        &images,
    )
    .expect_err("the seal-stripped wire must fail verification");
    assert_eq!(err, ValidationError::Journal);
}

#[test]
fn synthetic_wire_fails_seal_verification() {
    // The synthetic wire carries a genuine journal but an empty seal: with
    // every approved image correct, journal equality passes and the failure
    // must come from proof verification (Journal), proving the fixture is
    // genuinely unprovable and the check order is journal-first.
    let wire = unhex(synthetic()["wire_hex"].as_str().unwrap());
    let err = validator::validate_candidate(
        &split_context(),
        &final_effect(),
        &wire,
        &full_utxos(),
        &split_images(),
    )
    .expect_err("the seal-stripped wire must fail verification");
    assert_eq!(err, ValidationError::Journal);
}

// ---------------------------------------------------------------------------
// Fast tests: pure reconstruction is tier-agnostic (same fixture effects).
// ---------------------------------------------------------------------------

#[test]
fn reconstruct_classifies_external_and_intermediate() {
    let recon = validator::reconstruct(&final_effect(), &full_utxos()).unwrap();
    assert_eq!(recon.external, vec![key_of("alice")]);
    assert_eq!(recon.intermediate, vec![key_of("bob")]);
}

#[test]
fn reconstruct_missing_external_anchor_is_coverage_failure() {
    let err = validator::reconstruct(&final_effect(), &utxos(&["bob", "charlie"]))
        .expect_err("missing external anchor must be rejected");
    assert_eq!(err, ValidationError::Coverage);
}

#[test]
fn reconstruct_hidden_intermediate_spend_is_rejected() {
    let err = validator::reconstruct(&final_effect(), &utxos(&["alice", "charlie"]))
        .expect_err("hidden intermediate spend must be rejected");
    assert_eq!(err, ValidationError::Coverage);
}

// ---------------------------------------------------------------------------
// Real-receipt tests. Require the artifacts in target/cutthrough-demo-split
// and the guest ELFs; run with `-- <name> --ignored`.
// ---------------------------------------------------------------------------

#[test]
#[ignore = "requires real split root receipt artifact"]
fn real_split_import_accepts() {
    let wire = read_artifact("root");
    validator::validate_candidate(
        &split_context(),
        &final_effect(),
        &wire,
        &full_utxos(),
        &split_images(),
    )
    .expect("honest split direct import must be accepted");
    let recon = validator::reconstruct(&final_effect(), &full_utxos()).unwrap();
    assert_eq!(recon.external, vec![key_of("alice")]);
    assert_eq!(recon.intermediate, vec![key_of("bob")]);
}

#[test]
#[ignore = "requires real split root receipt artifact"]
fn real_split_import_wrong_root_image_is_rejected() {
    // The journal matches (the root image is not part of it), so the failure
    // must surface as an image-substitution error, not as Journal.
    let mut images = split_images();
    images.root = images.leaf;
    let wire = read_artifact("root");
    let err = validator::validate_candidate(
        &split_context(),
        &final_effect(),
        &wire,
        &full_utxos(),
        &images,
    )
    .expect_err("root must not verify under the leaf image");
    assert_eq!(err, ValidationError::Image);
}

#[test]
#[ignore = "requires real split root receipt artifact"]
fn real_split_import_journal_tamper_is_rejected() {
    // Last byte: inside the v3 anchor-set digest region.
    let wire = read_artifact("root");
    let mut receipt: Receipt = codec().deserialize(&wire).unwrap();
    let last = receipt.journal.bytes.len() - 1;
    receipt.journal.bytes[last] ^= 1;
    let tampered = codec().serialize(&receipt).unwrap();
    let err = validator::validate_candidate(
        &split_context(),
        &final_effect(),
        &tampered,
        &full_utxos(),
        &split_images(),
    )
    .expect_err("tampered journal must be rejected");
    assert_eq!(err, ValidationError::Journal);
}

#[test]
#[ignore = "requires real split root receipt artifact"]
fn real_split_import_missing_bob_is_rejected() {
    // Bob's anchor record is committed into the v3 anchor-set digest: a node
    // that does not authenticate it computes a different expected journal and
    // the receipt is rejected at journal equality (Journal).
    let wire = read_artifact("root");
    let err = validator::validate_candidate(
        &split_context(),
        &final_effect(),
        &wire,
        &utxos(&["alice", "charlie"]),
        &split_images(),
    )
    .expect_err("missing Bob anchor must be rejected");
    assert_eq!(err, ValidationError::Journal);
}

#[test]
#[ignore = "requires real split root receipt artifact"]
fn real_split_import_corrupted_proof_is_rejected() {
    let mut wire = read_artifact("root");
    let mid = wire.len() / 2;
    wire[mid] ^= 1;
    let err = validator::validate_candidate(
        &split_context(),
        &final_effect(),
        &wire,
        &full_utxos(),
        &split_images(),
    );
    assert!(err.is_err(), "corrupted proof must be rejected");
}

#[test]
#[ignore = "proves a v3 root receipt (~40 s) under an extended anchor set"]
fn real_split_import_under_extended_anchor_set_is_rejected() {
    // Soundness regression (anchor-set binding, v3): the root journal must
    // commit to the exact anchor set the receipt was proven under. A receipt
    // proven with one extra, unused anchor record must not validate against
    // authenticated state that lacks that record.
    let tx_receipts: Vec<Receipt> = ["tx-t1", "tx-t2"]
        .iter()
        .map(|name| codec().deserialize(&read_artifact(name)).unwrap())
        .collect();
    let claims: Vec<Vec<u8>> = tx_receipts
        .iter()
        .map(|r| r.journal.bytes.clone())
        .collect();
    // One extra record with a novel key: no candidate transaction references
    // it, so guest parsing is unaffected and the guest still proves.
    let mut extra = record98("charlie");
    extra[10] ^= 1;
    let records: Vec<[u8; 98]> =
        vec![record98("alice"), record98("bob"), record98("charlie"), extra];
    let t1 = tx("t1");
    let t2 = tx("t2");
    let mut bytes = Vec::new();
    bytes.extend(CHAIN);
    bytes.extend(leaf_image().as_bytes());
    bytes.extend(tx_image().as_bytes());
    bytes.extend(credential_image().as_bytes());
    bytes.extend((t1.len() as u64).to_be_bytes());
    bytes.extend(&t1);
    bytes.extend((t2.len() as u64).to_be_bytes());
    bytes.extend(&t2);
    let a: Vec<u8> = records.iter().flat_map(|r| r.iter().copied()).collect();
    bytes.extend((a.len() as u64).to_be_bytes());
    bytes.extend(&a);
    bytes.extend(&claims[0]);
    bytes.extend(&claims[1]);
    let receipt = prove("cutthrough_v3", &bytes, &tx_receipts);
    // The guest proves the extended anchor set into the journal digest.
    assert_eq!(receipt.journal.bytes.len(), 224);
    let wire = codec().serialize(&receipt).unwrap();
    let err = validator::validate_candidate(
        &split_context(),
        &final_effect(),
        &wire,
        &full_utxos(),
        &split_images(),
    )
    .expect_err("a receipt proven under an extended anchor set must be rejected");
    assert_eq!(err, ValidationError::Journal);
    // The same receipt is valid for exactly the anchor set it was proven
    // under: binding is exact, not merely restrictive.
    let mut extended = full_utxos();
    extended.records.push(extra);
    validator::validate_candidate(
        &split_context(),
        &final_effect(),
        &wire,
        &extended,
        &split_images(),
    )
    .expect("the receipt must validate against its own anchor set");
}

#[test]
#[ignore = "proves the full rogue credential chain (~150 s)"]
fn split_rejects_unapproved_credential() {
    // G3, the split's soundness keystone: a complete proof chain forged under
    // the test-only `rogue_credential` guest — every receipt a genuine,
    // verifying succinct STARK — must be rejected by the validator purely
    // because the credential image is not approved.
    let wire = read_artifact("root");
    validator::validate_candidate(
        &split_context(),
        &final_effect(),
        &wire,
        &full_utxos(),
        &split_images(),
    )
    .expect("the honest split import must validate first");

    let rogue = rogue_image();
    let secret = ATTACKER_SECRET;
    let mut forged_tx_journals = Vec::new();
    let mut root_assumptions = Vec::new();
    for (wallet, tx_name) in [("alice", "t1"), ("bob", "t2")] {
        let r = record(wallet);
        let t = tx(tx_name);
        let a = anchors_bytes();

        // (1) Rogue credential: a well-formed AUTHCRED:v1 journal with
        // h_auth = SHA512(attacker secret) for any (C, P). No wallet
        // derivation ran; the guest verifies no assumption.
        let mut stdin = Vec::new();
        stdin.extend(CHAIN);
        stdin.push(r[0]); // features
        stdin.extend(&r[1..34]); // C
        stdin.extend(&r[34..98]); // P
        stdin.extend(secret);
        assert_eq!(stdin.len(), 194);
        let cred = prove("rogue_credential", &stdin, &[]);
        let mut forged_cred = b"MWID:EPIC:AUTHCRED:v1\0".to_vec();
        forged_cred.extend(CHAIN);
        forged_cred.extend(1u64.to_be_bytes());
        forged_cred.extend(&r); // features || C || P
        forged_cred.extend(auth_hash(&secret));
        assert_eq!(forged_cred.len(), 224);
        verify_receipt(&cred, rogue, &forged_cred);

        // (2) Rogue leaf: the presented secret matches the forged h_auth and
        // the credential assumption is keyed by (rogue image, forged journal)
        // — the leaf tier only checks journal shape and SHA-512 knowledge.
        let mut stdin = Vec::new();
        stdin.extend(secret);
        stdin.extend(CHAIN);
        stdin.extend(rogue.as_bytes());
        stdin.extend(&forged_cred);
        stdin.extend((t.len() as u64).to_be_bytes());
        stdin.extend(&t);
        stdin.extend((a.len() as u64).to_be_bytes());
        stdin.extend(&a);
        let leaf = prove("auth_input_v2", &stdin, &[cred]);
        let mut forged_leaf = expected_leaf_v2(tx_name);
        forged_leaf[192..].copy_from_slice(rogue.as_bytes());
        verify_receipt(&leaf, leaf_image(), &forged_leaf);

        // (3) Rogue transaction: the claim pins the rogue credential image;
        // the leaf assumption is keyed by (leaf image, forged leaf journal).
        let mut stdin = Vec::new();
        stdin.extend(CHAIN);
        stdin.extend(leaf_image().as_bytes());
        stdin.extend(rogue.as_bytes());
        stdin.extend((t.len() as u64).to_be_bytes());
        stdin.extend(&t);
        stdin.extend((a.len() as u64).to_be_bytes());
        stdin.extend(&a);
        stdin.extend(1u64.to_be_bytes()); // one claim
        stdin.extend(&forged_leaf);
        let tx_receipt = prove("authorized_tx_v2", &stdin, &[leaf]);
        let mut forged_tx = expected_tx_v2(tx_name);
        forged_tx[124..156].copy_from_slice(rogue.as_bytes()); // cred image
        forged_tx[156..188]
            .copy_from_slice(Impl::hash_bytes(&forged_leaf).as_bytes());
        verify_receipt(&tx_receipt, tx_image(), &forged_tx);

        forged_tx_journals.push(forged_tx);
        root_assumptions.push(tx_receipt);
    }

    // (4) Rogue root: stdin pins the rogue credential image and both claims
    // are the forged transaction journals.
    let t1 = tx("t1");
    let t2 = tx("t2");
    let a = anchors_bytes();
    let mut stdin = Vec::new();
    stdin.extend(CHAIN);
    stdin.extend(leaf_image().as_bytes());
    stdin.extend(tx_image().as_bytes());
    stdin.extend(rogue.as_bytes());
    stdin.extend((t1.len() as u64).to_be_bytes());
    stdin.extend(&t1);
    stdin.extend((t2.len() as u64).to_be_bytes());
    stdin.extend(&t2);
    stdin.extend((a.len() as u64).to_be_bytes());
    stdin.extend(&a);
    stdin.extend(&forged_tx_journals[0]);
    stdin.extend(&forged_tx_journals[1]);
    let root = prove("cutthrough_v3", &stdin, &root_assumptions);
    let mut forged_root = expected_root_v3();
    forged_root[128..160].copy_from_slice(rogue.as_bytes()); // cred image
    verify_receipt(&root, root_image(), &forged_root);

    // The forged root journal differs from the approved statement exactly in
    // the credential-image field: every other byte is identical.
    let honest = expected_root_v3();
    assert_eq!(forged_root.len(), honest.len());
    assert_eq!(&forged_root[..128], &honest[..128]);
    assert_eq!(&forged_root[160..], &honest[160..]);
    assert_ne!(&forged_root[128..160], &honest[128..160]);

    // The validator rejects the rogue chain under the approved images: the
    // expected journal pins the approved credential image, so the byte
    // comparison fails — no STARK verification needed.
    let rogue_wire = codec().serialize(&root).unwrap();
    let err = validator::validate_candidate(
        &split_context(),
        &final_effect(),
        &rogue_wire,
        &full_utxos(),
        &split_images(),
    )
    .expect_err("a chain under an unapproved credential image must be rejected");
    assert_eq!(err, ValidationError::Journal);

    // Image approval is the security-critical control: the same
    // self-consistent chain validates iff the rogue credential image is
    // approved — which no node would ever do.
    let mut rogue_approved = split_images();
    rogue_approved.credential = rogue;
    validator::validate_candidate(
        &split_context(),
        &final_effect(),
        &rogue_wire,
        &full_utxos(),
        &rogue_approved,
    )
    .expect("a self-consistent chain passes iff its credential image is approved");
}
