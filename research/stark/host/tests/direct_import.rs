//! Task 5 integration tests: simulated consensus direct block import.
//!
//! The validator is included via `#[path]` so these tests exercise exactly the
//! code the `cutthrough-validate` demo runs. Fast tests use the pure
//! `reconstruct` plus synthetic / malformed receipt wires; the real-receipt
//! tests are `#[ignore]`d and require the artifacts in `target/cutthrough-demo`
//! (built by `cutthrough-leaves` → `cutthrough-txs` → `cutthrough-root`).

#[path = "../src/cutthrough/validator.rs"]
mod validator;

use bincode::Options;
use epic_stark_logic::CUTTHROUGH_GUEST_VERSION;
use risc0_zkvm::{Digest, FakeReceipt, InnerReceipt, Prover, Receipt, ReceiptClaim};
use serde_json::Value;
use std::path::PathBuf;
use validator::{
    ApprovedImages, AuthenticatedUtxos, Context, FinalEffect, Tier, ValidationError,
};

const FIXTURE: &str = include_str!("../../../vectors/cutthrough-v1.json");
/// Research chain identifier, mirroring `cutthrough::CHAIN`.
const CHAIN: [u8; 32] = [0x42; 32];

fn fixture() -> Value {
    serde_json::from_str(FIXTURE).unwrap()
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
fn artifact(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target/cutthrough-demo")
        .join(name)
}
fn read_artifact(name: &str) -> Vec<u8> {
    std::fs::read(artifact(name)).expect("artifact present (run cutthrough-root)")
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

fn context() -> Context {
    Context {
        chain_id: CHAIN,
        guest_version: CUTTHROUGH_GUEST_VERSION,
        tier: Tier::Fused,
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
fn zero_images() -> ApprovedImages {
    ApprovedImages {
        leaf: Digest::ZERO,
        tx: Digest::ZERO,
        root: Digest::ZERO,
        credential: Digest::ZERO,
    }
}
fn image_of(elf_name: &str) -> Digest {
    let elf = std::fs::read(guest_elf(elf_name)).expect("guest ELF (run build_guest.sh)");
    let program =
        risc0_binfmt::ProgramBinary::new(&elf, risc0_zkos_v1compat::V1COMPAT_ELF).encode();
    risc0_zkvm::compute_image_id(&program).expect("compute image id")
}
fn approved_images() -> ApprovedImages {
    ApprovedImages {
        leaf: image_of("authorized_input"),
        tx: image_of("authorized_tx"),
        root: image_of("cutthrough"),
        credential: Digest::ZERO,
    }
}

// ---------------------------------------------------------------------------
// Fast tests: pure reconstruction (no receipts, no proving).
// ---------------------------------------------------------------------------

#[test]
fn honest_import_classifies_external_and_intermediate() {
    let recon = validator::reconstruct(&final_effect(), &full_utxos()).unwrap();
    // Alice spends an external protected output; Bob's intermediate output is
    // created by T1 and cut through inside the block.
    assert_eq!(recon.external, vec![key_of("alice")]);
    assert_eq!(recon.intermediate, vec![key_of("bob")]);
}

#[test]
fn missing_external_anchor_is_coverage_failure() {
    // Without Alice's anchor her spend cannot be authenticated at all.
    let err = validator::reconstruct(&final_effect(), &utxos(&["bob", "charlie"]))
        .expect_err("missing external anchor must be rejected");
    assert_eq!(err, ValidationError::Coverage);
}

#[test]
fn hidden_intermediate_spend_is_rejected() {
    // Review focus: omitting Bob must be rejected even though his output
    // vanishes via cut-through — the intermediate spend needs an anchor too.
    let err = validator::reconstruct(&final_effect(), &utxos(&["alice", "charlie"]))
        .expect_err("hidden intermediate spend must be rejected");
    assert_eq!(err, ValidationError::Coverage);
}

#[test]
fn duplicate_records_cannot_replace_a_missing_input() {
    // Review focus: a duplicated proof cannot stand in for another input.
    // Charlie is missing; the extra Bob record does not cover him.
    let err = validator::reconstruct(&final_effect(), &utxos(&["alice", "bob", "bob"]))
        .expect_err("duplicate record must not cover a missing input");
    assert_eq!(err, ValidationError::Coverage);
}

#[test]
fn tampered_aggregate_bytes_are_rejected() {
    // Review focus: lost transaction effect — any changed byte of the
    // published aggregate (offset, records, kernel) must be rejected.
    let mut fe = final_effect();
    fe.aggregate[0] ^= 1; // offset byte
    let err = validator::reconstruct(&fe, &full_utxos())
        .expect_err("tampered aggregate offset must be rejected");
    assert_eq!(err, ValidationError::Aggregate);
    let mut fe = final_effect();
    let last = fe.aggregate.len() - 1;
    fe.aggregate[last] ^= 1; // kernel region
    let err = validator::reconstruct(&fe, &full_utxos())
        .expect_err("tampered aggregate kernel must be rejected");
    assert_eq!(err, ValidationError::Aggregate);
}

#[test]
fn altered_transaction_fee_is_rejected() {
    // Review focus: changed fee in a candidate transaction — the published
    // aggregate no longer matches the recomputed cut-through.
    let mut fe = final_effect();
    let k = fe.tx2.len() - 106;
    fe.tx2[k + 1] ^= 1; // kernel fee byte
    let err = validator::reconstruct(&fe, &full_utxos())
        .expect_err("altered fee must be rejected");
    assert_eq!(err, ValidationError::Aggregate);
}

#[test]
fn truncated_transaction_is_an_effect_error() {
    let mut fe = final_effect();
    fe.tx1.truncate(fe.tx1.len() - 1);
    let err = validator::reconstruct(&fe, &full_utxos())
        .expect_err("truncated transaction must be rejected");
    assert_eq!(err, ValidationError::Effect);
}

#[test]
fn forged_cut_pair_reusing_another_commitment_is_rejected() {
    // Review focus: false cut pair. Point T2's input at Alice's commitment
    // instead of Bob's: the anchor resolves, but the aggregator now sees a
    // duplicate input and no legitimate cut-through, so the published
    // aggregate cannot be reproduced.
    let mut fe = final_effect();
    let alice_c = &record("alice")[1..34];
    // T2 layout: offset(32) || counts(24) || input records (34 each).
    let input_c = 56 + 1;
    fe.tx2[input_c..input_c + 33].copy_from_slice(alice_c);
    let err = validator::reconstruct(&fe, &full_utxos())
        .expect_err("forged cut pair must be rejected");
    assert_eq!(err, ValidationError::Aggregate);
}

#[test]
fn non_plain_feature_is_an_effect_error() {
    // Only Plain (0) features are supported by the research guests.
    let mut fe = final_effect();
    fe.tx2[56] = 1; // input features byte
    let err = validator::reconstruct(&fe, &full_utxos())
        .expect_err("non-Plain feature must be rejected");
    assert_eq!(err, ValidationError::Effect);
}

// ---------------------------------------------------------------------------
// Fast tests: wire-level receipt handling (synthetic receipts, no proving).
// ---------------------------------------------------------------------------

#[test]
fn oversized_wire_is_rejected() {
    let wire = vec![0u8; validator::MAX_PROOF_BYTES + 1];
    let err = validator::validate_candidate(
        &context(),
        &final_effect(),
        &wire,
        &full_utxos(),
        &zero_images(),
    )
    .expect_err("oversized wire must be rejected");
    assert_eq!(err, ValidationError::ProofFormat);
}

#[test]
fn malformed_wire_is_rejected() {
    let wire = b"this is not a risc0 receipt".to_vec();
    let err = validator::validate_candidate(
        &context(),
        &final_effect(),
        &wire,
        &full_utxos(),
        &zero_images(),
    )
    .expect_err("malformed wire must be rejected");
    assert_eq!(err, ValidationError::ProofFormat);
}

#[test]
fn fake_receipt_is_rejected() {
    // Review focus: only approved succinct STARK receipts; a fake receipt is
    // not one and must be rejected before any statement check.
    let claim = ReceiptClaim::ok(Digest::ZERO, vec![0u8; 160]);
    let receipt = Receipt::new(InnerReceipt::Fake(FakeReceipt::new(claim)), vec![0u8; 160]);
    let wire = codec().serialize(&receipt).unwrap();
    let err = validator::validate_candidate(
        &context(),
        &final_effect(),
        &wire,
        &full_utxos(),
        &zero_images(),
    )
    .expect_err("fake receipt must be rejected");
    assert_eq!(err, ValidationError::ReceiptType);
}

// ---------------------------------------------------------------------------
// Real-receipt tests. Require the artifacts in target/cutthrough-demo and the
// guest ELFs; run with `cargo test --release -- --ignored`.
// ---------------------------------------------------------------------------

#[test]
#[ignore = "requires real root receipt artifact"]
fn real_import_accepts() {
    let wire = read_artifact("root");
    validator::validate_candidate(
        &context(),
        &final_effect(),
        &wire,
        &full_utxos(),
        &approved_images(),
    )
    .expect("honest direct import must be accepted");
    let recon = validator::reconstruct(&final_effect(), &full_utxos()).unwrap();
    assert_eq!(recon.external, vec![key_of("alice")]);
    assert_eq!(recon.intermediate, vec![key_of("bob")]);
}

#[test]
#[ignore = "requires real root receipt artifact"]
fn real_import_wrong_image_is_rejected() {
    // Review focus: image substitution. The root receipt must not verify
    // under the leaf image even though the statement is otherwise identical.
    let mut images = approved_images();
    images.root = images.leaf;
    let wire = read_artifact("root");
    let err = validator::validate_candidate(
        &context(),
        &final_effect(),
        &wire,
        &full_utxos(),
        &images,
    )
    .expect_err("root must not verify under the leaf image");
    assert_eq!(err, ValidationError::Image);
}

#[test]
#[ignore = "requires real root receipt artifact"]
fn real_import_journal_tamper_is_rejected() {
    // Review focus: the receipt must attest to the approved statement. A
    // tampered journal (last byte: inside the v2 anchor-set digest region)
    // is rejected as Journal.
    let wire = read_artifact("root");
    let mut receipt: Receipt = codec().deserialize(&wire).unwrap();
    let last = receipt.journal.bytes.len() - 1;
    receipt.journal.bytes[last] ^= 1;
    let tampered = codec().serialize(&receipt).unwrap();
    let err = validator::validate_candidate(
        &context(),
        &final_effect(),
        &tampered,
        &full_utxos(),
        &approved_images(),
    )
    .expect_err("tampered journal must be rejected");
    assert_eq!(err, ValidationError::Journal);
}

#[test]
#[ignore = "requires real root receipt artifact"]
fn real_import_corrupted_proof_is_rejected() {
    // Any corruption of the proof region must reject (specific variant
    // depends on where the byte lands).
    let mut wire = read_artifact("root");
    let mid = wire.len() / 2;
    wire[mid] ^= 1;
    let err = validator::validate_candidate(
        &context(),
        &final_effect(),
        &wire,
        &full_utxos(),
        &approved_images(),
    );
    assert!(err.is_err(), "corrupted proof must be rejected");
}

#[test]
#[ignore = "requires real root receipt artifact"]
fn real_import_missing_bob_is_rejected() {
    // Review focus: hidden intermediate spend through the full import path.
    // v2: Bob's anchor record is committed into the receipt's anchor-set
    // digest. A node that does not authenticate it computes a different
    // expected journal, so the receipt is rejected at journal equality
    // (Journal) — before the coverage classification. Coverage remains a
    // defensive error of the reconstruction step.
    let wire = read_artifact("root");
    let err = validator::validate_candidate(
        &context(),
        &final_effect(),
        &wire,
        &utxos(&["alice", "charlie"]),
        &approved_images(),
    )
    .expect_err("missing Bob anchor must be rejected");
    assert_eq!(err, ValidationError::Journal);
}

#[test]
#[ignore = "proves a root receipt (~40 s) under an extended anchor set"]
fn real_import_receipt_under_extended_anchor_set_is_rejected() {
    // Soundness regression (anchor-set binding): the root journal must commit
    // to the exact anchor set the receipt was proven under. A receipt proven
    // with one extra, unused anchor record must not validate against
    // authenticated state that lacks that record. Under a journal with no
    // anchor commitment this was accepted, decoupling the proof from the
    // node's authenticated state.
    let elf = std::fs::read(guest_elf("cutthrough")).expect("guest ELF (run build_guest.sh)");
    let program =
        risc0_binfmt::ProgramBinary::new(&elf, risc0_zkos_v1compat::V1COMPAT_ELF).encode();
    let images = approved_images();
    let claim = |name: &str| -> Vec<u8> {
        let receipt: Receipt = codec().deserialize(&read_artifact(name)).unwrap();
        receipt.journal.bytes.clone()
    };
    // One extra record with a novel key: no candidate transaction references
    // it, so guest parsing is unaffected and the guest still proves.
    let mut extra = record98("charlie");
    extra[10] ^= 1; // inside the commitment: a key no transaction references
    let mut bytes = Vec::new();
    bytes.extend(CHAIN);
    bytes.extend(images.leaf.as_bytes());
    bytes.extend(images.tx.as_bytes());
    let t1 = tx("t1");
    let t2 = tx("t2");
    bytes.extend((t1.len() as u64).to_be_bytes());
    bytes.extend(&t1);
    bytes.extend((t2.len() as u64).to_be_bytes());
    bytes.extend(&t2);
    let records: Vec<[u8; 98]> =
        vec![record98("alice"), record98("bob"), record98("charlie"), extra];
    // Guest input convention: the record list is length-prefixed by its
    // byte length, then chunked into 98-byte anchors by the guest.
    let a: Vec<u8> = records.iter().flat_map(|r| r.iter().copied()).collect();
    bytes.extend((a.len() as u64).to_be_bytes());
    bytes.extend(&a);
    bytes.extend(claim("tx-t1"));
    bytes.extend(claim("tx-t2"));
    let mut builder = risc0_zkvm::ExecutorEnv::builder();
    builder.write_slice(&bytes);
    for name in ["tx-t1", "tx-t2"] {
        let receipt: Receipt = codec().deserialize(&read_artifact(name)).unwrap();
        builder.add_assumption(receipt);
    }
    let receipt = risc0_zkvm::LocalProver::new("local")
        .prove_with_opts(
            builder.build().unwrap(),
            &program,
            &risc0_zkvm::ProverOpts::succinct(),
        )
        .expect("proving under an extended anchor set must succeed: the extra record is unused")
        .receipt;
    let wire = codec().serialize(&receipt).unwrap();
    let err = validator::validate_candidate(
        &context(),
        &final_effect(),
        &wire,
        &full_utxos(),
        &images,
    )
    .expect_err("a receipt proven under an extended anchor set must be rejected");
    assert_eq!(err, ValidationError::Journal);
    // The same receipt is valid for exactly the anchor set it was proven
    // under: binding is exact, not merely restrictive.
    let mut extended = full_utxos();
    extended.records.push(extra);
    validator::validate_candidate(&context(), &final_effect(), &wire, &extended, &images)
        .expect("the receipt must validate against its own anchor set");
}
