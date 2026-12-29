//! Transaction and root receipt proving/verification for the `authorized_tx`
//! and `cutthrough` guests. Every check reconstructs the expected journal
//! from the frozen fixture, never from guest output.
//!
//! Artifact chain: `cutthrough-leaves` (leaf-alice, leaf-bob) →
//! `cutthrough-txs` (tx-t1, tx-t2) → `cutthrough-root` (root).
use super::*;
use epic_stark_logic::anchor_set_digest;
use risc0_zkvm::sha::{Impl, Sha256};
use std::fs;

pub(super) const AUTH_TX_ELF: &[u8] = include_bytes!(
    "../../../guest/target/riscv32im-risc0-zkvm-elf/release/authorized_tx"
);
pub(super) const ROOT_ELF: &[u8] = include_bytes!(
    "../../../guest/target/riscv32im-risc0-zkvm-elf/release/cutthrough"
);

fn program(elf: &[u8]) -> Vec<u8> {
    ProgramBinary::new(elf, risc0_zkos_v1compat::V1COMPAT_ELF).encode()
}

fn read(name: &str) -> Result<Vec<u8>> {
    Ok(fs::read(file(name))?)
}

fn leaf_image() -> Result<Digest> {
    Ok(compute_image_id(&program(leaf::AUTH_ELF))?)
}

fn tx_image() -> Result<Digest> {
    Ok(compute_image_id(&program(AUTH_TX_ELF))?)
}

fn root_image() -> Result<Digest> {
    Ok(compute_image_id(&program(ROOT_ELF))?)
}

fn claim_of(tx_name: &str) -> &'static Claim {
    CLAIMS
        .iter()
        .find(|c| c.tx == tx_name)
        .expect("fixture claim")
}

/// Guest input for `authorized_tx` with an explicit claim list:
/// chain(32) || leaf_image(32) || tx_len(u64 BE) || tx
/// || num_records(u64 BE) || records(98 * n)
/// || num_claims(u64 BE) || claims(192 * m).
fn tx_stdin_claims(tx_name: &str, leaf: Digest, claims: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend(CHAIN);
    bytes.extend(leaf.as_bytes());
    let t = tx(tx_name);
    bytes.extend((t.len() as u64).to_be_bytes());
    bytes.extend(&t);
    let a = anchors();
    bytes.extend((a.len() as u64).to_be_bytes());
    bytes.extend(&a);
    bytes.extend((claims.len() as u64).to_be_bytes());
    for c in claims {
        bytes.extend(c);
    }
    bytes
}

/// Default guest input: the fixture's exact claim for this transaction.
pub(super) fn tx_stdin(tx_name: &str) -> Vec<u8> {
    tx_stdin_claims(tx_name, leaf_image().unwrap(), &[expected(claim_of(tx_name))])
}

/// Guest input for the root with an explicit second transaction and child
/// journal, so tampering negatives can stay consistent or inconsistent:
/// chain(32) || leaf_image(32) || tx_image(32)
/// || tx1_len(u64 BE) || tx1 || tx2_len(u64 BE) || tx2
/// || num_records(u64 BE) || records(98 * n)
/// || claim1(156) || claim2(156).
fn root_stdin_claims(t2: &[u8], claim2: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend(CHAIN);
    bytes.extend(leaf_image().unwrap().as_bytes());
    bytes.extend(tx_image().unwrap().as_bytes());
    let t1 = tx("t1");
    bytes.extend((t1.len() as u64).to_be_bytes());
    bytes.extend(&t1);
    bytes.extend((t2.len() as u64).to_be_bytes());
    bytes.extend(t2);
    let a = anchors();
    bytes.extend((a.len() as u64).to_be_bytes());
    bytes.extend(&a);
    bytes.extend(expected_tx("t1"));
    bytes.extend(claim2);
    bytes
}

/// Default root guest input: fixture T1/T2 bytes and their fixture-derived
/// child journals.
pub(super) fn root_stdin() -> Vec<u8> {
    root_stdin_claims(&tx("t2"), &expected_tx("t2"))
}

/// Independent public expectation for an `AuthorizedTx` journal:
/// tag || chain || guest_version || SHA-256(finalized tx bytes)
/// || leaf_image || SHA-256(leaf claim) — all from the frozen fixture.
pub(super) fn expected_tx(tx_name: &str) -> Vec<u8> {
    let mut bytes = b"MWID:EPIC:AUTHTX:v1\0".to_vec();
    bytes.extend(CHAIN);
    bytes.extend(1u64.to_be_bytes());
    bytes.extend(unhex(fixture()[tx_name]["sha256_hex"].as_str().unwrap()));
    bytes.extend(leaf_image().unwrap().as_bytes());
    let claim = expected(claim_of(tx_name));
    bytes.extend(Impl::hash_bytes(&claim).as_bytes());
    assert_eq!(bytes.len(), 156);
    bytes
}

/// Independent public expectation for the cut-through root journal (v2):
/// tag || chain || guest_version || leaf_image || tx_image
/// || SHA-256(pinned aggregate bytes) || anchor_set_digest(fixture anchor
/// records) — all from the frozen fixture.
pub(super) fn expected_root() -> Vec<u8> {
    let mut bytes = b"MWID:EPIC:CUTTHROUGH:v2\0".to_vec();
    bytes.extend(CHAIN);
    bytes.extend(2u64.to_be_bytes());
    bytes.extend(leaf_image().unwrap().as_bytes());
    bytes.extend(tx_image().unwrap().as_bytes());
    bytes.extend(unhex(fixture()["aggregate"]["sha256_hex"].as_str().unwrap()));
    let records: Vec<[u8; 98]> = anchors()
        .chunks_exact(98)
        .map(|c| c.try_into().expect("record is 98 bytes"))
        .collect();
    bytes.extend(anchor_set_digest(&records));
    assert_eq!(bytes.len(), 192);
    bytes
}

/// Prove both `authorized_tx` receipts. Each needs the corresponding leaf
/// receipt (`leaf-alice` / `leaf-bob`) as an assumption.
pub fn txs() -> Result<()> {
    fs::create_dir_all(file(""))?;
    let image = tx_image()?;
    let elf = program(AUTH_TX_ELF);
    let local = LocalProver::new("local");
    for claim in CLAIMS.iter() {
        let leaf: Receipt = codec().deserialize(&read(claim.file)?)?;
        let mut builder = ExecutorEnv::builder();
        builder.write_slice(&tx_stdin(claim.tx));
        builder.add_assumption(leaf);
        let env = builder.build()?;
        let start = Instant::now();
        let receipt = local.prove_with_opts(env, &elf, &ProverOpts::succinct())?.receipt;
        let elapsed = start.elapsed();
        let wire = codec().serialize(&receipt)?;
        Session(Some(expected_tx(claim.tx))).check(image, &wire)?;
        fs::write(file(&format!("tx-{}", claim.tx)), &wire)?;
        println!(
            "tx-{}: verified against independent expectation, {} bytes, proving {elapsed:?}",
            claim.tx, wire.len()
        );
    }
    Ok(())
}

/// Prove the cut-through root receipt. Needs both `authorized_tx` receipts
/// (`tx-t1`, `tx-t2`) as assumptions.
pub fn root() -> Result<()> {
    let image = root_image()?;
    let elf = program(ROOT_ELF);
    let c1: Receipt = codec().deserialize(&read("tx-t1")?)?;
    let c2: Receipt = codec().deserialize(&read("tx-t2")?)?;
    let mut builder = ExecutorEnv::builder();
    builder.write_slice(&root_stdin());
    builder.add_assumption(c1);
    builder.add_assumption(c2);
    let env = builder.build()?;
    let start = Instant::now();
    let receipt = LocalProver::new("local")
        .prove_with_opts(env, &elf, &ProverOpts::succinct())?
        .receipt;
    let elapsed = start.elapsed();
    let wire = codec().serialize(&receipt)?;
    Session(Some(expected_root())).check(image, &wire)?;
    fs::write(file("root"), &wire)?;
    println!(
        "root: verified against independent expectation, {} bytes, proving {elapsed:?}",
        wire.len()
    );
    Ok(())
}

/// Verify the stored root receipt against the independent expectation and
/// reject image substitution.
pub fn verify_root() -> Result<()> {
    let image = root_image()?;
    let wire = read("root")?;
    let start = Instant::now();
    Session(Some(expected_root())).check(image, &wire)?;
    ensure!(
        Session(Some(expected_root()))
            .check(leaf_image()?, &wire)
            .is_err(),
        "root must not verify under the leaf image"
    );
    println!(
        "root verified in {:?} against independent expectation ({} bytes), image={image}",
        start.elapsed(),
        wire.len()
    );
    Ok(())
}

/// Simulated direct block import (Task 5): validate the stored root receipt
/// against the finalized candidate block and the authenticated UTXO set, then
/// report how cut-through classified the protected inputs. This is the
/// consensus-facing path: no mempool state, no leaf receipts.
pub fn validate() -> Result<()> {
    let context = validator::Context {
        chain_id: CHAIN,
        guest_version: epic_stark_logic::CUTTHROUGH_GUEST_VERSION,
        tier: validator::Tier::Fused,
    };
    let final_effect = validator::FinalEffect {
        tx1: tx("t1"),
        tx2: tx("t2"),
        aggregate: unhex(fixture()["aggregate"]["bytes_hex"].as_str().unwrap()),
    };
    let utxos = validator::AuthenticatedUtxos {
        records: ["alice", "bob", "charlie"]
            .iter()
            .map(|name| record(name).try_into().expect("record is 98 bytes"))
            .collect(),
    };
    let images = validator::ApprovedImages {
        leaf: leaf_image()?,
        tx: tx_image()?,
        root: root_image()?,
        credential: Digest::ZERO,
    };
    let wire = read("root")?;
    let start = Instant::now();
    validator::validate_candidate(&context, &final_effect, &wire, &utxos, &images)?;
    println!(
        "direct import accepted in {:?} ({} receipt bytes)",
        start.elapsed(),
        wire.len()
    );
    let recon =
        validator::reconstruct(&final_effect, &utxos).expect("accepted import must reconstruct");
    println!(
        "external protected spends (enter the UTXO set): {}",
        recon.external.len()
    );
    for k in &recon.external {
        println!("  {}", hex::encode(k));
    }
    println!(
        "cut-through intermediates (authorized inside the block): {}",
        recon.intermediate.len()
    );
    for k in &recon.intermediate {
        println!("  {}", hex::encode(k));
    }
    // Negatives: the same import must be rejected when the candidate or the
    // authenticated state is altered.
    let mut altered = final_effect.clone();
    let k = altered.tx2.len() - 106;
    altered.tx2[k + 1] ^= 1; // flip a kernel fee byte; aggregate stays pinned
    let err = validator::validate_candidate(&context, &altered, &wire, &utxos, &images)
        .expect_err("altered transaction must be rejected");
    println!("altered transaction rejected: {err}");
    let partial = validator::AuthenticatedUtxos {
        records: utxos.records[..2].to_vec(),
    };
    let err = validator::validate_candidate(&context, &final_effect, &wire, &partial, &images)
        .expect_err("missing anchor must be rejected");
    println!("missing anchor rejected: {err}");
    Ok(())
}

/// T2 with its kernel fee flipped: parses fine, but its effect digest no
/// longer matches any authorized child journal.
#[cfg(test)]
fn tampered_t2() -> Vec<u8> {
    let mut t2 = tx("t2");
    let k = t2.len() - 106;
    t2[k + 1] ^= 1;
    t2
}

/// A child journal that consistently binds the tampered T2 digest. The
/// structural checks pass; only the receipt binding (env::verify) can reject.
#[cfg(test)]
fn consistent_claim_for(t2: &[u8]) -> Vec<u8> {
    let mut j = expected_tx("t2");
    j[60..92].copy_from_slice(Impl::hash_bytes(t2).as_bytes());
    j
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_expectations_are_fixture_derived() {
        // Journal lengths and fixture bindings.
        let j1 = expected_tx("t1");
        assert_eq!(j1.len(), 156);
        assert!(j1.starts_with(b"MWID:EPIC:AUTHTX:v1\0"));
        assert_eq!(&j1[52..60], &1u64.to_be_bytes());
        let sha1 = unhex(fixture()["t1"]["sha256_hex"].as_str().unwrap());
        assert_eq!(&j1[20..52], &CHAIN);
        assert_eq!(&j1[60..92], &sha1);
        let j2 = expected_tx("t2");
        assert_ne!(j1[60..92], j2[60..92]);
        let root = expected_root();
        assert_eq!(root.len(), 192);
        assert!(root.starts_with(b"MWID:EPIC:CUTTHROUGH:v2\0"));
        assert_eq!(&root[24..56], &CHAIN);
        assert_eq!(&root[56..64], &2u64.to_be_bytes());
        assert_eq!(&root[128..160], &unhex(fixture()["aggregate"]["sha256_hex"].as_str().unwrap()));
        // The anchor-set digest binds the fixture's protected records.
        let records: Vec<[u8; 98]> = anchors()
            .chunks_exact(98)
            .map(|c| c.try_into().unwrap())
            .collect();
        assert_eq!(&root[160..192], &anchor_set_digest(&records));
        // Stdin sizes: tx 32+32+8+913+8+294+8+192, root 96+921+921+302+156+156.
        assert_eq!(tx_stdin("t1").len(), 1487);
        assert_eq!(root_stdin().len(), 2552);
    }

    #[test]
    fn guest_rejects_missing_receipts() {
        // Structural checks pass; the recursion syscall fails because no
        // receipt is supplied (a missing Bob receipt stays missing).
        let local = LocalProver::new("local");
        let tx_elf = program(AUTH_TX_ELF);
        for name in ["t1", "t2"] {
            let env = ExecutorEnv::builder().write_slice(&tx_stdin(name)).build().unwrap();
            assert!(local.execute(env, &tx_elf).is_err(), "missing {name} receipt must fail");
        }
        let root_elf = program(ROOT_ELF);
        let env = ExecutorEnv::builder().write_slice(&root_stdin()).build().unwrap();
        assert!(local.execute(env, &root_elf).is_err(), "root without child receipts must fail");
    }

    #[test]
    fn guest_rejects_duplicate_claim() {
        // Two claims covering the single protected input: coverage fails in
        // the guest logic before any assumption is consulted.
        let local = LocalProver::new("local");
        let elf = program(AUTH_TX_ELF);
        let bob = expected(claim_of("t2"));
        let stdin = tx_stdin_claims("t2", leaf_image().unwrap(), &[bob.clone(), bob]);
        let env = ExecutorEnv::builder().write_slice(&stdin).build().unwrap();
        assert!(local.execute(env, &elf).is_err(), "duplicate claim must fail");
    }

    #[test]
    fn guest_rejects_inconsistent_tampered_t2() {
        // Tampered T2 with the original child journal: the structural check
        // rejects before any assumption is consulted.
        let local = LocalProver::new("local");
        let elf = program(ROOT_ELF);
        let stdin = root_stdin_claims(&tampered_t2(), &expected_tx("t2"));
        let env = ExecutorEnv::builder().write_slice(&stdin).build().unwrap();
        assert!(local.execute(env, &elf).is_err(), "inconsistent tamper must fail");
    }

    #[test]
    fn bob_intermediate_output_is_cut_through() {
        // Cut-through removes Bob's intermediate output: the pinned aggregate
        // has exactly one output (Charlie), and Bob's commitment is absent.
        let f = fixture();
        let outputs = f["aggregate"]["outputs"].as_array().unwrap();
        assert_eq!(outputs.len(), 1, "cut-through removes the intermediate output");
        let bob_c = f["protected_records"]["bob"]["commitment_hex"].as_str().unwrap();
        let charlie_c = f["protected_records"]["charlie"]["commitment_hex"].as_str().unwrap();
        let first = outputs[0]["bytes_hex"].as_str().unwrap();
        // Output record: features(1 byte => 2 hex) || C(33 bytes => 66 hex) || ...
        assert_eq!(&first[2..2 + 66], charlie_c);
        assert_ne!(&first[2..2 + 66], bob_c);
    }
}

/// Full artifact verification, run only when the real receipts exist.
#[cfg(test)]
fn check_artifacts() -> Result<()> {
    verify_root()?;
    let leaf = leaf_image()?;
    let tx_img = tx_image()?;
    let root_img = root_image()?;
    let root_elf = program(ROOT_ELF);
    let local = LocalProver::new("local");
    let alice: Receipt = codec().deserialize(&read("leaf-alice")?)?;
    let c1: Receipt = codec().deserialize(&read("tx-t1")?)?;
    let c2: Receipt = codec().deserialize(&read("tx-t2")?)?;
    let wire = read("root")?;

    // Transaction level: Bob's receipt must not be substitutable by Alice's.
    let tx_elf = program(AUTH_TX_ELF);
    let mut builder = ExecutorEnv::builder();
    builder.write_slice(&tx_stdin("t2"));
    builder.add_assumption(alice);
    ensure!(
        local.execute(builder.build()?, &tx_elf).is_err(),
        "Alice's leaf receipt must not authorize Bob's spend"
    );
    // Root level: missing Bob receipt, duplicated receipts in place of the
    // missing one, and a consistent re-claim of a tampered T2.
    for assumptions in [
        vec![],
        vec![c1.clone()],
        vec![c2.clone(), c2.clone()],
        vec![c1.clone(), c1.clone()],
    ] {
        let mut builder = ExecutorEnv::builder();
        builder.write_slice(&root_stdin());
        for r in assumptions {
            builder.add_assumption(r);
        }
        ensure!(local.execute(builder.build()?, &root_elf).is_err());
    }
    let t2 = tampered_t2();
    let mut builder = ExecutorEnv::builder();
    builder.write_slice(&root_stdin_claims(&t2, &consistent_claim_for(&t2)));
    builder.add_assumption(c1);
    builder.add_assumption(c2);
    ensure!(
        local.execute(builder.build()?, &root_elf).is_err(),
        "a consistent re-claim of a tampered effect must fail"
    );

    // Journal boundary flips on the root expectation (v2: the trailing
    // 32 bytes are the anchor-set digest).
    for offset in [24, 56, 64, 96, 128, 159, 160, 191] {
        let mut bad = expected_root();
        bad[offset] ^= 1;
        ensure!(Session(Some(bad)).check(root_img, &wire).is_err());
    }
    // Image substitution, truncation, corrupted proof bytes.
    ensure!(Session(Some(expected_root())).check(leaf, &wire).is_err());
    ensure!(
        Session(Some(expected_root())).check(Digest::ZERO, &wire).is_err()
    );
    ensure!(
        Session(Some(expected_root())).check(tx_img, &wire[..wire.len() - 1]).is_err()
    );
    let mut bad = wire.clone();
    let mid = bad.len() / 2;
    bad[mid] ^= 1;
    ensure!(Session(Some(expected_root())).check(root_img, &bad).is_err());
    // Transaction receipts must not cross-verify against the wrong expectation.
    let t1_wire = read("tx-t1")?;
    ensure!(
        Session(Some(expected_tx("t2"))).check(tx_img, &t1_wire).is_err()
    );
    Ok(())
}

#[test]
#[ignore = "requires real leaf, tx, and root receipts"]
fn real_receipts() {
    check_artifacts().unwrap();
}
