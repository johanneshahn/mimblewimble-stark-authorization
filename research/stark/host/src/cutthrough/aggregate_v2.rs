//! Transaction and root receipt proving/verification for the split chain's
//! `authorized_tx_v2` and `cutthrough_v3` guests. Same design as the fused
//! `aggregate` module — independent public expectations reconstructed from
//! the frozen fixture, artifacts from real proving runs, stored receipts as
//! execute-mode assumptions — but every receipt proves one of the v2/v3
//! decision functions, and the root journal additionally pins the credential
//! guest's image so the spend leaf cannot be replaced by an unapproved
//! credential.
//!
//! Artifact chain: `split-leaves` (leaf-alice, leaf-bob) →
//! `split-txs` (tx-t1, tx-t2) → `split-root` (root). The fused v1 artifacts
//! in `cutthrough-demo` stay untouched; split artifacts live in
//! `target/cutthrough-demo-split/`.
use super::*;
use epic_stark_logic::anchor_set_digest;
use risc0_zkvm::sha::{Impl, Sha256};
use std::fs;

pub(super) const TX_V2_ELF: &[u8] = include_bytes!(
    "../../../guest/target/riscv32im-risc0-zkvm-elf/release/authorized_tx_v2"
);
pub(super) const ROOT_V3_ELF: &[u8] = include_bytes!(
    "../../../guest/target/riscv32im-risc0-zkvm-elf/release/cutthrough_v3"
);

fn program(elf: &[u8]) -> Vec<u8> {
    ProgramBinary::new(elf, risc0_zkos_v1compat::V1COMPAT_ELF).encode()
}

fn read(name: &str) -> Result<Vec<u8>> {
    Ok(fs::read(split_file(name))?)
}

/// The v2 spend-leaf guest image: the split chain's leaf receipts come from
/// `leaf_v2`, never from the fused leaf guest.
fn leaf_image() -> Result<Digest> {
    Ok(compute_image_id(&program(leaf_v2::LEAF_V2_ELF))?)
}

fn tx_v2_image() -> Result<Digest> {
    Ok(compute_image_id(&program(TX_V2_ELF))?)
}

fn root_v3_image() -> Result<Digest> {
    Ok(compute_image_id(&program(ROOT_V3_ELF))?)
}

fn claim_of(tx_name: &str) -> &'static Claim {
    CLAIMS
        .iter()
        .find(|c| c.tx == tx_name)
        .expect("fixture claim")
}

/// Stored v2 leaf receipt produced by `split-leaves` (Task 3).
#[cfg(test)]
fn leaf_receipt(name: &str) -> Receipt {
    let file = format!("leaf-{name}");
    let wire = read(&file)
        .unwrap_or_else(|e| panic!("missing leaf artifact {file}: run `split-leaves` first: {e}"));
    codec().deserialize(&wire).unwrap()
}

/// Stored v2 transaction receipt produced by `split-txs` (Task 4).
#[cfg(test)]
fn tx_receipt(tx_name: &str) -> Receipt {
    let file = format!("tx-{tx_name}");
    let wire = read(&file)
        .unwrap_or_else(|e| panic!("missing tx artifact {file}: run `split-txs` first: {e}"));
    codec().deserialize(&wire).unwrap()
}

/// Guest input for `authorized_tx_v2` with an explicit claim list:
/// chain(32) || leaf_image(32) || cred_image(32)
/// || tx_len(u64 BE) || tx
/// || num_records(u64 BE) || records(98 * n)
/// || num_claims(u64 BE) || claims(224 * m).
fn tx_stdin_claims_v2(
    tx_name: &str,
    leaf: Digest,
    cred: Digest,
    claims: &[Vec<u8>],
) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend(CHAIN);
    bytes.extend(leaf.as_bytes());
    bytes.extend(cred.as_bytes());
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

/// Default guest input: the fixture's exact v2 leaf claim for this
/// transaction, bound to the v2 leaf image and the approved credential image.
pub(super) fn tx_stdin(tx_name: &str) -> Vec<u8> {
    tx_stdin_claims_v2(
        tx_name,
        leaf_image().unwrap(),
        cred_image(),
        &[expected_leaf_v2(claim_of(tx_name))],
    )
}

/// Guest input for the root with an explicit second transaction and child
/// journals, so tampering negatives can stay consistent or inconsistent:
/// chain(32) || leaf_image(32) || tx_image(32) || cred_image(32)
/// || tx1_len(u64 BE) || tx1 || tx2_len(u64 BE) || tx2
/// || num_records(u64 BE) || records(98 * n)
/// || claim1(188) || claim2(188).
fn root_stdin_claims(t2: &[u8], claim1: &[u8], claim2: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend(CHAIN);
    bytes.extend(leaf_image().unwrap().as_bytes());
    bytes.extend(tx_v2_image().unwrap().as_bytes());
    bytes.extend(cred_image().as_bytes());
    let t1 = tx("t1");
    bytes.extend((t1.len() as u64).to_be_bytes());
    bytes.extend(&t1);
    bytes.extend((t2.len() as u64).to_be_bytes());
    bytes.extend(t2);
    let a = anchors();
    bytes.extend((a.len() as u64).to_be_bytes());
    bytes.extend(&a);
    bytes.extend(claim1);
    bytes.extend(claim2);
    bytes
}

/// Default root guest input: fixture T1/T2 bytes and their fixture-derived
/// v2 child journals.
pub(super) fn root_stdin() -> Vec<u8> {
    root_stdin_claims(&tx("t2"), &expected_tx_v2("t1"), &expected_tx_v2("t2"))
}
/// Independent public expectation for a v2 `AuthorizedTx` journal:
/// tag || chain || guest_version || SHA-256(finalized tx bytes)
/// || leaf_image || cred_image || claims_digest — all from the frozen fixture
/// and the approved guest images. With the fixture's single claim per
/// transaction, the claims digest is the SHA-256 of the full 224-byte v2 leaf
/// claim (`claims_digest_v2` over one claim).
pub(super) fn expected_tx_v2(tx_name: &str) -> Vec<u8> {
    let mut bytes = b"MWID:EPIC:AUTHTX:v2\0".to_vec();
    bytes.extend(CHAIN);
    bytes.extend(2u64.to_be_bytes());
    bytes.extend(unhex(fixture()[tx_name]["sha256_hex"].as_str().unwrap()));
    bytes.extend(leaf_image().unwrap().as_bytes());
    bytes.extend(cred_image().as_bytes());
    let claim = expected_leaf_v2(claim_of(tx_name));
    bytes.extend(Impl::hash_bytes(&claim).as_bytes());
    assert_eq!(bytes.len(), epic_stark_logic::AUTH_TX_V2_LEN);
    bytes
}

/// Independent public expectation for the v3 cut-through root journal:
/// tag || chain || guest_version || leaf_image || tx_image || cred_image
/// || SHA-256(pinned aggregate bytes) || anchor_set_digest(fixture anchor
/// records) — all from the frozen fixture and the approved guest images.
pub(super) fn expected_root_v3() -> Vec<u8> {
    let mut bytes = b"MWID:EPIC:CUTTHROUGH:v3\0".to_vec();
    bytes.extend(CHAIN);
    bytes.extend(3u64.to_be_bytes());
    bytes.extend(leaf_image().unwrap().as_bytes());
    bytes.extend(tx_v2_image().unwrap().as_bytes());
    bytes.extend(cred_image().as_bytes());
    bytes.extend(unhex(fixture()["aggregate"]["sha256_hex"].as_str().unwrap()));
    let records: Vec<[u8; 98]> = anchors()
        .chunks_exact(98)
        .map(|c| c.try_into().expect("record is 98 bytes"))
        .collect();
    bytes.extend(anchor_set_digest(&records));
    assert_eq!(bytes.len(), epic_stark_logic::CUTTHROUGH_V3_LEN);
    bytes
}

/// Prove both `authorized_tx_v2` receipts. Each needs the corresponding v2
/// leaf receipt (`leaf-alice` / `leaf-bob`) as an assumption.
pub fn txs() -> Result<()> {
    fs::create_dir_all(split_file(""))?;
    let image = tx_v2_image()?;
    let elf = program(TX_V2_ELF);
    let local = LocalProver::new("local");
    for claim in CLAIMS.iter() {
        let leaf: Receipt = codec().deserialize(&read(claim.file)?)?;
        let mut builder = ExecutorEnv::builder();
        builder.write_slice(&tx_stdin(claim.tx));
        builder.add_assumption(leaf);
        let env = builder.build()?;
        let start = Instant::now();
        let receipt = local
            .prove_with_opts(env, &elf, &ProverOpts::succinct())?
            .receipt;
        let elapsed = start.elapsed();
        let wire = codec().serialize(&receipt)?;
        Session(Some(expected_tx_v2(claim.tx))).check(image, &wire)?;
        fs::write(split_file(&format!("tx-{}", claim.tx)), &wire)?;
        println!(
            "tx-{}: verified against independent expectation, {} bytes, proving {elapsed:?}",
            claim.tx,
            wire.len()
        );
    }
    Ok(())
}

/// Prove the v3 cut-through root receipt. Needs both `authorized_tx_v2`
/// receipts (`tx-t1`, `tx-t2`) as assumptions.
pub fn root() -> Result<()> {
    let image = root_v3_image()?;
    let elf = program(ROOT_V3_ELF);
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
    Session(Some(expected_root_v3())).check(image, &wire)?;
    fs::write(split_file("root"), &wire)?;
    println!(
        "root: verified against independent expectation, {} bytes, proving {elapsed:?}",
        wire.len()
    );
    Ok(())
}

/// Verify the stored root receipt against the independent expectation and
/// reject image substitution.
pub fn verify_root() -> Result<()> {
    let image = root_v3_image()?;
    let wire = read("root")?;
    let start = Instant::now();
    Session(Some(expected_root_v3())).check(image, &wire)?;
    ensure!(
        Session(Some(expected_root_v3()))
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

/// T2 with its kernel fee flipped: parses fine, but its effect digest no
/// longer matches any authorized child journal.
#[cfg(test)]
fn tampered_t2() -> Vec<u8> {
    let mut t2 = tx("t2");
    let k = t2.len() - 106;
    t2[k + 1] ^= 1;
    t2
}

/// A v2 child journal that consistently binds the tampered T2 digest. The
/// structural checks pass; only the receipt binding (env::verify) can reject.
#[cfg(test)]
fn consistent_claim_for_v2(t2: &[u8]) -> Vec<u8> {
    let mut j = expected_tx_v2("t2");
    j[60..92].copy_from_slice(Impl::hash_bytes(t2).as_bytes());
    j
}

/// Simulated consensus direct block import for the credential-split chain:
/// validate the stored v3 root receipt against the finalized candidate block
/// and the authenticated UTXO set, then report how cut-through classified the
/// protected inputs. This is the consensus-facing path: no mempool state, no
/// leaf receipts; the root journal additionally pins the approved credential
/// guest image, so a chain forged under an unapproved credential program is
/// rejected at journal equality.
pub fn validate_split() -> Result<()> {
    let context = validator::Context {
        chain_id: CHAIN,
        guest_version: epic_stark_logic::CUTTHROUGH_V3_GUEST_VERSION,
        tier: validator::Tier::Split,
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
        tx: tx_v2_image()?,
        root: root_v3_image()?,
        credential: cred_image(),
    };
    let wire = read("root")?;
    let start = Instant::now();
    validator::validate_candidate(&context, &final_effect, &wire, &utxos, &images)?;
    println!(
        "split direct import accepted in {:?} ({} receipt bytes)",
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
    // Cross-tier negative: the same v3 wire and the same approved images must
    // not satisfy the fused context — the tier is part of the approved
    // statement, and the v2 journal shape never matches a v3 wire.
    let fused = validator::Context {
        chain_id: CHAIN,
        guest_version: epic_stark_logic::CUTTHROUGH_GUEST_VERSION,
        tier: validator::Tier::Fused,
    };
    let err = validator::validate_candidate(&fused, &final_effect, &wire, &utxos, &images)
        .expect_err("fused context must reject the v3 wire");
    println!("fused context rejects the v3 wire: {err}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_tx_v2(stdin: Vec<u8>, receipts: Vec<Receipt>) -> Result<risc0_zkvm::SessionInfo> {
        let mut builder = ExecutorEnv::builder();
        builder.write_slice(&stdin);
        for r in receipts {
            builder.add_assumption(r);
        }
        LocalProver::new("local").execute(builder.build()?, &program(TX_V2_ELF))
    }

    fn run_root_v3(stdin: Vec<u8>, receipts: Vec<Receipt>) -> Result<risc0_zkvm::SessionInfo> {
        let mut builder = ExecutorEnv::builder();
        builder.write_slice(&stdin);
        for r in receipts {
            builder.add_assumption(r);
        }
        LocalProver::new("local").execute(builder.build()?, &program(ROOT_V3_ELF))
    }

    #[test]
    fn split_tx_expectations_are_fixture_derived() {
        // Journal lengths, fixture bindings, and image bindings.
        let j1 = expected_tx_v2("t1");
        assert_eq!(j1.len(), 188);
        assert!(j1.starts_with(b"MWID:EPIC:AUTHTX:v2\0"));
        assert_eq!(&j1[20..52], &CHAIN);
        assert_eq!(&j1[52..60], &2u64.to_be_bytes());
        let sha1 = unhex(fixture()["t1"]["sha256_hex"].as_str().unwrap());
        assert_eq!(&j1[60..92], &sha1);
        let li: [u8; 32] = leaf_image().unwrap().into();
        let ci: [u8; 32] = cred_image().into();
        assert_eq!(&j1[92..124], &li[..], "tx journal pins the v2 leaf image");
        assert_eq!(&j1[124..156], &ci[..], "tx journal pins the credential image");
        let claim = expected_leaf_v2(&CLAIMS[0]);
        assert_eq!(&j1[156..188], Impl::hash_bytes(&claim).as_bytes());
        let j2 = expected_tx_v2("t2");
        assert_ne!(j1[60..92], j2[60..92]);
        let root = expected_root_v3();
        assert_eq!(root.len(), 224);
        assert!(root.starts_with(b"MWID:EPIC:CUTTHROUGH:v3\0"));
        assert_eq!(&root[24..56], &CHAIN);
        assert_eq!(&root[56..64], &3u64.to_be_bytes());
        assert_eq!(&root[64..96], &li[..]);
        assert_eq!(&root[96..128], &tx_v2_image().unwrap().as_bytes()[..]);
        assert_eq!(&root[128..160], &ci[..]);
        assert_eq!(
            &root[160..192],
            &unhex(fixture()["aggregate"]["sha256_hex"].as_str().unwrap())
        );
        let records: Vec<[u8; 98]> = anchors()
            .chunks_exact(98)
            .map(|c| c.try_into().unwrap())
            .collect();
        assert_eq!(&root[192..224], &anchor_set_digest(&records));
        // Stdin sizes: tx 32+32+32+8+913+8+294+8+224, root 32*4+8+913+8+913+8+294+188+188.
        assert_eq!(tx_stdin("t1").len(), 1551);
        assert_eq!(root_stdin().len(), 2648);
    }

    #[test]
    fn split_tx_execute() {
        for claim in CLAIMS.iter() {
            let session = run_tx_v2(tx_stdin(claim.tx), vec![leaf_receipt(claim.wallet)]).unwrap();
            assert_eq!(
                session.journal.bytes,
                expected_tx_v2(claim.tx),
                "{} guest journal matches the independent expectation",
                claim.tx
            );
            assert_eq!(session.journal.bytes.len(), 188);
        }
    }

    #[test]
    fn split_root_execute() {
        let session = run_root_v3(
            root_stdin(),
            vec![tx_receipt("t1"), tx_receipt("t2")],
        )
        .unwrap();
        assert_eq!(session.journal.bytes, expected_root_v3());
        assert_eq!(session.journal.bytes.len(), 224);
        let ci: [u8; 32] = cred_image().into();
        assert_eq!(
            &session.journal.bytes[128..160],
            &ci[..],
            "root journal pins the credential image"
        );
    }

    #[test]
    fn split_tx_rejects_bad_claims() {
        // (a) Missing leaf receipts: structural checks pass, but the recursion
        // syscall finds no assumption for the claimed leaf image.
        for name in ["t1", "t2"] {
            assert!(
                run_tx_v2(tx_stdin(name), vec![]).is_err(),
                "missing {name} leaf receipt must fail"
            );
        }

        // (b) Duplicate claim: two copies of Bob's v2 leaf claim against T2.
        // Coverage fails in the guest logic before any assumption is consulted.
        let bob = expected_leaf_v2(&CLAIMS[1]);
        let stdin =
            tx_stdin_claims_v2("t2", leaf_image().unwrap(), cred_image(), &[bob.clone(), bob]);
        assert!(run_tx_v2(stdin, vec![]).is_err(), "duplicate claim must fail");

        // (c) Missing claim: empty claim list cannot cover the protected input.
        let stdin = tx_stdin_claims_v2("t1", leaf_image().unwrap(), cred_image(), &[]);
        assert!(run_tx_v2(stdin, vec![]).is_err(), "missing claim must fail");

        // (d) Fused v1 leaf tag (same 23 bytes) spliced into the v2 claim:
        // the tag check rejects before any assumption is consulted.
        let mut bad_claim = expected_leaf_v2(&CLAIMS[0]);
        bad_claim[..23].copy_from_slice(b"MWID:EPIC:AUTHINPUT:v1\0");
        let stdin =
            tx_stdin_claims_v2("t1", leaf_image().unwrap(), cred_image(), &[bad_claim]);
        assert!(run_tx_v2(stdin, vec![]).is_err(), "fused v1 leaf tag must fail");

        // (e) Tampered effect digest inside the claim (offset 63): the claim
        // no longer binds this transaction's effect.
        let mut bad_claim = expected_leaf_v2(&CLAIMS[0]);
        bad_claim[63] ^= 1;
        let stdin =
            tx_stdin_claims_v2("t1", leaf_image().unwrap(), cred_image(), &[bad_claim]);
        assert!(run_tx_v2(stdin, vec![]).is_err(), "tampered claim digest must fail");

        // (f) Wrong credential image: the rogue guest's image instead of the
        // approved credential guest. The claim's trailing image field no
        // longer matches, so the structural check rejects.
        let rogue = compute_image_id(&program(leaf_v2::ROGUE_ELF)).unwrap();
        let stdin = tx_stdin_claims_v2("t1", leaf_image().unwrap(), rogue, &[
            expected_leaf_v2(&CLAIMS[0]),
        ]);
        assert!(run_tx_v2(stdin, vec![]).is_err(), "rogue credential image must fail");

        // (g) Wrong leaf image in stdin: structural checks pass (leaf image
        // is not part of the claim), but env::verify looks for an assumption
        // matching the fused leaf image and finds none.
        let fused = compute_image_id(&program(leaf::AUTH_ELF)).unwrap();
        let stdin =
            tx_stdin_claims_v2("t1", fused, cred_image(), &[expected_leaf_v2(&CLAIMS[0])]);
        assert!(
            run_tx_v2(stdin, vec![leaf_receipt("alice")]).is_err(),
            "fused leaf image must fail assumption verification"
        );
    }

    #[test]
    fn split_root_rejects_bad_inputs() {
        // (a) Tampered T2 with the original child journal: the structural
        // digest binding rejects before any assumption is consulted.
        let stdin = root_stdin_claims(&tampered_t2(), &expected_tx_v2("t1"), &expected_tx_v2("t2"));
        assert!(run_root_v3(stdin, vec![]).is_err(), "inconsistent tamper must fail");

        // (b) No receipts at all: env::verify finds no child receipts.
        assert!(
            run_root_v3(root_stdin(), vec![]).is_err(),
            "root without child receipts must fail"
        );

        // (c) Claim consistently re-bound to the tampered T2 digest while the
        // original T2 bytes are presented: the child journal binds a digest
        // that no longer matches the presented transaction.
        let t2 = tampered_t2();
        let stdin = root_stdin_claims(&t2, &expected_tx_v2("t1"), &consistent_claim_for_v2(&t2));
        assert!(run_root_v3(stdin, vec![]).is_err(), "consistent re-claim of tampered effect must fail");

        // (d) Swapped child journals: each must bind its own transaction's
        // effect digest.
        let stdin = root_stdin_claims(
            &tx("t2"),
            &expected_tx_v2("t2"),
            &expected_tx_v2("t1"),
        );
        assert!(run_root_v3(stdin, vec![]).is_err(), "swapped claims must fail");
    }
}

/// Full artifact verification, run only when the real receipts exist.
#[cfg(test)]
fn check_artifacts() -> Result<()> {
    verify_root()?;
    let tx_img = tx_v2_image()?;
    let root_img = root_v3_image()?;
    let root_elf = program(ROOT_V3_ELF);
    let local = LocalProver::new("local");
    let alice: Receipt = codec().deserialize(&read("leaf-alice")?)?;
    let c1: Receipt = codec().deserialize(&read("tx-t1")?)?;
    let c2: Receipt = codec().deserialize(&read("tx-t2")?)?;
    let wire = read("root")?;

    // Transaction level: Bob's receipt must not be substitutable by Alice's.
    let tx_elf = program(TX_V2_ELF);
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
    builder.write_slice(&root_stdin_claims(&t2, &expected_tx_v2("t1"), &consistent_claim_for_v2(&t2)));
    builder.add_assumption(c1);
    builder.add_assumption(c2);
    ensure!(
        local.execute(builder.build()?, &root_elf).is_err(),
        "a consistent re-claim of a tampered effect must fail"
    );

    // Journal boundary flips on the root expectation (v3: tag(24) ||
    // chain(32) || version(8) || leaf(32) || tx(32) || cred(32) ||
    // aggregate(32) || anchor_set(32)).
    for offset in [24, 56, 64, 96, 128, 160, 192, 223] {
        let mut bad = expected_root_v3();
        bad[offset] ^= 1;
        ensure!(Session(Some(bad)).check(root_img, &wire).is_err());
    }
    // Image substitution, truncation, corrupted proof bytes.
    ensure!(Session(Some(expected_root_v3())).check(leaf_image()?, &wire).is_err());
    ensure!(Session(Some(expected_root_v3())).check(Digest::ZERO, &wire).is_err());
    ensure!(
        Session(Some(expected_root_v3())).check(tx_img, &wire[..wire.len() - 1]).is_err()
    );
    let mut bad = wire.clone();
    let mid = bad.len() / 2;
    bad[mid] ^= 1;
    ensure!(Session(Some(expected_root_v3())).check(root_img, &bad).is_err());
    // Transaction receipts must not cross-verify against the wrong expectation.
    let t1_wire = read("tx-t1")?;
    ensure!(
        Session(Some(expected_tx_v2("t2"))).check(tx_img, &t1_wire).is_err()
    );
    Ok(())
}

#[test]
#[ignore = "requires real split leaf, tx, and root receipts"]
fn real_receipts_v2() {
    check_artifacts().unwrap();
}
