//! Spend-leaf receipt proving and verification for the `auth_input_v2` guest
//! (credential-split chain). Every check reconstructs the expected journal
//! from the frozen fixtures, the Python golden `h_auth`, and the stored
//! credential receipt — never from guest output.
use super::*;
use risc0_binfmt::ProgramBinary;
use risc0_zkvm::{compute_image_id, ExecutorEnv, LocalProver, ProverOpts};
use std::fs;

pub(super) const LEAF_V2_ELF: &[u8] = include_bytes!(
    "../../../guest/target/riscv32im-risc0-zkvm-elf/release/auth_input_v2"
);
#[cfg(test)]
pub(super) const ROGUE_ELF: &[u8] = include_bytes!(
    "../../../guest/target/riscv32im-risc0-zkvm-elf/release/rogue_credential"
);

fn program(elf: &[u8]) -> Vec<u8> {
    ProgramBinary::new(elf, risc0_zkos_v1compat::V1COMPAT_ELF).encode()
}

fn read(name: &str) -> Result<Vec<u8>> {
    Ok(fs::read(split_file(name))?)
}

/// Stored credential receipt produced by `split-credentials` (Task 2).
fn credential_receipt(name: &str) -> Receipt {
    let wire = read(&format!("cred-{name}"))
        .unwrap_or_else(|e| panic!("missing credential artifact cred-{name}: run `split-credentials` first: {e}"));
    codec().deserialize(&wire).unwrap()
}

fn leaf_image() -> Result<Digest> {
    compute_image_id(&program(LEAF_V2_ELF))
}

fn prove(claim: &Claim) -> Result<(Vec<u8>, std::time::Duration)> {
    let elf = program(LEAF_V2_ELF);
    let mut builder = ExecutorEnv::builder();
    builder.write_slice(&leaf_v2_stdin(claim));
    builder.add_assumption(credential_receipt(claim.wallet));
    let env = builder.build()?;
    let start = Instant::now();
    let receipt = LocalProver::new("local")
        .prove_with_opts(env, &elf, &ProverOpts::succinct())?
        .receipt;
    Ok((codec().serialize(&receipt)?, start.elapsed()))
}

pub fn leaves() -> Result<()> {
    fs::create_dir_all(split_file(""))?;
    let image = leaf_image()?;
    for claim in CLAIMS.iter() {
        let (wire, elapsed) = prove(claim)?;
        Session(Some(expected_leaf_v2(claim))).check(image, &wire)?;
        fs::write(split_file(claim.file), &wire)?;
        println!(
            "{}: verified against independent expectation, {} bytes, proving {elapsed:?}",
            claim.wallet,
            wire.len()
        );
    }
    Ok(())
}

pub fn verify() -> Result<()> {
    let image = leaf_image()?;
    for claim in CLAIMS.iter() {
        let wire = read(claim.file)?;
        let start = Instant::now();
        Session(Some(expected_leaf_v2(claim))).check(image, &wire)?;
        println!(
            "{} verified in {:?} against independent expectation ({} bytes)",
            claim.wallet,
            start.elapsed(),
            wire.len()
        );
    }
    // A leaf of one spend must never satisfy the other claim.
    let a = read(CLAIMS[0].file)?;
    let b = read(CLAIMS[1].file)?;
    ensure!(
        Session(Some(expected_leaf_v2(&CLAIMS[1]))).check(image, &a).is_err(),
        "alice's leaf must not satisfy bob's claim"
    );
    ensure!(
        Session(Some(expected_leaf_v2(&CLAIMS[0]))).check(image, &b).is_err(),
        "bob's leaf must not satisfy alice's claim"
    );
    println!("split leaves cannot satisfy the other claim");
    Ok(())
}

#[cfg(test)]
fn check_artifacts() -> Result<()> {
    let image = leaf_image()?;
    let a = read(CLAIMS[0].file)?;
    let b = read(CLAIMS[1].file)?;
    // Cross-substitution in both directions.
    ensure!(Session(Some(expected_leaf_v2(&CLAIMS[1]))).check(image, &a).is_err());
    ensure!(Session(Some(expected_leaf_v2(&CLAIMS[0]))).check(image, &b).is_err());
    // Every journal field is bound: flip one byte at each field boundary.
    // Layout: tag(23) || chain(32) || version(8) || effect_digest(32)
    //         || C(33) || P(64) || cred_image(32).
    for claim in CLAIMS.iter() {
        let wire = if claim.wallet == "alice" { &a } else { &b };
        for offset in [23, 55, 63, 95, 128, 192, 223] {
            let mut bad = expected_leaf_v2(claim);
            bad[offset] ^= 1;
            ensure!(Session(Some(bad)).check(image, wire).is_err());
        }
    }
    // Image substitution, truncated wire, corrupted seal.
    ensure!(
        Session(Some(expected_leaf_v2(&CLAIMS[0])))
            .check(risc0_zkvm::Digest::ZERO, &a)
            .is_err()
    );
    ensure!(
        Session(Some(expected_leaf_v2(&CLAIMS[0])))
            .check(image, &a[..a.len() - 1])
            .is_err()
    );
    let mut corrupted: Receipt = codec().deserialize(&a)?;
    if let InnerReceipt::Succinct(s) = &mut corrupted.inner {
        s.seal[0] ^= 1;
    }
    ensure!(
        Session(Some(expected_leaf_v2(&CLAIMS[0])))
            .check(image, &codec().serialize(&corrupted)?)
            .is_err()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use epic_stark_logic::auth_hash;

    fn golden() -> Value {
        serde_json::from_str(SPLIT_GOLDEN).unwrap()
    }

    #[test]
    fn split_leaf_execute() {
        for claim in CLAIMS.iter() {
            // Wallet-side spend-time re-derivation must agree with the
            // Python golden h_auth: the secret is never persisted, so the
            // fixture root is the only independent source.
            let g = golden();
            let h_auth: [u8; 64] = unhex(
                g["wallets"][claim.wallet]["h_auth_hex"].as_str().unwrap(),
            )
            .try_into()
            .unwrap();
            assert_eq!(
                auth_hash(&presented_secret(claim.wallet)).to_vec(),
                h_auth,
                "{} presented secret hashes to the golden h_auth",
                claim.wallet
            );

            let mut builder = ExecutorEnv::builder();
            builder.write_slice(&leaf_v2_stdin(claim));
            builder.add_assumption(credential_receipt(claim.wallet));
            let session = LocalProver::new("local")
                .execute(builder.build().unwrap(), &program(LEAF_V2_ELF))
                .unwrap();
            assert_eq!(
                session.journal.bytes,
                expected_leaf_v2(claim),
                "{} guest journal matches the independent expectation",
                claim.wallet
            );
            assert_eq!(session.journal.bytes.len(), 224);
            let ci: [u8; 32] = cred_image().into();
            assert_eq!(&session.journal.bytes[192..], &ci[..], "leaf journal pins the credential guest image");
        }
    }

    #[test]
    fn split_leaf_rejects_bad_inputs() {
        let run = |stdin: Vec<u8>, with_receipt: bool| {
            let mut builder = ExecutorEnv::builder();
            builder.write_slice(&stdin);
            if with_receipt {
                builder.add_assumption(credential_receipt("alice"));
            }
            LocalProver::new("local")
                .execute(builder.build().unwrap(), &program(LEAF_V2_ELF))
        };
        let stdin = || leaf_v2_stdin(&CLAIMS[0]);

        // Wrong 64-byte secret: zero padding. A blind factor is never the
        // authorization secret; neither is an all-zero string.
        let mut bad = stdin();
        bad[..64].fill(0);
        assert!(run(bad, true).is_err(), "zero secret must abort");

        // Another output's secret: bob's presented secret against alice's
        // credential journal.
        let mut bad = stdin();
        bad[..64].copy_from_slice(&presented_secret("bob"));
        assert!(
            run(bad, true).is_err(),
            "another output's secret must abort"
        );

        // Tampered credential fields (h_auth, C, P): the journal no longer
        // matches the committed journal of the credential receipt.
        // Offsets inside the stdin credential_journal field (starts at 128):
        // h_auth at +160, C at +63, P at +96.
        for offset in [128 + 160, 128 + 63, 128 + 96] {
            let mut bad = stdin();
            bad[offset] ^= 1;
            assert!(
                run(bad, true).is_err(),
                "tampered credential field at {offset} must abort"
            );
        }

        // Missing assumption: no credential receipt provided at all.
        assert!(run(stdin(), false).is_err(), "missing assumption must abort");

        // Fused v1 leaf journal (192 B) spliced in place of the 224-byte
        // credential journal: the guest reads a fixed 224-byte journal, so
        // the assumption check (or the read) aborts.
        let mut bad = stdin();
        bad.splice(128..352, expected(&CLAIMS[0]).iter().copied());
        assert!(run(bad, true).is_err(), "fused v1 journal must abort");
    }

    #[test]
    fn split_leaf_wrong_image() {
        // Only stdin cred_image changes; the credential receipt and journal
        // stay fixed. env::verify looks for an assumption matching the
        // claimed image and finds none.
        let mut stdin = leaf_v2_stdin(&CLAIMS[0]);
        stdin[96] ^= 1; // first byte of cred_image (presented 64 + chain 32)
        let mut builder = ExecutorEnv::builder();
        builder.write_slice(&stdin);
        builder.add_assumption(credential_receipt("alice"));
        assert!(
            LocalProver::new("local")
                .execute(builder.build().unwrap(), &program(LEAF_V2_ELF))
                .is_err(),
            "wrong credential image must fail assumption verification"
        );
    }

    #[test]
    fn rogue_credential_guest_forges_journal() {
        // The rogue guest commits a well-formed AUTHCRED:v1 journal for any
        // (C, P) with h_auth = SHA512(attacker-chosen secret) — no wallet
        // derivation ran. Its image must never be approved (Task 5 G3).
        let r = record("alice");
        let secret = [7u8; 64];
        let mut stdin = Vec::new();
        stdin.extend(CHAIN);
        stdin.push(r[0]); // features
        stdin.extend(&r[1..34]); // C
        stdin.extend(&r[34..98]); // P
        stdin.extend(secret);
        assert_eq!(stdin.len(), 194);
        let session = LocalProver::new("local")
            .execute(
                ExecutorEnv::builder().write_slice(&stdin).build().unwrap(),
                &program(ROGUE_ELF),
            )
            .unwrap();
        let mut forged = expected_credential("alice");
        forged[160..].copy_from_slice(&auth_hash(&secret));
        assert_eq!(session.journal.bytes, forged);
        assert_ne!(
            session.journal.bytes,
            expected_credential("alice"),
            "forged journal must not equal the real credential"
        );
    }

    #[test]
    #[ignore = "requires real split leaf receipts for alice and bob"]
    fn real_leaf_receipts_v2() {
        check_artifacts().unwrap();
    }
}
