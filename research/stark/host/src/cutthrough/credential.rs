//! Credential receipt proving and verification for the `auth_credential` guest.
//! Every check reconstructs the expected journal from the frozen fixtures
//! (`cutthrough-v1.json` records plus the Python-generated golden fixture),
//! never from guest output.
use super::*;
use risc0_binfmt::ProgramBinary;
use risc0_zkvm::{compute_image_id, ExecutorEnv, LocalProver, ProverOpts};
use std::fs;

pub(super) const CRED_ELF: &[u8] = include_bytes!(
    "../../../guest/target/riscv32im-risc0-zkvm-elf/release/auth_credential"
);

/// The wallets with credential artifacts in the split demo.
const CRED_WALLETS: [&str; 2] = ["alice", "bob"];

fn program(elf: &[u8]) -> Vec<u8> {
    ProgramBinary::new(elf, risc0_zkos_v1compat::V1COMPAT_ELF).encode()
}

fn read(name: &str) -> Result<Vec<u8>> {
    Ok(fs::read(split_file(name))?)
}

fn prove(name: &str) -> Result<(Vec<u8>, std::time::Duration)> {
    let elf = program(CRED_ELF);
    let env = ExecutorEnv::builder()
        .write_slice(&credential_stdin(name))
        .build()?;
    let start = Instant::now();
    let receipt = LocalProver::new("local")
        .prove_with_opts(env, &elf, &ProverOpts::succinct())?
        .receipt;
    Ok((codec().serialize(&receipt)?, start.elapsed()))
}

pub fn credentials() -> Result<()> {
    fs::create_dir_all(split_file(""))?;
    let image = compute_image_id(&program(CRED_ELF))?;
    println!("credential image={image}");
    for name in CRED_WALLETS {
        let (wire, elapsed) = prove(name)?;
        Session(Some(expected_credential(name))).check(image, &wire)?;
        fs::write(split_file(&format!("cred-{name}")), &wire)?;
        println!(
            "{name}: credential verified against independent expectation, {} bytes, proving {elapsed:?}",
            wire.len()
        );
    }
    Ok(())
}

pub fn verify() -> Result<()> {
    let image = compute_image_id(&program(CRED_ELF))?;
    for name in CRED_WALLETS {
        let wire = read(&format!("cred-{name}"))?;
        let start = Instant::now();
        Session(Some(expected_credential(name))).check(image, &wire)?;
        println!(
            "{name} credential verified in {:?} against independent expectation ({} bytes)",
            start.elapsed(),
            wire.len()
        );
    }
    // A credential of one output must never satisfy the other's expectation.
    let a = read("cred-alice")?;
    let b = read("cred-bob")?;
    ensure!(
        Session(Some(expected_credential("bob"))).check(image, &a).is_err(),
        "alice's credential must not satisfy bob's expectation"
    );
    ensure!(
        Session(Some(expected_credential("alice"))).check(image, &b).is_err(),
        "bob's credential must not satisfy alice's expectation"
    );
    println!("credentials cannot satisfy the other output's expectation");
    Ok(())
}

#[cfg(test)]
fn check_artifacts() -> Result<()> {
    let image = compute_image_id(&program(CRED_ELF))?;
    let a = read("cred-alice")?;
    let b = read("cred-bob")?;
    // Cross-substitution in both directions.
    ensure!(Session(Some(expected_credential("bob"))).check(image, &a).is_err());
    ensure!(Session(Some(expected_credential("alice"))).check(image, &b).is_err());
    // Every journal field is bound: flip one byte at each field boundary.
    // Layout: tag(22) || chain(32) || version(8) || record(98) || h_auth(64).
    for name in CRED_WALLETS {
        let wire = if name == "alice" { &a } else { &b };
        for offset in [22, 54, 62, 63, 96, 160, 223] {
            let mut bad = expected_credential(name);
            bad[offset] ^= 1;
            ensure!(Session(Some(bad)).check(image, wire).is_err());
        }
    }
    // Image substitution, truncated wire, corrupted seal.
    ensure!(Session(Some(expected_credential("alice")))
        .check(risc0_zkvm::Digest::ZERO, &a)
        .is_err());
    ensure!(Session(Some(expected_credential("alice")))
        .check(image, &a[..a.len() - 1])
        .is_err());
    let mut corrupted: Receipt = codec().deserialize(&a)?;
    if let InnerReceipt::Succinct(s) = &mut corrupted.inner {
        s.seal[0] ^= 1;
    }
    ensure!(Session(Some(expected_credential("alice")))
        .check(image, &codec().serialize(&corrupted)?)
        .is_err());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use epic_stark_logic::{auth_hash, derive_auth_secret};

    fn golden() -> Value {
        serde_json::from_str(SPLIT_GOLDEN).unwrap()
    }

    #[test]
    fn credential_fixtures_are_independent() {
        let g = golden();
        for name in CRED_WALLETS {
            // Guest private input: witness(122) || claimed(98) || chain(32).
            let stdin = credential_stdin(name);
            assert_eq!(stdin.len(), 252);
            let w = wallet(name);
            assert_eq!(&stdin[..32], &unhex(w["root_secret_hex"].as_str().unwrap()));
            // R1: the witness chain code is a derivation parameter and is
            // intentionally NOT the journal chain id.
            assert_ne!(&stdin[32..64], &CHAIN[..]);
            assert_eq!(&stdin[122..220], &record(name), "claimed record bytes");
            assert_eq!(&stdin[220..252], &CHAIN, "one research chain");

            // Independent expected journal: fixture record bytes + golden h_auth.
            let expected = expected_credential(name);
            assert_eq!(expected.len(), 224);
            assert!(expected.starts_with(b"MWID:EPIC:AUTHCRED:v1\0"));
            assert_eq!(&expected[22..54], &CHAIN);
            assert_eq!(&expected[54..62], &1u64.to_be_bytes());
            assert_eq!(&expected[62..160], &record(name));
            assert_eq!(
                expected,
                unhex(g["wallets"][name]["credential_journal_hex"].as_str().unwrap()),
                "{name} journal equals the Python golden fixture"
            );

            // Rust logic reproduces the Python-derived h_auth from the fixture
            // witness and record: cross-implementation agreement.
            let root: [u8; 32] =
                unhex(w["root_secret_hex"].as_str().unwrap()).try_into().unwrap();
            let c: [u8; 33] = record(name)[1..34].try_into().unwrap();
            let p: [u8; 64] = record(name)[34..98].try_into().unwrap();
            let h_auth = auth_hash(&derive_auth_secret(&root, &c, &p));
            assert_eq!(
                h_auth.to_vec(),
                unhex(g["wallets"][name]["h_auth_hex"].as_str().unwrap())
            );
            assert_eq!(&expected[160..], &h_auth[..]);
        }
        assert_ne!(
            expected_credential("alice"),
            expected_credential("bob"),
            "distinct outputs bind distinct credentials"
        );
    }

    #[test]
    fn credential_guest_execute() {
        for name in CRED_WALLETS {
            let env = ExecutorEnv::builder()
                .write_slice(&credential_stdin(name))
                .build()
                .unwrap();
            let session = LocalProver::new("local")
                .execute(env, &program(CRED_ELF))
                .unwrap();
            assert_eq!(
                session.journal.bytes,
                expected_credential(name),
                "{name} guest journal matches the independent expectation"
            );
        }
    }

    #[test]
    fn credential_guest_rejects_bad_inputs() {
        let run = |stdin: Vec<u8>| {
            LocalProver::new("local")
                .execute(ExecutorEnv::builder().write_slice(&stdin).build().unwrap(), &program(CRED_ELF))
        };

        // Wrong claimed (C, P): alice's witness against bob's record.
        let mut stdin = credential_stdin("alice");
        stdin[122..220].copy_from_slice(&record("bob"));
        assert!(
            run(stdin).is_err(),
            "alice's witness must not authorize bob's output"
        );

        // Tampered witness root.
        let mut stdin = credential_stdin("alice");
        stdin[0] ^= 1;
        assert!(run(stdin).is_err(), "tampered witness root must abort");

        // Tampered witness chain code: a derivation input no longer matches.
        let mut stdin = credential_stdin("alice");
        stdin[32] ^= 1;
        assert!(run(stdin).is_err(), "tampered witness chain code must abort");

        // Wrong journal chain id. The guest cannot cross-check it against the
        // witness (R1: the witness chain code is a derivation parameter, not
        // the chain id), so it executes — but the committed journal no longer
        // matches the independent expectation and the receiver rejects it.
        let mut stdin = credential_stdin("alice");
        stdin[220..252].fill(0x43);
        let session = run(stdin).unwrap();
        assert_ne!(session.journal.bytes, expected_credential("alice"));
        assert_eq!(&session.journal.bytes[22..54], &[0x43; 32]);
    }

    #[test]
    #[ignore = "requires real credential receipts"]
    fn real_credentials() {
        check_artifacts().unwrap();
    }
}
