//! Leaf receipt proving and verification for the `authorized_input` guest.
//! Every check reconstructs the expected journal from the frozen fixture,
//! never from guest output.
use super::*;
use risc0_binfmt::ProgramBinary;
use risc0_zkvm::{compute_image_id, ExecutorEnv, LocalProver, ProverOpts};
use std::fs;

pub(super) const AUTH_ELF: &[u8] = include_bytes!(
    "../../../guest/target/riscv32im-risc0-zkvm-elf/release/authorized_input"
);

fn program(elf: &[u8]) -> Vec<u8> {
    ProgramBinary::new(elf, risc0_zkos_v1compat::V1COMPAT_ELF).encode()
}

fn read(name: &str) -> Result<Vec<u8>> {
    Ok(fs::read(file(name))?)
}

fn prove(claim: &Claim) -> Result<(Vec<u8>, std::time::Duration)> {
    let elf = program(AUTH_ELF);
    let env = ExecutorEnv::builder()
        .write_slice(&stdin(claim))
        .build()?;
    let start = Instant::now();
    let receipt = LocalProver::new("local")
        .prove_with_opts(env, &elf, &ProverOpts::succinct())?
        .receipt;
    Ok((codec().serialize(&receipt)?, start.elapsed()))
}

pub fn leaves() -> Result<()> {
    fs::create_dir_all(file(""))?;
    let image = compute_image_id(&program(AUTH_ELF))?;
    for claim in CLAIMS.iter() {
        let (wire, elapsed) = prove(claim)?;
        Session(Some(expected(claim))).check(image, &wire)?;
        fs::write(file(claim.file), &wire)?;
        println!(
            "{}: verified against independent expectation, {} bytes, proving {elapsed:?}",
            claim.wallet,
            wire.len()
        );
    }
    Ok(())
}

pub fn verify() -> Result<()> {
    let image = compute_image_id(&program(AUTH_ELF))?;
    for claim in CLAIMS.iter() {
        let wire = read(claim.file)?;
        let start = Instant::now();
        Session(Some(expected(claim))).check(image, &wire)?;
        println!(
            "{} verified in {:?} against independent expectation ({} bytes)",
            claim.wallet,
            start.elapsed(),
            wire.len()
        );
    }
    // A duplicated receipt of one spend must never satisfy the other claim.
    let a = read(CLAIMS[0].file)?;
    let b = read(CLAIMS[1].file)?;
    ensure!(
        Session(Some(expected(&CLAIMS[1]))).check(image, &a).is_err(),
        "A receipt must not satisfy B's claim"
    );
    ensure!(
        Session(Some(expected(&CLAIMS[0]))).check(image, &b).is_err(),
        "B receipt must not satisfy A's claim"
    );
    println!("duplicate receipts cannot satisfy the other claim");
    Ok(())
}

#[cfg(test)]
fn check_artifacts() -> Result<()> {
    let image = compute_image_id(&program(AUTH_ELF))?;
    let a = read(CLAIMS[0].file)?;
    let b = read(CLAIMS[1].file)?;
    // Cross-substitution in both directions.
    ensure!(Session(Some(expected(&CLAIMS[1]))).check(image, &a).is_err());
    ensure!(Session(Some(expected(&CLAIMS[0]))).check(image, &b).is_err());
    // Every journal field is bound: flip one byte at each field boundary.
    for claim in CLAIMS.iter() {
        let wire = if claim.wallet == "alice" { &a } else { &b };
        for offset in [23, 55, 63, 95, 128, 191] {
            let mut bad = expected(claim);
            bad[offset] ^= 1;
            ensure!(Session(Some(bad)).check(image, wire).is_err());
        }
    }
    // Image substitution, truncated wire, corrupted seal.
    ensure!(Session(Some(expected(&CLAIMS[0])))
        .check(risc0_zkvm::Digest::ZERO, &a)
        .is_err());
    ensure!(Session(Some(expected(&CLAIMS[0])))
        .check(image, &a[..a.len() - 1])
        .is_err());
    let mut corrupted: Receipt = codec().deserialize(&a)?;
    if let InnerReceipt::Succinct(s) = &mut corrupted.inner {
        s.seal[0] ^= 1;
    }
    ensure!(Session(Some(expected(&CLAIMS[0])))
        .check(image, &codec().serialize(&corrupted)?)
        .is_err());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_expectations_are_fixture_derived() {
        let (a, b) = (expected(&CLAIMS[0]), expected(&CLAIMS[1]));
        assert_eq!(a.len(), 192);
        assert!(a.starts_with(b"MWID:EPIC:AUTHINPUT:v1\0"));
        assert_eq!(&a[23..55], &CHAIN);
        assert_eq!(&a[55..63], &1u64.to_be_bytes());
        assert_ne!(a, b, "distinct spends bind distinct journals");
        // Private inputs are well-formed and wallet-specific.
        // Layout: witness(122) || claimed(98) || chain(32) || tx_len(8)
        //         || tx(913) || num_records(8) || anchors(3*98) = 1475.
        let (ia, ib) = (stdin(&CLAIMS[0]), stdin(&CLAIMS[1]));
        assert_eq!(ia.len(), 1475);
        assert_eq!(ib.len(), 1475);
        assert_ne!(&ia[..122], &ib[..122], "distinct wallet witnesses");
        assert_ne!(&ia[122..220], &ib[122..220], "distinct claimed records");
        assert_eq!(&ia[220..252], &CHAIN, "one research chain");
        assert_ne!(&ia[260..1173], &ib[260..1173], "distinct transactions");
        assert_eq!(
            &ia[1181..],
            &ib[1181..],
            "identical authenticated anchor list"
        );
    }

    #[test]
    #[ignore = "requires real leaf receipts for A/T1 and B/T2"]
    fn real_receipts() {
        check_artifacts().unwrap();
    }
}
