//! Fixed two-spend research fixture. Context slots stand in for spend digests.
use super::*;
use risc0_zkvm::sha::{Impl, Sha256};
use std::{fs, path::PathBuf};

const PAIR_ELF: &[u8] = include_bytes!("../../guest/target/riscv32im-risc0-zkvm-elf/release/pair");
const LEAF: &[u8] = b"MWID:EPIC:STARK:v1\0";
const LEN: usize = LEAF.len() + 32 + 33 + 64 + 32;
type Public = [u8; LEN];

fn file(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target/pair-demo")
        .join(name)
}

fn program(elf: &[u8]) -> Vec<u8> {
    ProgramBinary::new(elf, risc0_zkos_v1compat::V1COMPAT_ELF).encode()
}

fn statements() -> [Public; 2] {
    let public: [Value; 2] = serde_json::from_str(include_str!("../public-pair.json")).unwrap();
    std::array::from_fn(|i| {
        expected(&public[i], &[0x42; 32], &[1 + i as u8; 32])
            .try_into()
            .unwrap()
    })
}

fn validate(items: &[Public]) -> Result<()> {
    ensure!(items.len() == 2, "need exactly two statements");
    let c = LEAF.len() + 32;
    ensure!(
        items[0].starts_with(LEAF) && items[0][..c] == items[1][..c],
        "domain or chain mismatch"
    );
    ensure!(
        items[0][c..c + 33] < items[1][c..c + 33],
        "duplicate or unsorted commitments"
    );
    Ok(())
}

fn batch_digest(leaf: Digest, items: &[Public]) -> Result<Vec<u8>> {
    validate(items)?;
    let mut message = b"MWID:EPIC:STARK:PAIR:v1\0".to_vec();
    message.extend_from_slice(leaf.as_bytes());
    for item in items {
        message.extend_from_slice(item);
    }
    Ok(Impl::hash_bytes(&message).as_bytes().to_vec())
}

pub(super) fn leaves() -> Result<()> {
    let elf = program(ELF);
    let image = compute_image_id(&elf)?;
    let cases: Value = serde_json::from_str(CASES)?;
    let local = LocalProver::new("local");
    fs::create_dir_all(file(""))?;
    for (i, journal) in statements().iter().enumerate() {
        let case = &cases["cases"][1 - i];
        let private = input(case, &[0x42; 32], &[1 + i as u8; 32]);
        let env = ExecutorEnv::builder().write_slice(&private).build()?;
        let start = Instant::now();
        let receipt = local
            .prove_with_opts(env, &elf, &ProverOpts::succinct())?
            .receipt;
        let elapsed = start.elapsed();
        let bytes = codec().serialize(&receipt)?;
        Session(Some(journal.to_vec())).check(image, &bytes)?;
        fs::write(file(&format!("leaf-{i}")), &bytes)?;
        println!(
            "{} verified, {} bytes, proving {elapsed:?}",
            case["name"],
            bytes.len()
        );
    }
    Ok(())
}

fn read_leaves() -> Result<[Receipt; 2]> {
    Ok([
        codec().deserialize(&fs::read(file("leaf-0"))?)?,
        codec().deserialize(&fs::read(file("leaf-1"))?)?,
    ])
}

fn pair_env(
    leaf: Digest,
    items: &[Public; 2],
    receipts: impl IntoIterator<Item = Receipt>,
) -> Result<ExecutorEnv<'static>> {
    let mut builder = ExecutorEnv::builder();
    builder
        .write_slice(leaf.as_bytes())
        .write_slice(&items[0])
        .write_slice(&items[1]);
    for receipt in receipts {
        builder.add_assumption(receipt);
    }
    builder.build()
}

pub(super) fn aggregate() -> Result<()> {
    let leaf = compute_image_id(&program(ELF))?;
    let pair = program(PAIR_ELF);
    let items = statements();
    let digest = batch_digest(leaf, &items)?;
    let inputs = read_leaves()?;
    let start = Instant::now();
    let env = pair_env(leaf, &items, inputs)?;
    let result = LocalProver::new("local").prove_with_opts(env, &pair, &ProverOpts::succinct())?;
    let elapsed = start.elapsed();
    let wire = codec().serialize(&result.receipt)?;
    Session(Some(digest)).check(compute_image_id(&pair)?, &wire)?;
    fs::write(file("aggregate"), &wire)?;
    println!(
        "pair: {} bytes, aggregation {elapsed:?}, cycles={} segments={}",
        wire.len(),
        result.stats.user_cycles,
        result.stats.segments
    );
    Ok(())
}

pub(super) fn verify_pair() -> Result<()> {
    let leaf = compute_image_id(&program(ELF))?;
    let image = compute_image_id(&program(PAIR_ELF))?;
    let digest = batch_digest(leaf, &statements())?;
    let wire = fs::read(file("aggregate"))?;
    let start = Instant::now();
    Session(Some(digest)).check(image, &wire)?;
    println!(
        "verified pair in {:?}, {} bytes, leaf={leaf}, pair={image}",
        start.elapsed(),
        wire.len()
    );
    Ok(())
}

#[cfg(test)]
fn check_artifacts() -> Result<()> {
    verify_pair()?;
    let leaf = compute_image_id(&program(ELF))?;
    let pair = program(PAIR_ELF);
    let image = compute_image_id(&pair)?;
    let items = statements();
    let digest = batch_digest(leaf, &items)?;
    let wire = fs::read(file("aggregate"))?;
    let local = LocalProver::new("local");
    let [a, b] = read_leaves()?;
    // The guest must request the actual second assumption, not merely hash its journal.
    for leaves in [vec![a.clone()], vec![b.clone()], vec![a.clone(), a.clone()]] {
        ensure!(local
            .execute(pair_env(leaf, &items, leaves)?, &pair)
            .is_err());
    }
    let mut changed = items;
    changed[1][LEN - 1] ^= 1;
    ensure!(Session(Some(batch_digest(leaf, &changed)?))
        .check(image, &wire)
        .is_err());
    ensure!(Session(Some(batch_digest(Digest::ZERO, &items)?))
        .check(image, &wire)
        .is_err());
    ensure!(Session(Some(digest.clone())).check(leaf, &wire).is_err());
    ensure!(Session(Some(digest.clone()))
        .check(image, &wire[..wire.len() - 1])
        .is_err());
    let mut corrupted: Receipt = codec().deserialize(&wire)?;
    if let InnerReceipt::Succinct(s) = &mut corrupted.inner {
        s.seal[0] ^= 1;
    }
    ensure!(Session(Some(digest))
        .check(image, &codec().serialize(&corrupted)?)
        .is_err());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exactly_two_distinct_canonical_spends_on_one_chain() {
        let [a, b] = statements();
        assert!(validate(&[a, b]).is_ok());
        assert!(validate(&[a]).is_err());
        assert!(validate(&[a, a]).is_err());
        assert!(validate(&[b, a]).is_err());
        let mut other = b;
        other[LEAF.len()] ^= 1;
        assert!(validate(&[a, other]).is_err());
        let mut duplicate = a;
        duplicate[LEN - 1] ^= 1;
        assert!(validate(&[a, duplicate]).is_err());
    }

    #[test]
    fn public_pair_matches_synthetic_spends() {
        let data: Value = serde_json::from_str(CASES).unwrap();
        let [a, b] = statements();
        assert_eq!(
            a.to_vec(),
            expected(&data["cases"][1], &[0x42; 32], &[1; 32])
        );
        assert_eq!(
            b.to_vec(),
            expected(&data["cases"][0], &[0x42; 32], &[2; 32])
        );
    }

    #[test]
    #[ignore = "requires two independently generated leaves and their aggregate"]
    fn real_receipts() {
        check_artifacts().unwrap();
    }
}
