use super::*;
#[path = "tree.rs"]
pub(super) mod tree;
use risc0_zkvm::sha::{Impl, Sha256};
use std::{fs, path::PathBuf};

const BATCH: &[u8] = include_bytes!("../../guest/target/riscv32im-risc0-zkvm-elf/release/batch");
const LEAF: &[u8] = b"MWID:EPIC:STARK:v1\0";
const C: usize = LEAF.len() + 32;
const LEN: usize = C + 33 + 64 + 32;
type Row = [u8; LEN];
fn file(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target/batch-demo")
        .join(name)
}
fn program(elf: &[u8]) -> Vec<u8> {
    ProgramBinary::new(elf, risc0_zkos_v1compat::V1COMPAT_ELF).encode()
}
fn validate(rows: &[Row]) -> Result<()> {
    ensure!((1..=1000).contains(&rows.len()), "batch size");
    ensure!(rows[0].starts_with(LEAF), "domain");
    for w in rows.windows(2) {
        ensure!(w[0][..C] == w[1][..C], "chain mismatch");
        ensure!(w[0][C..C + 33] < w[1][C..C + 33], "duplicate or unsorted");
    }
    Ok(())
}
fn statements(n: usize) -> Result<Vec<Row>> {
    let manifest: Vec<Value> =
        serde_json::from_str(include_str!("../../../vectors/wallets-public.json"))?;
    ensure!(
        (1..=1000).contains(&n) && n <= manifest.len(),
        "invalid size or insufficient fixtures"
    );
    let mut rows = Vec::new();
    for p in &manifest[..n] {
        let context = hex::decode(p["context_hex"].as_str().unwrap())?
            .try_into()
            .unwrap();
        rows.push(expected(p, &[0x42; 32], &context).try_into().unwrap());
    }
    validate(&rows)?;
    Ok(rows)
}

fn leaves(rows: &[Row]) -> Result<()> {
    let cases: Vec<Value> = serde_json::from_str(include_str!("../../../vectors/wallets.json"))?;
    let elf = program(ELF);
    let id = compute_image_id(&elf)?;
    let local = LocalProver::new("local");
    fs::create_dir_all(file(""))?;
    for (i, row) in rows.iter().enumerate() {
        let path = file(&format!("leaf-{i}"));
        let start = Instant::now();
        let context = row[LEN - 32..].try_into().unwrap();
        let data = input(&cases[i], &[0x42; 32], &context);
        let env = ExecutorEnv::builder().write_slice(&data).build()?;
        let receipt = local
            .prove_with_opts(env, &elf, &ProverOpts::succinct())?
            .receipt;
        let wire = codec().serialize(&receipt)?;
        Session(Some(row.to_vec())).check(id, &wire)?;
        fs::write(path, &wire)?;
        println!(
            "leaf {i}: {} bytes, including verification {:?}",
            wire.len(),
            start.elapsed()
        );
    }
    Ok(())
}

fn digest(image: Digest, rows: &[Row]) -> Result<Vec<u8>> {
    validate(rows)?;
    let mut msg = b"MWID:EPIC:STARK:BATCH:v1\0".to_vec();
    msg.extend_from_slice(image.as_bytes());
    msg.extend((rows.len() as u32).to_be_bytes());
    for row in rows {
        msg.extend_from_slice(row);
    }
    Ok(Impl::hash_bytes(&msg).as_bytes().to_vec())
}

fn read_receipts(n: usize) -> Result<(Vec<Receipt>, usize)> {
    let mut total = 0;
    let mut receipts = Vec::new();
    for i in 0..n {
        let bytes = fs::read(file(&format!("leaf-{i}")))?;
        total += bytes.len();
        let receipt: Receipt = codec().deserialize(&bytes)?;
        ensure!(
            matches!(receipt.inner, InnerReceipt::Succinct(_)),
            "unexpected receipt"
        );
        receipts.push(receipt);
    }
    Ok((receipts, total))
}

fn environment(
    image: Digest,
    rows: &[Row],
    receipts: Vec<Receipt>,
) -> Result<ExecutorEnv<'static>> {
    let mut builder = ExecutorEnv::builder();
    builder
        .write_slice(image.as_bytes())
        .write_slice(&(rows.len() as u32).to_be_bytes());
    for row in rows {
        builder.write_slice(row);
    }
    for receipt in receipts {
        builder.add_assumption(receipt);
    }
    builder.build()
}

pub(super) fn run(mode: &str, n: usize) -> Result<()> {
    let rows = statements(n)?;
    if mode == "batch-leaves" {
        return leaves(&rows);
    }
    let leaf = compute_image_id(&program(ELF))?;
    let elf = program(BATCH);
    let image = compute_image_id(&elf)?;
    let expected = digest(leaf, &rows)?;
    let path = file(&format!("aggregate-{n}"));
    if mode == "batch-aggregate" {
        let (receipts, total) = read_receipts(n)?;
        let start = Instant::now();
        let result = LocalProver::new("local").prove_with_opts(
            environment(leaf, &rows, receipts)?,
            &elf,
            &ProverOpts::succinct(),
        )?;
        let elapsed = start.elapsed();
        let wire = codec().serialize(&result.receipt)?;
        Session(Some(expected)).check(image, &wire)?;
        fs::write(path, &wire)?;
        println!(
            "n={n} incoming={total} aggregate={} time={elapsed:?} cycles={} segments={}",
            wire.len(),
            result.stats.user_cycles,
            result.stats.segments
        );
    } else {
        ensure!(mode == "batch-verify");
        let wire = fs::read(path)?;
        let start = Instant::now();
        Session(Some(expected)).check(image, &wire)?;
        println!(
            "verified n={n} bytes={} time={:?} image={image}",
            wire.len(),
            start.elapsed()
        );
    }
    Ok(())
}

#[cfg(test)]
fn check_coverage() -> Result<()> {
    let leaf = compute_image_id(&program(ELF))?;
    let elf = program(BATCH);
    let image = compute_image_id(&elf)?;
    let rows = statements(10)?;
    let wire = fs::read(file("aggregate-10"))?;
    Session(Some(digest(leaf, &rows)?)).check(image, &wire)?;
    let local = LocalProver::new("local");
    let (receipts, _) = read_receipts(10)?;
    let session = local.execute(environment(leaf, &rows, receipts.clone())?, &elf)?;
    ensure!(session.journal.bytes == digest(leaf, &rows)?);
    for i in [0, 5, 9] {
        let mut missing = receipts.clone();
        missing.remove(i);
        ensure!(local
            .execute(environment(leaf, &rows, missing)?, &elf)
            .is_err());
        let mut omitted = rows.clone();
        omitted.remove(i);
        ensure!(Session(Some(digest(leaf, &omitted)?))
            .check(image, &wire)
            .is_err());
        let mut altered = rows.clone();
        altered[i][LEN - 1] ^= 1;
        ensure!(Session(Some(digest(leaf, &altered)?))
            .check(image, &wire)
            .is_err());
    }
    let mut replaced = receipts;
    replaced[5] = replaced[4].clone();
    ensure!(local
        .execute(environment(leaf, &rows, replaced)?, &elf)
        .is_err());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn count_order_and_chain() {
        assert!(statements(0).is_err());
        assert!(statements(1001).is_err());
        for n in [1, 2, 3, 5, 10] {
            let mut rows = statements(n).unwrap();
            assert_eq!(rows.len(), n);
            assert!(validate(&rows).is_ok());
            if n > 1 {
                rows.swap(0, 1);
                assert!(validate(&rows).is_err());
                rows.swap(0, 1);
                rows[1][LEAF.len()] ^= 1;
                assert!(validate(&rows).is_err());
                rows[1] = rows[0];
                rows[1][LEN - 1] ^= 1;
                assert!(validate(&rows).is_err());
            }
        }
    }

    #[test]
    #[ignore = "requires batch-leaves 10 and batch-aggregate 10"]
    fn coverage() {
        check_coverage().unwrap();
    }
}
