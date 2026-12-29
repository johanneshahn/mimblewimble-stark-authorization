use super::*;
#[cfg(test)]
#[path = "tree/prefix.rs"]
mod prefix;

const TREE: &[u8] = include_bytes!("../../guest/target/riscv32im-risc0-zkvm-elf/release/tree");
type Branches = [Vec<u8>; 2];

fn branches(leaf: Digest, rows: &[Row]) -> Result<Branches> {
    ensure!((6..=10).contains(&rows.len()));
    validate(rows)?;
    Ok([digest(leaf, &rows[..5])?, digest(leaf, &rows[5..])?])
}

fn root_digest(batch: Digest, parts: &Branches) -> Vec<u8> {
    let mut msg = b"MWID:EPIC:STARK:TREE:v1\0".to_vec();
    msg.extend_from_slice(batch.as_bytes());
    for part in parts {
        msg.extend_from_slice(part);
    }
    Impl::hash_bytes(&msg).as_bytes().to_vec()
}

fn root_env(
    batch: Digest,
    parts: &Branches,
    receipts: Vec<Receipt>,
) -> Result<ExecutorEnv<'static>> {
    let mut builder = ExecutorEnv::builder();
    builder.write_slice(batch.as_bytes());
    for part in parts {
        builder.write_slice(part);
    }
    for r in receipts {
        builder.add_assumption(r);
    }
    builder.build()
}

fn cached() -> Result<Vec<Receipt>> {
    (0..2)
        .map(|i| Ok(codec().deserialize(&fs::read(file(&format!("branch-{i}")))?)?))
        .collect()
}

pub(crate) fn run(mode: &str) -> Result<()> {
    let rows = statements(10)?;
    let leaf = compute_image_id(&program(ELF))?;
    let branch = program(BATCH);
    let batch = compute_image_id(&branch)?;
    let tree = program(TREE);
    let image = compute_image_id(&tree)?;
    let parts = branches(leaf, &rows)?;
    let expected = root_digest(batch, &parts);
    if mode == "tree-verify" {
        let bytes = fs::read(file("tree"))?;
        let start = Instant::now();
        Session(Some(expected)).check(image, &bytes)?;
        println!(
            "verified {:?} bytes={} image={image}",
            start.elapsed(),
            bytes.len()
        );
        return Ok(());
    }
    let start = Instant::now();
    if mode == "tree-build" {
        let (mut left, _) = read_receipts(10)?;
        let right = left.split_off(5);
        let prove = |i: usize, receipts: Vec<Receipt>| -> Result<()> {
            let t = Instant::now();
            let env = environment(leaf, &rows[i * 5..i * 5 + 5], receipts)?;
            let r =
                LocalProver::new("local").prove_with_opts(env, &branch, &ProverOpts::succinct())?;
            let bytes = codec().serialize(&r.receipt)?;
            Session(Some(parts[i].clone())).check(batch, &bytes)?;
            fs::write(file(&format!("branch-{i}")), &bytes)?;
            println!("branch {i} {:?} bytes={}", t.elapsed(), bytes.len());
            Ok(())
        };
        std::thread::scope(|scope| -> Result<()> {
            let first = scope.spawn(|| prove(0, left));
            prove(1, right)?;
            first
                .join()
                .map_err(|_| anyhow::anyhow!("branch panicked"))?
        })?;
    }
    let t = Instant::now();
    let env = root_env(batch, &parts, cached()?)?;
    let r = LocalProver::new("local").prove_with_opts(env, &tree, &ProverOpts::succinct())?;
    let wire = codec().serialize(&r.receipt)?;
    Session(Some(expected)).check(image, &wire)?;
    fs::write(file("tree"), &wire)?;
    println!(
        "root {:?} total {:?} bytes={}",
        t.elapsed(),
        start.elapsed(),
        wire.len()
    );
    Ok(())
}

#[cfg(test)]
fn check_tree() -> Result<()> {
    run("tree-verify")?;
    let batch = compute_image_id(&program(BATCH))?;
    let tree = program(TREE);
    let parts = branches(compute_image_id(&program(ELF))?, &statements(10)?)?;
    let local = LocalProver::new("local");
    let receipts = cached()?;
    let ok = local.execute(root_env(batch, &parts, receipts.clone())?, &tree)?;
    ensure!(ok.journal.bytes == root_digest(batch, &parts));
    for r in receipts {
        ensure!(local
            .execute(root_env(batch, &parts, vec![r.clone()])?, &tree)
            .is_err());
        ensure!(local
            .execute(root_env(batch, &parts, vec![r.clone(), r])?, &tree)
            .is_err());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn removal_on_left_shifts_both_groups() {
        let mut rows = statements(10).unwrap();
        let before = branches(Digest::ZERO, &rows).unwrap();
        rows.remove(2);
        let after = branches(Digest::ZERO, &rows).unwrap();
        assert_ne!(before[0], after[0]);
        assert_ne!(before[1], after[1]);
    }

    #[test]
    #[ignore = "requires ten leaves and tree-build; proves two updates"]
    fn churn() -> Result<()> {
        let leaf = compute_image_id(&program(ELF))?;
        let branch = program(BATCH);
        let batch = compute_image_id(&branch)?;
        let tree = program(TREE);
        let image = compute_image_id(&tree)?;
        let local = LocalProver::new("local");
        let mut rows = statements(10)?;
        let (mut receipts, _) = read_receipts(10)?;
        let old = fs::read(file("tree"))?;
        let saved = cached()?;
        let original = branches(leaf, &rows)?;
        Session(Some(root_digest(batch, &original))).check(image, &old)?;
        let removed = rows.remove(7);
        let removed_receipt = receipts.remove(7);
        let mut previous = old.clone();
        for restoring in [false, true] {
            if restoring {
                rows.insert(7, removed);
                receipts.insert(7, removed_receipt.clone());
            }
            let parts = branches(leaf, &rows)?;
            let expected = root_digest(batch, &parts);
            assert!(Session(Some(expected.clone()))
                .check(image, &previous)
                .is_err());
            assert_eq!(parts[0], original[0]);
            let start = Instant::now();
            let env = environment(leaf, &rows[5..], receipts[5..].to_vec())?;
            let right = local
                .prove_with_opts(env, &branch, &ProverOpts::succinct())?
                .receipt;
            Session(Some(parts[1].clone())).check(batch, &codec().serialize(&right)?)?;
            let branch_time = start.elapsed();
            let t = Instant::now();
            let env = root_env(batch, &parts, vec![saved[0].clone(), right])?;
            let r = local.prove_with_opts(env, &tree, &ProverOpts::succinct())?;
            let wire = codec().serialize(&r.receipt)?;
            let root_time = t.elapsed();
            let t = Instant::now();
            Session(Some(expected.clone())).check(image, &wire)?;
            println!(
                "n={} branch={branch_time:?} root={root_time:?} verify={:?} total={:?} bytes={}",
                rows.len(),
                t.elapsed(),
                start.elapsed(),
                wire.len()
            );
            previous = wire;
            if restoring {
                let t = Instant::now();
                Session(Some(expected)).check(image, &old)?;
                println!(
                    "original root reusable after exact restoration: {:?}",
                    t.elapsed()
                );
            }
        }
        Ok(())
    }
    #[test]
    fn changes_in_right_branch_preserve_left() {
        let mut rows = statements(10).unwrap();
        let before = branches(Digest::ZERO, &rows).unwrap();
        rows.remove(7);
        let after = branches(Digest::ZERO, &rows).unwrap();
        assert_eq!(before[0], after[0]);
        assert_ne!(before[1], after[1]);
    }
    #[test]
    fn split_boundary() {
        let mut rows = statements(10).unwrap();
        let id = Digest::ZERO;
        let original = branches(id, &rows).unwrap();
        assert_ne!(original[0], original[1]);
        rows[5][LEN - 1] ^= 1;
        let changed = branches(id, &rows).unwrap();
        assert_eq!(original[0], changed[0]);
        assert_ne!(original[1], changed[1]);
        rows[5] = rows[4];
        assert!(branches(id, &rows).is_err());
    }

    #[test]
    #[ignore = "requires tree-build artifacts"]
    fn real_tree() {
        check_tree().unwrap();
    }
}
