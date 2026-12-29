use super::*;

fn partition(rows: &[Row]) -> Result<[Vec<Row>; 2]> {
    validate(rows)?;
    let mut groups = [Vec::new(), Vec::new()];
    for row in rows {
        let mut key = b"MWID:EPIC:BUCKET:v1\0".to_vec();
        key.extend_from_slice(&row[C..C + 33]);
        let side = Impl::hash_bytes(&key).as_bytes()[0] >> 7;
        groups[side as usize].push(*row);
    }
    ensure!(
        groups.iter().all(|g| !g.is_empty()),
        "two nonempty branches required"
    );
    Ok(groups)
}

#[test]
#[ignore = "requires batch-leaves 10; real recursive STARKs"]
fn prefix_churn() -> Result<()> {
    let initial = statements(10)?;
    let (receipts, _) = read_receipts(10)?;
    let leaf = compute_image_id(&program(ELF))?;
    let branch = program(BATCH);
    let batch = compute_image_id(&branch)?;
    let tree = program(TREE);
    let image = compute_image_id(&tree)?;
    let local = LocalProver::new("local");
    let mut cache: [Option<(Vec<u8>, Receipt)>; 2] = [None, None];
    let mut previous = None::<Vec<u8>>;
    for removal in [None, Some(2), None] {
        let mut rows = initial.clone();
        if let Some(i) = removal {
            rows.remove(i);
        }
        let groups = partition(&rows)?;
        let parts = [digest(leaf, &groups[0])?, digest(leaf, &groups[1])?];
        let expected = root_digest(batch, &parts);
        if let Some(old) = &previous {
            assert!(Session(Some(expected.clone())).check(image, old).is_err());
        }
        let start = Instant::now();
        let mut children = Vec::new();
        let mut hits = 0;
        for i in 0..2 {
            if let Some((id, proof)) = &cache[i] {
                if *id == parts[i] {
                    children.push(proof.clone());
                    hits += 1;
                    continue;
                }
            }
            let inputs = groups[i]
                .iter()
                .map(|row| receipts[initial.iter().position(|x| x == row).unwrap()].clone())
                .collect();
            let env = environment(leaf, &groups[i], inputs)?;
            let proof = local
                .prove_with_opts(env, &branch, &ProverOpts::succinct())?
                .receipt;
            Session(Some(parts[i].clone())).check(batch, &codec().serialize(&proof)?)?;
            cache[i] = Some((parts[i].clone(), proof.clone()));
            children.push(proof);
        }
        assert_eq!(hits, usize::from(previous.is_some()));
        let child_time = start.elapsed();
        let env = root_env(batch, &parts, children)?;
        let proof = local
            .prove_with_opts(env, &tree, &ProverOpts::succinct())?
            .receipt;
        let wire = codec().serialize(&proof)?;
        let t = Instant::now();
        Session(Some(expected)).check(image, &wire)?;
        println!(
            "n={} hits={hits} branches={child_time:?} verify={:?} total={:?} bytes={}",
            rows.len(),
            t.elapsed(),
            start.elapsed(),
            wire.len()
        );
        previous = Some(wire);
    }
    Ok(())
}

#[test]
fn stable_membership() {
    let rows = statements(10).unwrap();
    let before = partition(&rows).unwrap();
    assert_eq!(before[0], [0, 3, 5, 6, 8, 9].map(|i| rows[i]));
    assert_eq!(before[1], [1, 2, 4, 7].map(|i| rows[i]));
    for removed in 0..10 {
        let mut subset = rows.clone();
        subset.remove(removed);
        let after = partition(&subset).unwrap();
        for i in 0..2 {
            assert_eq!(
                after[i],
                before[i]
                    .iter()
                    .copied()
                    .filter(|r| *r != rows[removed])
                    .collect::<Vec<_>>()
            );
        }
    }
    assert!(partition(&before[0]).is_err());
    let mut invalid = rows.clone();
    invalid[2] = rows[1];
    invalid[2][LEN - 1] ^= 1;
    assert!(partition(&invalid).is_err());
    let mut invalid = rows.clone();
    invalid.swap(0, 1);
    assert!(partition(&invalid).is_err());
}
