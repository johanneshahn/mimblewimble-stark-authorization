//! Benchmark harness: the credential-split chain versus the fused v1 chain.
//!
//! Rows:
//! - B1 credential proving (split only; offline, once per protected output).
//! - B2 spend-leaf proving, B3 transaction proving, B4 root proving plus
//!   root verification of the stored wire.
//! - B5 the end-to-end critical path: leaf pair, transaction pair, root —
//!   every receipt chained from the previous stage's fresh receipt.
//! - B6 wire sizes of the stored artifacts.
//!
//! Methodology: fresh succinct proving, strictly sequential, wall time via
//! `Instant`. One warmup proving chain per variant (discarded), then five
//! paired trials with alternating order (split-first on even trials,
//! fused-first on odd trials) so thermal and memory pressure spread across
//! both variants. B1 and verification are excluded from B5 and reported
//! separately. Peak RSS is captured externally: run the `split-benchmark`
//! subcommand under `/usr/bin/time -l`.
//!
//! Every fresh receipt is checked against the same independent expectations
//! the artifact prove paths use, so the benchmark can never time a receipt
//! that would be rejected downstream. Artifacts are never written.
use super::*;
use std::fs;
use std::time::Duration;

/// Program binary wrapper, same as every proving module.
fn program(elf: &[u8]) -> Vec<u8> {
    ProgramBinary::new(elf, risc0_zkos_v1compat::V1COMPAT_ELF).encode()
}

/// Guest image ID, computed from the ELF — never from guest output.
fn image_of(elf: &[u8]) -> Result<Digest> {
    Ok(compute_image_id(&program(elf))?)
}

/// One timed proving run: the serialized receipt wire plus wall time.
fn prove_timed(elf: &[u8], stdin: &[u8], assumptions: Vec<Receipt>) -> Result<(Vec<u8>, Duration)> {
    let elf = program(elf);
    let mut builder = ExecutorEnv::builder();
    builder.write_slice(stdin);
    for r in assumptions {
        builder.add_assumption(r);
    }
    let env = builder.build()?;
    let start = Instant::now();
    let receipt = LocalProver::new("local")
        .prove_with_opts(env, &elf, &ProverOpts::succinct())?
        .receipt;
    let prove = start.elapsed();
    let wire = codec().serialize(&receipt)?;
    Ok((wire, prove))
}

/// One fresh end-to-end proving chain: two leaves, two transactions, one
/// root. Each stage consumes the previous stage's fresh receipts, so the
/// measured path is the full leaf → transaction → root chain.
struct Chain {
    leaves: Vec<Duration>,
    txs: Vec<Duration>,
    root: Duration,
}

impl Chain {
    /// B5: the full critical path for one trial.
    fn end_to_end(&self) -> Duration {
        let sum = |ds: &[Duration]| ds.iter().fold(Duration::ZERO, |a, b| a + *b);
        sum(&self.leaves) + sum(&self.txs) + self.root
    }
}

/// Fresh split chain: leaves prove against the B1 credential receipts,
/// transactions against the fresh leaves, the root against the fresh
/// transactions.
fn prove_chain_split(cred_a: &[u8], cred_b: &[u8]) -> Result<Chain> {
    let leaf_image = image_of(leaf_v2::LEAF_V2_ELF)?;
    let tx_image = image_of(aggregate_v2::TX_V2_ELF)?;
    let root_image = image_of(aggregate_v2::ROOT_V3_ELF)?;
    let mut leaf_wires = Vec::new();
    let mut leaves = Vec::new();
    for claim in CLAIMS.iter() {
        let cred_wire = if claim.wallet == "alice" { cred_a } else { cred_b };
        let cred: Receipt = codec().deserialize(cred_wire)?;
        let (wire, prove) = prove_timed(leaf_v2::LEAF_V2_ELF, &leaf_v2_stdin(claim), vec![cred])?;
        Session(Some(expected_leaf_v2(claim))).check(leaf_image, &wire)?;
        leaf_wires.push(wire);
        leaves.push(prove);
    }
    let mut tx_wires = Vec::new();
    let mut txs = Vec::new();
    for (i, claim) in CLAIMS.iter().enumerate() {
        let leaf: Receipt = codec().deserialize(&leaf_wires[i])?;
        let (wire, prove) =
            prove_timed(aggregate_v2::TX_V2_ELF, &aggregate_v2::tx_stdin(claim.tx), vec![leaf])?;
        Session(Some(aggregate_v2::expected_tx_v2(claim.tx))).check(tx_image, &wire)?;
        tx_wires.push(wire);
        txs.push(prove);
    }
    let c1: Receipt = codec().deserialize(&tx_wires[0])?;
    let c2: Receipt = codec().deserialize(&tx_wires[1])?;
    let (wire, root) = prove_timed(
        aggregate_v2::ROOT_V3_ELF,
        &aggregate_v2::root_stdin(),
        vec![c1, c2],
    )?;
    Session(Some(aggregate_v2::expected_root_v3())).check(root_image, &wire)?;
    Ok(Chain { leaves, txs, root })
}

/// Fresh fused chain: leaves prove from the witness alone (no assumptions),
/// transactions against the fresh leaves, the root against the fresh
/// transactions — the same artifact chain as the stored v1 receipts.
fn prove_chain_fused() -> Result<Chain> {
    let leaf_image = image_of(leaf::AUTH_ELF)?;
    let tx_image = image_of(aggregate::AUTH_TX_ELF)?;
    let root_image = image_of(aggregate::ROOT_ELF)?;
    let mut leaf_wires = Vec::new();
    let mut leaves = Vec::new();
    for claim in CLAIMS.iter() {
        let (wire, prove) = prove_timed(leaf::AUTH_ELF, &stdin(claim), Vec::new())?;
        Session(Some(expected(claim))).check(leaf_image, &wire)?;
        leaf_wires.push(wire);
        leaves.push(prove);
    }
    let mut tx_wires = Vec::new();
    let mut txs = Vec::new();
    for (i, claim) in CLAIMS.iter().enumerate() {
        let leaf: Receipt = codec().deserialize(&leaf_wires[i])?;
        let (wire, prove) =
            prove_timed(aggregate::AUTH_TX_ELF, &aggregate::tx_stdin(claim.tx), vec![leaf])?;
        Session(Some(aggregate::expected_tx(claim.tx))).check(tx_image, &wire)?;
        tx_wires.push(wire);
        txs.push(prove);
    }
    let c1: Receipt = codec().deserialize(&tx_wires[0])?;
    let c2: Receipt = codec().deserialize(&tx_wires[1])?;
    let (wire, root) = prove_timed(aggregate::ROOT_ELF, &aggregate::root_stdin(), vec![c1, c2])?;
    Session(Some(aggregate::expected_root())).check(root_image, &wire)?;
    Ok(Chain { leaves, txs, root })
}

/// The fused baseline column, measured from the stored v1 artifacts alone:
/// every receipt verifies against the independent expectations (the same
/// checks the prove paths run before writing artifacts), the root
/// verification is timed, and the sizes are reported. Returns the root
/// verify duration. No proving — fast enough for the test suite.
fn baseline_column() -> Result<Duration> {
    let leaf_image = image_of(leaf::AUTH_ELF)?;
    let tx_image = image_of(aggregate::AUTH_TX_ELF)?;
    let root_image = image_of(aggregate::ROOT_ELF)?;
    for claim in CLAIMS.iter() {
        let wire = fs::read(file(claim.file))?;
        let start = Instant::now();
        Session(Some(expected(claim))).check(leaf_image, &wire)?;
        println!(
            "fused baseline: {} verify {:?} ({} bytes)",
            claim.file,
            start.elapsed(),
            wire.len()
        );
    }
    for claim in CLAIMS.iter() {
        let wire = fs::read(file(&format!("tx-{}", claim.tx)))?;
        let start = Instant::now();
        Session(Some(aggregate::expected_tx(claim.tx))).check(tx_image, &wire)?;
        println!(
            "fused baseline: tx-{} verify {:?} ({} bytes)",
            claim.tx,
            start.elapsed(),
            wire.len()
        );
    }
    let wire = fs::read(file("root"))?;
    let start = Instant::now();
    Session(Some(aggregate::expected_root())).check(root_image, &wire)?;
    let verify = start.elapsed();
    println!("fused baseline: root verify {verify:?} ({} bytes)", wire.len());
    Ok(verify)
}

/// B6: wire sizes of the stored artifacts, both chains. Artifact bytes are
/// the serialized receipt bytes, and the root receipt wire is exactly what
/// the direct-import validator consumes — so serialized bytes, on-disk
/// bytes, and the root-only validator payload are the same number, asserted
/// for the split root below.
fn wire_sizes() -> Result<()> {
    println!("B6 wire sizes (stored artifacts):");
    for name in ["cred-alice", "cred-bob", "leaf-alice", "leaf-bob", "tx-t1", "tx-t2", "root"] {
        let wire = fs::read(split_file(name))?;
        println!("  split {name:10} {:>9} bytes", wire.len());
    }
    for name in ["leaf-alice", "leaf-bob", "tx-t1", "tx-t2", "root"] {
        let wire = fs::read(file(name))?;
        println!("  fused {name:10} {:>9} bytes", wire.len());
    }
    let wire = fs::read(split_file("root"))?;
    let receipt: Receipt = codec().deserialize(&wire)?;
    let serialized = codec().serialize(&receipt)?;
    ensure!(
        serialized == wire,
        "split root artifact differs from the serialized receipt"
    );
    Ok(())
}

/// Median / min / max of a sample set, as wall time.
fn spread(samples: &[Duration]) -> (Duration, Duration, Duration) {
    let mut sorted: Vec<Duration> = samples.to_vec();
    sorted.sort();
    let min = *sorted.first().unwrap();
    let max = *sorted.last().unwrap();
    let mid = sorted.len() / 2;
    let median = if sorted.len() % 2 == 1 {
        sorted[mid]
    } else {
        let lo = sorted[mid - 1].as_nanos() as u128;
        let hi = sorted[mid].as_nanos() as u128;
        Duration::from_nanos(((lo + hi) / 2) as u64)
    };
    (median, min, max)
}

fn secs(d: Duration) -> String {
    format!("{:.1} s", d.as_secs_f64())
}

fn millis(d: Duration) -> String {
    format!("{:.1} ms", d.as_secs_f64() * 1e3)
}

/// "median / min / max" rendering with a per-row formatter.
fn triple(fmt: fn(Duration) -> String, s: (Duration, Duration, Duration)) -> String {
    format!("{}/{} / {}", fmt(s.0), fmt(s.1), fmt(s.2))
}

fn pool_leaves(chains: &[Chain]) -> Vec<Duration> {
    chains.iter().flat_map(|c| c.leaves.iter().copied()).collect()
}

fn pool_txs(chains: &[Chain]) -> Vec<Duration> {
    chains.iter().flat_map(|c| c.txs.iter().copied()).collect()
}

fn pool_roots(chains: &[Chain]) -> Vec<Duration> {
    chains.iter().map(|c| c.root).collect()
}

/// Ratio column: fused median over split median.
fn ratio(fused: Duration, split: Duration) -> String {
    format!("{:.2}x", fused.as_secs_f64() / split.as_secs_f64())
}

pub fn benchmark() -> Result<()> {
    println!("credential-split benchmark — fresh succinct proving, sequential");
    println!("warmup: 1 chain per variant (discarded); trials: 5 paired, alternating order");
    println!("peak RSS: capture externally via /usr/bin/time -l");

    wire_sizes()?;
    println!();
    let fused_root_verify = baseline_column()?;
    println!();

    // B1: credential proving — offline, once per protected output. These
    // fresh receipts feed every split chain below. Excluded from B5.
    println!("B1 credential proving (fresh, offline, excluded from B5):");
    let cred_image = cred_image();
    let mut b1 = Vec::new();
    let mut cred_wires = Vec::new();
    for name in ["alice", "bob"] {
        let (wire, prove) = prove_timed(credential::CRED_ELF, &credential_stdin(name), Vec::new())?;
        Session(Some(expected_credential(name))).check(cred_image, &wire)?;
        println!("  {name}: {} ({} bytes)", secs(prove), wire.len());
        b1.push(prove);
        cred_wires.push(wire);
    }
    println!();

    // Warmup (discarded): one full chain per variant.
    println!("warmup: split chain (discarded)...");
    prove_chain_split(&cred_wires[0], &cred_wires[1])?;
    println!("warmup: fused chain (discarded)...");
    prove_chain_fused()?;
    println!();

    // Five paired trials, alternating order.
    let mut split_chains = Vec::new();
    let mut fused_chains = Vec::new();
    for trial in 0..5 {
        if trial % 2 == 0 {
            println!("trial {trial}: split then fused");
            split_chains.push(prove_chain_split(&cred_wires[0], &cred_wires[1])?);
            fused_chains.push(prove_chain_fused()?);
        } else {
            println!("trial {trial}: fused then split");
            fused_chains.push(prove_chain_fused()?);
            split_chains.push(prove_chain_split(&cred_wires[0], &cred_wires[1])?);
        }
        let s = split_chains.last().unwrap();
        let f = fused_chains.last().unwrap();
        println!(
            "  trial {trial} split: leaves {} {} | txs {} {} | root {}",
            secs(s.leaves[0]), secs(s.leaves[1]), secs(s.txs[0]), secs(s.txs[1]), secs(s.root)
        );
        println!(
            "  trial {trial} fused: leaves {} {} | txs {} {} | root {}",
            secs(f.leaves[0]), secs(f.leaves[1]), secs(f.txs[0]), secs(f.txs[1]), secs(f.root)
        );
    }
    println!();

    // B4 root verify of the stored split wire (the fused root verify came
    // from baseline_column above).
    let split_root_wire = fs::read(split_file("root"))?;
    let start = Instant::now();
    Session(Some(aggregate_v2::expected_root_v3()))
        .check(image_of(aggregate_v2::ROOT_V3_ELF)?, &split_root_wire)?;
    let split_root_verify = start.elapsed();

    // Statistics table.
    let s_leaf = spread(&pool_leaves(&split_chains));
    let f_leaf = spread(&pool_leaves(&fused_chains));
    let s_tx = spread(&pool_txs(&split_chains));
    let f_tx = spread(&pool_txs(&fused_chains));
    let s_root = spread(&pool_roots(&split_chains));
    let f_root = spread(&pool_roots(&fused_chains));
    let s_e2e = spread(&split_chains.iter().map(|c| c.end_to_end()).collect::<Vec<_>>());
    let f_e2e = spread(&fused_chains.iter().map(|c| c.end_to_end()).collect::<Vec<_>>());

    println!("stage                     split                  fused                 ratio");
    println!(
        "B1 credential (offline)   {} / {} (2 samples)   n/a                 n/a",
        secs(b1[0]), secs(b1[1])
    );
    println!(
        "B2 spend-leaf prove       {:<22} {:<22} {}",
        triple(secs, s_leaf),
        triple(secs, f_leaf),
        ratio(f_leaf.0, s_leaf.0)
    );
    println!(
        "B3 tx prove               {:<22} {:<22} {}",
        triple(secs, s_tx),
        triple(secs, f_tx),
        ratio(f_tx.0, s_tx.0)
    );
    println!(
        "B4 root prove             {:<22} {:<22} {}",
        triple(secs, s_root),
        triple(secs, f_root),
        ratio(f_root.0, s_root.0)
    );
    println!(
        "B4 root verify (stored)   {:<22} {:<22} n/a",
        millis(split_root_verify),
        millis(fused_root_verify)
    );
    println!(
        "B5 end-to-end chain       {:<22} {:<22} {}",
        triple(secs, s_e2e),
        triple(secs, f_e2e),
        ratio(f_e2e.0, s_e2e.0)
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fused_baseline_column_from_stored_artifacts() {
        // The harness must consume the existing fused artifacts: every
        // stored v1 receipt verifies against the independent expectations
        // and the root verify time is reported. No proving — this stays in
        // the fast suite. Skipped when artifacts are absent (fresh clone):
        // run `cutthrough-leaves`, `cutthrough-txs`, `cutthrough-root`.
        if !file("root").exists() {
            eprintln!("skipping: fused artifacts absent; run cutthrough-leaves/txs/root first");
            return;
        }
        let root_verify = baseline_column().unwrap();
        assert!(
            root_verify < Duration::from_secs(5),
            "root verify {root_verify:?} implausibly slow"
        );
    }

    #[test]
    fn benchmark_stimuli_match_prove_paths() {
        // The benchmark reuses the prove paths' stdin builders; pin the
        // sizes the guests document so a drift in either chain fails here,
        // not 50 minutes into a proving run.
        assert_eq!(credential_stdin("alice").len(), 252);
        assert_eq!(aggregate_v2::tx_stdin("t1").len(), 1551);
        assert_eq!(aggregate_v2::root_stdin().len(), 2648);
        // The split leaf stdin swaps the fused witness(122) + claimed(98)
        // for presented(64) + cred_image(32) + cred_journal(224); the
        // chain, tx, and records portions are identical.
        let fused = stdin(&CLAIMS[0]).len();
        let split = leaf_v2_stdin(&CLAIMS[0]).len();
        assert_eq!(split - fused, 64 + 32 + 224 - 122 - 98);
    }

}
