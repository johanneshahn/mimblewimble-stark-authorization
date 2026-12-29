use anyhow::{ensure, Result};
use bincode::Options;
use risc0_binfmt::ProgramBinary;
use risc0_zkvm::{
    compute_image_id, Digest, Executor, ExecutorEnv, InnerReceipt, LocalProver, Prover, ProverOpts,
    Receipt,
};
use serde_json::Value;
use std::time::Instant;
mod batch;
mod benchmark;
mod cutthrough;
mod pair;
mod transaction;

const ELF: &[u8] =
    include_bytes!("../../guest/target/riscv32im-risc0-zkvm-elf/release/epic-stark-guest");
const CASES: &str = include_str!("../../../vectors/epic-derivation-v1.json");

// Test receiver: expected output bytes are independent of the guest's output.
fn expected(case: &Value, chain: &[u8; 32], nonce: &[u8; 32]) -> Vec<u8> {
    let mut bytes = b"MWID:EPIC:STARK:v1\0".to_vec();
    bytes.extend(chain);
    bytes.extend(hex::decode(case["commitment_hex"].as_str().unwrap()).unwrap());
    bytes.extend(hex::decode(case["anchor_p_hex"].as_str().unwrap()).unwrap());
    bytes.extend(nonce);
    bytes
}

fn input(case: &Value, chain: &[u8; 32], nonce: &[u8; 32]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for field in [
        "root_secret_hex",
        "root_chain_code_hex",
        "identifier_witness_hex",
        "blind_hex",
    ] {
        bytes.extend(hex::decode(case[field].as_str().unwrap()).unwrap());
    }
    bytes.extend(case["amount"].as_u64().unwrap().to_be_bytes());
    bytes.push(match case["switch_type"].as_str().unwrap() {
        "Regular" => 1,
        "None" => 0,
        _ => panic!("unknown switch"),
    });
    bytes.extend(chain);
    bytes.extend(nonce);
    assert_eq!(bytes.len(), 186);
    bytes
}

fn codec() -> impl Options {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(128 << 20)
        .reject_trailing_bytes()
}

struct Session(Option<Vec<u8>>);
impl Session {
    fn check(&mut self, image: Digest, wire: &[u8]) -> Result<()> {
        let expected = self
            .0
            .take()
            .ok_or_else(|| anyhow::anyhow!("consumed challenge"))?;
        let receipt: Receipt = codec().deserialize(wire)?;
        ensure!(
            matches!(receipt.inner, InnerReceipt::Succinct(_)),
            "expected recursive STARK"
        );
        ensure!(receipt.journal.bytes == expected, "wrong statement");
        receipt.verify(image)?;
        Ok(())
    }
}

fn run(mode: &str) -> Result<()> {
    ensure!(
        matches!(mode, "execute" | "succinct"),
        "use execute or succinct"
    );
    let elf = ProgramBinary::new(ELF, risc0_zkos_v1compat::V1COMPAT_ELF).encode();
    let image = compute_image_id(&elf)?;
    println!("image={image}");
    let local = LocalProver::new("local");
    let data: Value = serde_json::from_str(CASES)?;
    for case in data["cases"].as_array().unwrap() {
        let chain = [0x42; 32];
        let mut nonce = [0; 32];
        getrandom::fill(&mut nonce).expect("OS randomness");
        let journal = expected(case, &chain, &nonce);
        let stdin = input(case, &chain, &nonce);
        let env = ExecutorEnv::builder().write_slice(&stdin).build()?;
        let name = case["name"].as_str().unwrap();
        if mode == "execute" {
            let session = local.execute(env, &elf)?;
            ensure!(session.journal.bytes == journal, "unexpected guest journal");
            println!(
                "{name} cycles={} segments={}",
                session.cycles(),
                session.segments.len()
            );
            continue;
        }
        let start = Instant::now();
        let result = local.prove_with_opts(env, &elf, &ProverOpts::composite())?;
        result.receipt.verify(image)?;
        ensure!(result.receipt.journal.bytes == journal);
        println!(
            "{name} composite verified: {} bytes, {:?}",
            codec().serialized_size(&result.receipt)?,
            start.elapsed()
        );
        let succinct = local.compress(&ProverOpts::succinct(), &result.receipt)?;
        let proving = start.elapsed();
        let wire = codec().serialize(&succinct)?;
        let mut receiver = Session(Some(journal.clone()));
        let start = Instant::now();
        receiver.check(image, &wire)?;
        let verification = start.elapsed();
        ensure!(receiver.check(image, &wire).is_err());
        for offset in [0, 32, 65, 129] {
            let mut other = journal.clone();
            other[b"MWID:EPIC:STARK:v1\0".len() + offset] ^= 1;
            ensure!(Session(Some(other)).check(image, &wire).is_err());
        }
        ensure!(Session(Some(journal.clone()))
            .check(Digest::ZERO, &wire)
            .is_err());
        ensure!(Session(Some(journal))
            .check(image, &wire[..wire.len() - 1])
            .is_err());
        println!("{name} verified STARK: {} bytes, prove {proving:?}, verify {verification:?}, cycles={} segments={}",wire.len(),result.stats.user_cycles,result.stats.segments);
    }
    Ok(())
}

fn main() -> Result<()> {
    let mode = std::env::args().nth(1).unwrap_or_else(|| "execute".into());
    match mode.as_str() {
        "tx-demo" => transaction::demo(),
        "tree-build" | "tree-root" | "tree-verify" => batch::tree::run(&mode),
        "batch-leaves" | "batch-aggregate" | "batch-verify" => {
            let count = std::env::args()
                .nth(2)
                .ok_or_else(|| anyhow::anyhow!("missing batch size"))?
                .parse()?;
            batch::run(&mode, count)
        }
        "leaves" => pair::leaves(),
        "aggregate" => pair::aggregate(),
        "verify-pair" => pair::verify_pair(),
        "cutthrough-leaves" => cutthrough::leaf::leaves(),
        "cutthrough-verify" => cutthrough::leaf::verify(),
        "cutthrough-txs" => cutthrough::aggregate::txs(),
        "cutthrough-root" => cutthrough::aggregate::root(),
        "cutthrough-root-verify" => cutthrough::aggregate::verify_root(),
        "cutthrough-validate" => cutthrough::aggregate::validate(),
        "split-credentials" => cutthrough::credential::credentials(),
        "split-credentials-verify" => cutthrough::credential::verify(),
        "split-leaves" => cutthrough::leaf_v2::leaves(),
        "split-leaves-verify" => cutthrough::leaf_v2::verify(),
        "split-txs" => cutthrough::aggregate_v2::txs(),
        "split-root" => cutthrough::aggregate_v2::root(),
        "split-root-verify" => cutthrough::aggregate_v2::verify_root(),
        "split-validate" => cutthrough::aggregate_v2::validate_split(),
        "split-benchmark" => cutthrough::benchmark_v2::benchmark(),
        _ => run(&mode),
    }
}

#[test]
fn check_guests_against_epic() {
    run("execute").unwrap();
}

#[test]
#[ignore = "real local STARK proving, both paths"]
fn round_trip() {
    run("succinct").unwrap();
}
