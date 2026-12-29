use super::*;
use risc0_zkvm::sha::{Impl, Sha256};
use std::{
    io::Write,
    process::{Command, Stdio},
};

const SIZE: usize = 913;
fn context(chain: &[u8; 32], tx: &[u8]) -> [u8; 32] {
    let mut msg = b"MWID:EPIC:SPEND:v1\0".to_vec();
    msg.extend(chain);
    msg.extend(2u32.to_be_bytes()); // pinned Epic protocol encoding
    msg.extend((tx.len() as u32).to_be_bytes());
    msg.extend(tx);
    Impl::hash_bytes(&msg).as_bytes().try_into().unwrap()
}
fn epic() -> Result<std::path::PathBuf> {
    if let Ok(path) = std::env::var("MWID_EPIC_TX_EXAMPLE") {
        return Ok(path.into());
    }
    let root = std::env::current_dir()?
        .ancestors()
        .find(|p| p.join(".superpowers/sdd").exists())
        .ok_or_else(|| anyhow::anyhow!("repo"))?
        .to_path_buf();
    let path = std::fs::read_dir(root.join(".superpowers/sdd"))?
        .filter_map(Result::ok)
        .map(|e| e.path().join("epic-core/target/debug/examples/mwid_tx"))
        .find(|p| p.exists())
        .ok_or_else(|| anyhow::anyhow!("build pinned mwid_tx example"))?;
    Ok(path)
}
fn checked(exe: &std::path::Path, bytes: &[u8]) -> Result<[u8; 33]> {
    let mut child = Command::new(exe)
        .arg("check")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        // the example binary panics on malformed input by design (truncation
        // case); keep that expected noise out of the test output
        .stderr(Stdio::null())
        .spawn()?;
    child.stdin.take().unwrap().write_all(bytes)?;
    let out = child.wait_with_output()?;
    ensure!(out.status.success(), "Epic rejected transaction");
    Ok(hex::decode(std::str::from_utf8(&out.stdout)?.trim())?
        .try_into()
        .unwrap())
}

pub(super) fn demo() -> Result<()> {
    let exe = epic()?;
    let out = Command::new(&exe).output()?;
    ensure!(out.status.success());
    let txs: Vec<Vec<u8>> = std::str::from_utf8(&out.stdout)?
        .lines()
        .map(hex::decode)
        .collect::<Result<_, _>>()?;
    ensure!(txs.len() == 2 && txs.iter().all(|x| x.len() == SIZE));
    let expected_input =
        hex::decode("08d76515f5683ce67409b65dfd5bda7d262373154714e2a7b5d4ecd7cee9b2501b")?;
    ensure!(checked(&exe, &txs[0])?.as_slice() == expected_input);
    ensure!(checked(&exe, &txs[1])?.as_slice() == expected_input);
    let chain = [0x42; 32];
    let approved = context(&chain, &txs[0]);
    let alternative = context(&chain, &txs[1]);
    ensure!(approved != alternative);
    let cases: Value = serde_json::from_str(CASES)?;
    let case = &cases["cases"][0];
    let journal = expected(case, &chain, &approved);
    let env = ExecutorEnv::builder()
        .write_slice(&input(case, &chain, &approved))
        .build()?;
    let elf = program_binary();
    let image = compute_image_id(&elf)?;
    let start = Instant::now();
    let receipt = LocalProver::new("local")
        .prove_with_opts(env, &elf, &ProverOpts::succinct())?
        .receipt;
    let wire = codec().serialize(&receipt)?;
    Session(Some(journal)).check(image, &wire)?;
    ensure!(Session(Some(expected(case, &chain, &alternative)))
        .check(image, &wire)
        .is_err());
    ensure!(checked(&exe, &txs[0][..SIZE - 1]).is_err());
    println!(
        "bound finalized tx: {} bytes proof, {:?}, tx bytes={SIZE}",
        wire.len(),
        start.elapsed()
    );
    Ok(())
}

fn program_binary() -> Vec<u8> {
    ProgramBinary::new(ELF, risc0_zkos_v1compat::V1COMPAT_ELF).encode()
}

#[test]
fn context_covers_chain_and_all_bytes() {
    let original = context(&[1; 32], &[0; 913]);
    assert_ne!(original, context(&[2; 32], &[0; 913]));
    for i in 0..913 {
        let mut altered = [0; 913];
        altered[i] = 1;
        assert_ne!(original, context(&[1; 32], &altered));
    }
}

#[test]
#[ignore = "requires pinned Epic example and real STARK prover"]
fn payment_substitution() {
    demo().unwrap();
}
