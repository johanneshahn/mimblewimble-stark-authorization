#![no_main]

use risc0_zkvm::{
    guest::env,
    sha::{Impl, Sha256},
    Digest,
};
risc0_zkvm::guest::entry!(main);

const LEAF: &[u8] = epic_stark_logic::JOURNAL;
const LEN: usize = LEAF.len() + 32 + 33 + 64 + 32;

fn main() {
    let mut image = [0u8; 32];
    let mut a = [0u8; LEN];
    let mut b = [0u8; LEN];
    env::read_slice(&mut image);
    env::read_slice(&mut a);
    env::read_slice(&mut b);
    let c = LEAF.len() + 32;
    assert!(a.starts_with(LEAF) && a[..c] == b[..c]);
    assert!(a[c..c + 33] < b[c..c + 33]);
    // Both assumptions must be resolved by the prover. Bind the leaf image too:
    // the receiver independently reconstructs this digest with its approved image.
    env::verify(Digest::from(image), &a).unwrap();
    env::verify(Digest::from(image), &b).unwrap();
    let mut message = b"MWID:EPIC:STARK:PAIR:v1\0".to_vec();
    message.extend(image);
    message.extend(a);
    message.extend(b);
    env::commit_slice(Impl::hash_bytes(&message).as_bytes());
}
