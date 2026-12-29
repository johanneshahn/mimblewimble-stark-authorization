#![no_main]
use risc0_zkvm::{
    guest::env,
    sha::{Impl, Sha256},
    Digest,
};
risc0_zkvm::guest::entry!(main);

fn main() {
    let mut image = [0u8; 32];
    let mut left = [0u8; 32];
    let mut right = [0u8; 32];
    env::read_slice(&mut image);
    env::read_slice(&mut left);
    env::read_slice(&mut right);
    assert_ne!(left, right);
    env::verify(Digest::from(image), &left).unwrap();
    env::verify(Digest::from(image), &right).unwrap();
    let mut message = b"MWID:EPIC:STARK:TREE:v1\0".to_vec();
    message.extend(image);
    message.extend(left);
    message.extend(right);
    env::commit_slice(Impl::hash_bytes(&message).as_bytes());
}
