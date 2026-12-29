#![no_main]

use risc0_zkvm::{
    guest::env,
    sha::{Impl, Sha256},
    Digest,
};
risc0_zkvm::guest::entry!(main);

const LEAF: &[u8] = epic_stark_logic::JOURNAL;
const C: usize = LEAF.len() + 32;
const LEN: usize = C + 33 + 64 + 32;

fn main() {
    let mut image = [0u8; 32];
    let mut count = [0u8; 4];
    env::read_slice(&mut image);
    env::read_slice(&mut count);
    let n = u32::from_be_bytes(count);
    assert!((1..=1000).contains(&n));
    let mut message = b"MWID:EPIC:STARK:BATCH:v1\0".to_vec();
    message.extend(image);
    message.extend(count);
    let mut previous = [0u8; LEN];
    for i in 0..n {
        let mut row = [0u8; LEN];
        env::read_slice(&mut row);
        assert!(row.starts_with(LEAF));
        if i != 0 {
            assert!(previous[..C] == row[..C]);
            assert!(previous[C..C + 33] < row[C..C + 33]);
        }
        env::verify(Digest::from(image), &row).unwrap();
        message.extend_from_slice(&row);
        previous = row;
    }
    env::commit_slice(Impl::hash_bytes(&message).as_bytes());
}
