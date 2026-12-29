//! Cut-through root guest: aggregate two authorized transactions.
//!
//! Input layout:
//!   chain_id(32) || leaf_image(32) || tx_image(32)
//!   || tx1_len(u64 BE) || tx1 || tx2_len(u64 BE) || tx2
//!   || records_len(u64 BE) || records(98 * n)
//!   || claim1(156) || claim2(156)
//!
//! The guest parses both consensus encodings itself (no host trust), checks
//! both child journals via `cutthrough` (each bound to its transaction's
//! effect digest, the chain, and the leaf image), verifies both against
//! approved `authorized_tx` receipts through the recursion syscall (bound to
//! `tx_image`), runs Epic's aggregation/cut-through transition, and commits
//! the 192-byte root journal:
//!   tag || chain_id || guest_version(u64 BE) || leaf_image
//!   || tx_image || aggregate_digest || anchor_set_digest
//!
//! The trailing `anchor_set_digest` commits to the exact authenticated anchor
//! records (98-byte `features ‖ C ‖ P` records) this proving run used, so a
//! validator with a different anchor set computes a different expected
//! journal and rejects.
#![no_main]

use epic_stark_logic::effect::{Anchor, Limits};
use epic_stark_logic::{
    anchor_set_digest, cutthrough, cutthrough_journal, AUTHORIZED_TX_LEN,
    CUTTHROUGH_GUEST_VERSION,
};
use risc0_zkvm::{guest::env, Digest};
risc0_zkvm::guest::entry!(main);

fn read_u64_be() -> u64 {
    let mut b = [0u8; 8];
    env::read_slice(&mut b);
    u64::from_be_bytes(b)
}

fn read_len_prefixed() -> Vec<u8> {
    let len = read_u64_be() as usize;
    let mut v = vec![0u8; len];
    env::read_slice(&mut v);
    v
}

fn main() {
    let mut chain_id = [0u8; 32];
    env::read_slice(&mut chain_id);
    let mut leaf_image = [0u8; 32];
    env::read_slice(&mut leaf_image);
    let mut tx_image = [0u8; 32];
    env::read_slice(&mut tx_image);
    let tx1 = read_len_prefixed();
    let tx2 = read_len_prefixed();
    let records = read_len_prefixed();
    let anchors: Vec<Anchor> = records
        .chunks_exact(98)
        .map(|c| Anchor {
            record: c.try_into().unwrap(),
        })
        .collect();
    let mut claim1 = [0u8; AUTHORIZED_TX_LEN];
    env::read_slice(&mut claim1);
    let mut claim2 = [0u8; AUTHORIZED_TX_LEN];
    env::read_slice(&mut claim2);

    // Any structural rejection aborts the guest, so no receipt can be produced.
    let aggregate_digest = cutthrough(
        &tx1,
        &tx2,
        &anchors,
        &Limits::default(),
        &chain_id,
        &leaf_image,
        &claim1,
        &claim2,
    )
    .expect("unauthorized cut-through");

    // Both child journals must be backed by valid authorized-tx receipts for
    // the approved image.
    let image = Digest::from(tx_image);
    env::verify(image, &claim1).expect("child claim without valid tx receipt");
    env::verify(image, &claim2).expect("child claim without valid tx receipt");

    // Bind the receipt to the exact anchor records this proving run used.
    let anchor_set = anchor_set_digest(
        &anchors
            .iter()
            .map(|a| a.record)
            .collect::<Vec<[u8; 98]>>(),
    );
    let journal = cutthrough_journal(
        &chain_id,
        CUTTHROUGH_GUEST_VERSION,
        &leaf_image,
        &tx_image,
        &aggregate_digest,
        &anchor_set,
    );
    env::commit_slice(&journal);
}
