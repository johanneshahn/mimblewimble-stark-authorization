//! Transaction guest: authorize one complete finalized transaction.
//!
//! Input layout:
//!   chain_id(32) || leaf_image(32)
//!   || tx_len(u64 BE) || tx
//!   || num_records(u64 BE) || records(98 * n)
//!   || num_claims(u64 BE) || claims(192 * m)
//!
//! The guest parses the consensus encoding itself (no host trust), checks
//! exact `(C, P)` claim coverage via `authorize_tx`, verifies every claim
//! against an approved `authorized_input` receipt through the recursion
//! syscall (bound to `leaf_image`), and commits the 156-byte `AuthorizedTx`
//! journal:
//!   tag || chain_id || guest_version(u64 BE) || effect_digest
//!   || leaf_image || claims_digest
#![no_main]

use epic_stark_logic::effect::{Anchor, Limits};
use epic_stark_logic::{
    authorized_tx_journal, authorize_tx, AUTHORIZED_INPUT_LEN, AUTHORIZED_TX_GUEST_VERSION,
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
    let tx = read_len_prefixed();
    let records = read_len_prefixed();
    let anchors: Vec<Anchor> = records
        .chunks_exact(98)
        .map(|c| Anchor {
            record: c.try_into().unwrap(),
        })
        .collect();
    let num_claims = read_u64_be() as usize;
    let mut claims: Vec<[u8; AUTHORIZED_INPUT_LEN]> = Vec::with_capacity(num_claims);
    for _ in 0..num_claims {
        let mut claim = [0u8; AUTHORIZED_INPUT_LEN];
        env::read_slice(&mut claim);
        claims.push(claim);
    }

    // Any structural rejection aborts the guest, so no receipt can be produced.
    let (effect_digest, claims_digest) =
        authorize_tx(&tx, &anchors, &Limits::default(), &chain_id, &claims)
            .expect("unauthorized transaction");

    // Every claim must be backed by a valid leaf receipt for the approved image.
    let image = Digest::from(leaf_image);
    for claim in &claims {
        env::verify(image, claim).expect("claim without valid leaf receipt");
    }

    let journal = authorized_tx_journal(
        &chain_id,
        AUTHORIZED_TX_GUEST_VERSION,
        &effect_digest,
        &leaf_image,
        &claims_digest,
    );
    env::commit_slice(&journal);
}
