//! Transaction guest v2: authorize one complete finalized transaction from
//! its v2 spend-leaf claims.
//!
//! Input layout:
//!   chain_id(32) || leaf_image(32) || cred_image(32)
//!   || tx_len(u64 BE) || tx
//!   || num_records(u64 BE) || records(98 * n)
//!   || num_claims(u64 BE) || claims(224 * m)
//!
//! The guest parses the consensus encoding itself (no host trust), checks
//! exact `(C, P)` claim coverage via `authorize_tx_v2` — every claim must be
//! a canonical v2 leaf journal bound to this chain, this effect digest, and
//! the approved credential image — verifies every claim against an approved
//! `auth_input_v2` leaf receipt through the recursion syscall (bound to
//! `leaf_image`), and commits the 188-byte `AuthorizedTxV2` journal:
//!   tag || chain_id || guest_version(u64 BE) || effect_digest
//!   || leaf_image || cred_image || claims_digest
#![no_main]

use epic_stark_logic::effect::{Anchor, Limits};
use epic_stark_logic::{
    authorize_tx_v2, authorized_tx_v2_journal, AUTH_INPUT_V2_LEN, AUTH_TX_V2_GUEST_VERSION,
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
    let mut cred_image = [0u8; 32];
    env::read_slice(&mut cred_image);
    let tx = read_len_prefixed();
    let records = read_len_prefixed();
    let anchors: Vec<Anchor> = records
        .chunks_exact(98)
        .map(|c| Anchor {
            record: c.try_into().unwrap(),
        })
        .collect();
    let num_claims = read_u64_be() as usize;
    let mut claims: Vec<[u8; AUTH_INPUT_V2_LEN]> = Vec::with_capacity(num_claims);
    for _ in 0..num_claims {
        let mut claim = [0u8; AUTH_INPUT_V2_LEN];
        env::read_slice(&mut claim);
        claims.push(claim);
    }

    // Any structural rejection aborts the guest, so no receipt can be produced.
    let (effect_digest, claims_digest) =
        authorize_tx_v2(&tx, &anchors, &Limits::default(), &chain_id, &cred_image, &claims)
            .expect("unauthorized transaction");

    // Every claim must be backed by a valid v2 leaf receipt for the approved
    // leaf image. The leaf journal itself pins the credential image, so the
    // credential provenance is bound transitively.
    let image = Digest::from(leaf_image);
    for claim in &claims {
        env::verify(image, claim).expect("claim without valid leaf receipt");
    }

    let journal = authorized_tx_v2_journal(
        &chain_id,
        AUTH_TX_V2_GUEST_VERSION,
        &effect_digest,
        &leaf_image,
        &cred_image,
        &claims_digest,
    );
    env::commit_slice(&journal);
}