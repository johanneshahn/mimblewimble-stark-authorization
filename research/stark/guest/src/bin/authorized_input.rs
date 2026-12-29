//! Leaf guest: authorize one protected input of a finalized transaction.
//!
//! Private input layout:
//!   witness(122) || claimed_record(98) || chain_id(32)
//!   || tx_len(u64 BE) || tx || num_anchor_records(u64 BE) || records(98 * n)
//!
//! The guest parses the consensus encoding itself (no host trust), runs the
//! derivation predicate and the coverage checks via `authorize_input`, and
//! commits the 192-byte `AuthorizedInput` journal:
//!   tag || chain_id || guest_version(u64 BE) || effect_digest || C || P
#![no_main]

use epic_stark_logic::effect::{Anchor, Limits};
use epic_stark_logic::{
    authorized_input_journal, authorize_input, AUTHORIZED_INPUT_GUEST_VERSION, Witness,
};
use risc0_zkvm::guest::env;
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
    let mut w = [0u8; 122];
    env::read_slice(&mut w);
    let witness = Witness {
        root: w[0..32].try_into().unwrap(),
        chain: w[32..64].try_into().unwrap(),
        id: w[64..81].try_into().unwrap(),
        blind: w[81..113].try_into().unwrap(),
        amount: u64::from_be_bytes(w[113..121].try_into().unwrap()),
        switch: w[121],
    };
    let mut claimed = [0u8; 98];
    env::read_slice(&mut claimed);
    let mut chain_id = [0u8; 32];
    env::read_slice(&mut chain_id);
    let tx = read_len_prefixed();
    let records = read_len_prefixed();
    let anchors: Vec<Anchor> = records
        .chunks_exact(98)
        .map(|c| Anchor {
            record: c.try_into().unwrap(),
        })
        .collect();

    // Any rejection aborts the guest, so no receipt can be produced.
    let effect_digest =
        authorize_input(&witness, &claimed, &tx, &anchors, &Limits::default())
            .expect("unauthorized protected input");

    let journal = authorized_input_journal(
        &chain_id,
        AUTHORIZED_INPUT_GUEST_VERSION,
        &effect_digest,
        claimed[1..34].try_into().unwrap(),
        claimed[34..98].try_into().unwrap(),
    );
    env::commit_slice(&journal);
}
