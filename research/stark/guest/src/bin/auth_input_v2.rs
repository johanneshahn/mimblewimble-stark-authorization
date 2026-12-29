//! Spend-leaf guest v2 (credential-split chain): authorize one protected
//! input of a finalized transaction from a credential receipt journal plus
//! the wallet's presented authorization secret.
//!
//! Private input layout:
//!   presented_auth_secret(64) || chain_id(32) || cred_image(32)
//!   || credential_journal(224) || tx_len(u64 BE) || tx
//!   || num_anchor_records(u64 BE) || records(98 * n)
//!
//! Assumption: the `auth_credential` receipt whose committed journal is the
//! `credential_journal` field. The guest verifies it against the claimed
//! credential image via the recursion syscall before any decision runs, so a
//! journal without a valid credential receipt can never reach
//! `authorize_input_v2`. The credential image itself is only approved at the
//! validator tier (Task 5): this guest pins the receipt, not the approver.
//!
//! The guest parses the consensus encoding itself (no host trust), runs the
//! v2 decision via `authorize_input_v2` (credential journal shape, presented
//! secret vs `h_auth`, `(features, C)` coverage, anchor match), and commits
//! the 224-byte `AuthInputV2` journal:
//!   tag || chain_id || guest_version(u64 BE) || effect_digest || C || P
//!   || cred_image
#![no_main]

use epic_stark_logic::effect::{Anchor, Limits};
use epic_stark_logic::{
    authorize_input_v2, authorize_input_v2_journal, CRED_C, CRED_P,
    AUTH_CREDENTIAL_LEN, AUTH_INPUT_V2_GUEST_VERSION,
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
    let mut presented = [0u8; 64];
    env::read_slice(&mut presented);
    let mut chain_id = [0u8; 32];
    env::read_slice(&mut chain_id);
    let mut cred_image = [0u8; 32];
    env::read_slice(&mut cred_image);
    let mut cred_journal = [0u8; AUTH_CREDENTIAL_LEN];
    env::read_slice(&mut cred_journal);
    let tx = read_len_prefixed();
    let records = read_len_prefixed();
    let anchors: Vec<Anchor> = records
        .chunks_exact(98)
        .map(|c| Anchor {
            record: c.try_into().unwrap(),
        })
        .collect();

    // The credential journal must be committed by a receipt under the claimed
    // credential image before any decision runs.
    env::verify(Digest::from(cred_image), &cred_journal)
        .expect("credential journal without valid credential receipt");

    // Any rejection aborts the guest, so no receipt can be produced.
    let effect_digest = authorize_input_v2(
        &presented,
        &cred_journal,
        &tx,
        &anchors,
        &Limits::default(),
        &chain_id,
    )
    .expect("unauthorized protected input");

    // C and P come from the verified credential journal: the receipt, not
    // host input, is the source of the authorized output identity.
    let journal = authorize_input_v2_journal(
        &chain_id,
        AUTH_INPUT_V2_GUEST_VERSION,
        &effect_digest,
        cred_journal[CRED_C..CRED_P].try_into().unwrap(),
        cred_journal[CRED_P..CRED_P + 64].try_into().unwrap(),
        &cred_image,
    );
    env::commit_slice(&journal);
}
