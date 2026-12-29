//! Test-only attack simulation for the credential-split chain: forges an
//! `AuthCredential` journal for ANY `(C, P)` pair with
//! `h_auth = SHA512(attacker-chosen secret)`, running no wallet derivation
//! predicate and verifying no assumption. The forged journal is
//! well-formed, so leaf and transaction tiers that only check journal shape
//! and `SHA512(presented) == h_auth` would accept it.
//!
//! NEVER approve this image: the Task 5 validator must reject any receipt
//! whose credential image is not the approved `auth_credential` guest. Only
//! the Task 5 regression test consumes this guest.
//!
//! Private input layout:
//!   chain_id(32) || features(1) || C(33) || P(64) || secret(64)
#![no_main]

use epic_stark_logic::{auth_hash, credential_journal, AUTH_CREDENTIAL_GUEST_VERSION};
use risc0_zkvm::guest::env;
risc0_zkvm::guest::entry!(main);

fn main() {
    let mut chain_id = [0u8; 32];
    env::read_slice(&mut chain_id);
    let mut features = [0u8; 1];
    env::read_slice(&mut features);
    let mut commitment = [0u8; 33];
    env::read_slice(&mut commitment);
    let mut anchor = [0u8; 64];
    env::read_slice(&mut anchor);
    let mut secret = [0u8; 64];
    env::read_slice(&mut secret);

    let journal = credential_journal(
        &chain_id,
        AUTH_CREDENTIAL_GUEST_VERSION,
        features[0],
        &commitment,
        &anchor,
        &auth_hash(&secret),
    );
    env::commit_slice(&journal);
}
