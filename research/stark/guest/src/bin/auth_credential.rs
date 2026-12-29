//! Credential guest: proves wallet derivation for one protected output and
//! publishes its authorization hash.
//!
//! Private input layout:
//!   witness(122) || claimed_record(98) || chain_id(32)
//!
//! Runs the derivation predicate via `authorize_credential` — all secp256k1
//! work happens here, at receipt time, off the spend critical path — then
//! derives the output-specific secret
//! `auth_secret = HMAC-SHA512(root, AUTH_DOMAIN || C || P)` on demand and
//! commits the 224-byte `AuthCredential` journal:
//!   tag || chain_id || guest_version(u64 BE) || features || C || P || h_auth
//! Only `h_auth = SHA512(auth_secret)` is published; the secret itself is
//! never committed and is re-derived from the wallet root at spend time.
//!
//! The journal chain id is bound here and re-checked by every downstream
//! tier; the guest deliberately does NOT compare it against the witness
//! chain code, which is a derivation parameter and unrelated to the chain id.
#![no_main]

use epic_stark_logic::{
    authorize_credential, credential_journal, Witness, AUTH_CREDENTIAL_GUEST_VERSION,
};
use risc0_zkvm::guest::env;
risc0_zkvm::guest::entry!(main);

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

    // Any rejection aborts the guest, so no receipt can be produced.
    let h_auth = authorize_credential(&witness, &claimed.try_into().unwrap())
        .expect("unauthorized credential");

    let journal = credential_journal(
        &chain_id,
        AUTH_CREDENTIAL_GUEST_VERSION,
        claimed[0],
        claimed[1..34].try_into().unwrap(),
        claimed[34..98].try_into().unwrap(),
        &h_auth,
    );
    env::commit_slice(&journal);
}
