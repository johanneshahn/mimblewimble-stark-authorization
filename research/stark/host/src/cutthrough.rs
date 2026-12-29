//! Cut-through authorization research fixture: one leaf receipt per protected
//! spend (A/T1, B/T2). Private inputs come from the witness fixture; public
//! expectations are reconstructed from `cutthrough-v1.json` alone, so the
//! receiver never trusts the guest's effect digest.
use super::*;
use std::path::PathBuf;

pub(super) mod aggregate;
pub(super) mod aggregate_v2;
pub(super) mod benchmark_v2;
pub(super) mod credential;
pub(super) mod leaf;
pub(super) mod leaf_v2;
pub(super) mod validator;

const FIXTURE: &str = include_str!("../../../vectors/cutthrough-v1.json");
const WITNESSES: &str = include_str!("../../../vectors/cutthrough-witnesses-v1.json");
/// Python-generated golden fixture for the credential-split chain; the host
/// takes its `h_auth` expectations from here, never from guest output.
const SPLIT_GOLDEN: &str = include_str!("../../../vectors/credential-split-golden-v1.json");
/// Research chain identifier, standing in for a real network chain id.
pub(super) const CHAIN: [u8; 32] = [0x42; 32];

/// One protected spend claim: wallet witness versus finalized transaction.
pub(super) struct Claim {
    pub wallet: &'static str,
    pub tx: &'static str,
    pub file: &'static str,
}

pub(super) const CLAIMS: [Claim; 2] = [
    Claim {
        wallet: "alice",
        tx: "t1",
        file: "leaf-alice",
    },
    Claim {
        wallet: "bob",
        tx: "t2",
        file: "leaf-bob",
    },
];

fn fixture() -> Value {
    serde_json::from_str(FIXTURE).unwrap()
}

pub(super) fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

fn wallet(name: &str) -> Value {
    serde_json::from_str::<Value>(WITNESSES)
        .unwrap()["witnesses"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["name"] == name)
        .cloned()
        .expect("wallet present")
}

fn record(name: &str) -> Vec<u8> {
    unhex(
        fixture()["protected_records"][name]["record"]
            .as_str()
            .unwrap(),
    )
}

pub(super) fn anchors() -> Vec<u8> {
    let mut bytes = Vec::new();
    for r in fixture()["protected_records"].as_object().unwrap().values() {
        bytes.extend(unhex(r["record"].as_str().unwrap()));
    }
    bytes
}

pub(super) fn tx(name: &str) -> Vec<u8> {
    unhex(fixture()[name]["bytes_hex"].as_str().unwrap())
}

/// Wallet witness serialization: root(32) || chain_code(32) || id(17)
/// || blind(32) || amount(u64 BE) || switch(1) = 122 bytes.
fn witness_bytes(name: &str) -> Vec<u8> {
    let w = wallet(name);
    let mut bytes = Vec::new();
    for field in [
        "root_secret_hex",
        "root_chain_code_hex",
        "identifier_witness_hex",
        "blind_hex",
    ] {
        bytes.extend(unhex(w[field].as_str().unwrap()));
    }
    bytes.extend(w["amount"].as_u64().unwrap().to_be_bytes());
    bytes.push(match w["switch_type"].as_str().unwrap() {
        "Regular" => 1,
        "None" => 0,
        _ => panic!("unknown switch"),
    });
    assert_eq!(bytes.len(), 122);
    bytes
}

/// Guest private input: witness(122) || claimed(98) || chain(32)
/// || tx_len(u64 BE) || tx || num_records(u64 BE) || records(98 * n).
pub(super) fn stdin(claim: &Claim) -> Vec<u8> {
    let mut bytes = witness_bytes(claim.wallet);
    bytes.extend(record(claim.wallet));
    bytes.extend(CHAIN);
    let t = tx(claim.tx);
    bytes.extend((t.len() as u64).to_be_bytes());
    bytes.extend(&t);
    let a = anchors();
    assert_eq!(a.len() % 98, 0);
    bytes.extend((a.len() as u64).to_be_bytes());
    bytes.extend(&a);
    bytes
}

/// Guest private input for `auth_credential`: witness(122) || claimed(98)
/// || chain(32). No transaction or anchors: credentials are receipt-time
/// artifacts bound to one protected output.
pub(super) fn credential_stdin(name: &str) -> Vec<u8> {
    let mut bytes = witness_bytes(name);
    bytes.extend(record(name));
    bytes.extend(CHAIN);
    assert_eq!(bytes.len(), 252);
    bytes
}

/// Independent public expectation: tag || chain || guest_version ||
/// SHA-256(finalized tx bytes) || C || P — all from the frozen fixture.
pub(super) fn expected(claim: &Claim) -> Vec<u8> {
    let f = fixture();
    let mut bytes = b"MWID:EPIC:AUTHINPUT:v1\0".to_vec();
    bytes.extend(CHAIN);
    bytes.extend(1u64.to_be_bytes());
    bytes.extend(unhex(f[claim.tx]["sha256_hex"].as_str().unwrap()));
    bytes.extend(
        unhex(
            f["protected_records"][claim.wallet]["commitment_hex"]
                .as_str()
                .unwrap(),
        ),
    );
    bytes.extend(
        unhex(
            f["protected_records"][claim.wallet]["anchor_p_hex"]
                .as_str()
                .unwrap(),
        ),
    );
    assert_eq!(bytes.len(), 192);
    bytes
}

/// Independent public expectation for a credential receipt:
/// tag || chain || guest_version || features || C || P || h_auth. The record
/// bytes come from `cutthrough-v1.json`; `h_auth` comes from the
/// Python-generated golden fixture — never from guest output and never from
/// the Rust logic crate.
pub(super) fn expected_credential(name: &str) -> Vec<u8> {
    let mut bytes = b"MWID:EPIC:AUTHCRED:v1\0".to_vec();
    bytes.extend(CHAIN);
    bytes.extend(1u64.to_be_bytes());
    bytes.extend(record(name));
    bytes.extend(
        unhex(
            serde_json::from_str::<Value>(SPLIT_GOLDEN).unwrap()["wallets"][name]
                ["h_auth_hex"]
                .as_str()
                .unwrap(),
        ),
    );
    assert_eq!(bytes.len(), 224);
    bytes
}

/// Wallet-side spend-time re-derivation of the output-specific authorization
/// secret from the witness fixture root. The secret is never persisted; the
/// Python golden `h_auth` pins the derivation independently.
pub(super) fn presented_secret(name: &str) -> [u8; 64] {
    let w = wallet(name);
    let root: [u8; 32] = unhex(w["root_secret_hex"].as_str().unwrap())
        .try_into()
        .unwrap();
    let r = record(name);
    epic_stark_logic::derive_auth_secret(
        &root,
        r[1..34].try_into().unwrap(),
        r[34..98].try_into().unwrap(),
    )
}

/// Image ID of the credential guest: pins which credential receipt the v2
/// leaf proves against. Computed from the ELF, never from guest output.
pub(super) fn cred_image() -> Digest {
    compute_image_id(
        &risc0_binfmt::ProgramBinary::new(
            credential::CRED_ELF,
            risc0_zkos_v1compat::V1COMPAT_ELF,
        )
        .encode(),
    )
    .unwrap()
}

/// Guest private input for `auth_input_v2`: presented(64) || chain(32)
/// || cred_image(32) || credential_journal(224) || tx_len(u64 BE) || tx
/// || num_records(u64 BE) || records(98 * n).
pub(super) fn leaf_v2_stdin(claim: &Claim) -> Vec<u8> {
    let mut bytes = presented_secret(claim.wallet).to_vec();
    bytes.extend(CHAIN);
    let ci: [u8; 32] = cred_image().into();
    bytes.extend(ci);
    bytes.extend(expected_credential(claim.wallet));
    let t = tx(claim.tx);
    bytes.extend((t.len() as u64).to_be_bytes());
    bytes.extend(&t);
    let a = anchors();
    assert_eq!(a.len() % 98, 0);
    bytes.extend((a.len() as u64).to_be_bytes());
    bytes.extend(&a);
    assert_eq!(bytes.len(), 64 + 32 + 32 + 224 + 8 + t.len() + 8 + a.len());
    bytes
}

/// Independent public expectation for a v2 spend-leaf receipt:
/// tag || chain || guest_version || effect_digest || C || P || cred_image.
/// The effect digest is the fused v1 leaf journal's digest field — the
/// fixture `sha256_hex` of the same finalized tx, pinned by the verified v1
/// artifacts; `cred_image` comes from `compute_image_id` over the credential
/// guest ELF.
pub(super) fn expected_leaf_v2(claim: &Claim) -> Vec<u8> {
    let v1 = expected(claim);
    let mut bytes = b"MWID:EPIC:AUTHINPUT:v2\0".to_vec();
    bytes.extend(CHAIN);
    bytes.extend(2u64.to_be_bytes());
    bytes.extend(&v1[63..192]); // effect_digest || C || P
    let ci: [u8; 32] = cred_image().into();
    bytes.extend(ci);
    assert_eq!(bytes.len(), 224);
    bytes
}

pub(super) fn file(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target/cutthrough-demo")
        .join(name)
}

/// Artifact directory for the parallel credential-split chain; the fused v1
/// artifacts in `cutthrough-demo` stay untouched.
pub(super) fn split_file(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target/cutthrough-demo-split")
        .join(name)
}
