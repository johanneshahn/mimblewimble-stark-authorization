//! Synthetic pre-switch reference values for the private path component tests.
use epic_keychain::{ExtKeychain, ExtKeychainPath, Keychain, SwitchCommitmentType};
use sha2::{Digest, Sha512};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn main() {
    let kc = ExtKeychain::from_seed(&[0x42; 32], false).unwrap();
    let mut cases = Vec::new();
    for (depth, [a, b, c, d]) in [
        (0, [0, 0, 0, 0]),
        (1, [2, 0, 0, 0]),
        (2, [0x8000_0000, 7, 0, 0]),
        (3, [0x8000_0000, 7, 0xffff_ffff, 0]),
        (4, [0x8000_0000, 7, 0xffff_ffff, 0x7fff_ffff]),
    ] {
        let id = |n| ExtKeychainPath::new(n, a, b, c, d).to_identifier();
        let mut prefixes = Vec::new();
        for n in 0..=depth {
            let key = kc.derive_key(0, &id(n), &SwitchCommitmentType::None).unwrap();
            prefixes.push(hex(key.as_ref()));
        }
        let mut hash = Sha512::new();
        hash.update(b"MWID:EPIC-CHALLENGE-RESPONSE:v1\0");
        hash.update(kc.master.secret_key.as_ref());
        hash.update(&kc.master.chain_code[..]);
        hash.update(id(depth).to_bytes());
        cases.push(serde_json::json!({
            "identifier": hex(&id(depth).to_bytes()),
            "prefix_secrets": prefixes,
            "anchor": hex(&hash.finalize()),
        }));
    }
    println!("{}", serde_json::to_string_pretty(&cases).unwrap());
}
