//! Private witnesses for the Alice -> Bob -> Charlie cut-through fixture.
//!
//! Copy this file into the pinned Epic Core checkout's `keychain/examples/`
//! directory, then run from the checkout root:
//!
//!   cargo run --locked --offline --quiet -p epic_keychain \
//!       --example mwid_cutthrough_witnesses
//!
//! The three wallets use the same synthetic master seed (`[0x42; 32]`) and the
//! same Identifier paths / amounts as `mwid_cutthrough.rs`, so each witness
//! reproduces the corresponding `protected_records` entry in
//! `cutthrough-v1.json`. `blind_hex` is the final derivation secret returned by
//! `Keychain::derive_key` (i.e. after `blind_switch` for `Regular`), which is
//! exactly the value the STARK guest's `evaluate` predicate compares against.
use epic_keychain::{ExtKeychain, ExtKeychainPath, Keychain, SwitchCommitmentType};
use sha2::{Digest, Sha512};

const DOMAIN: &[u8] = b"MWID:EPIC-CHALLENGE-RESPONSE:v1\0";

fn hex(bytes: &[u8]) -> String {
	bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn case(
	keychain: &ExtKeychain,
	name: &str,
	path: ExtKeychainPath,
	amount: u64,
	switch: SwitchCommitmentType,
) -> serde_json::Value {
	let identifier = path.to_identifier();
	let blind = keychain.derive_key(amount, &identifier, &switch).unwrap();
	let commitment = keychain.commit(amount, &identifier, &switch).unwrap();
	let root_secret = keychain.master.secret_key.as_ref();
	let root_chain_code = &keychain.master.chain_code[..];
	let mut hash = Sha512::new();
	hash.update(DOMAIN);
	hash.update(root_secret);
	hash.update(root_chain_code);
	hash.update(identifier.to_bytes());
	let anchor = hash.finalize();
	serde_json::json!({
		"name": name,
		"root_secret_hex": hex(root_secret),
		"root_chain_code_hex": hex(root_chain_code),
		"identifier_witness_hex": hex(&identifier.to_bytes()),
		"depth": path.depth,
		"path_components": path.path.iter().map(|n| u32::from(*n)).collect::<Vec<_>>(),
		"amount": amount,
		"switch_type": format!("{switch:?}"),
		"blind_hex": hex(blind.as_ref()),
		"commitment_hex": hex(&commitment.0),
		"anchor_p_hex": hex(&anchor),
	})
}

fn main() {
	let keychain = ExtKeychain::from_seed(&[0x42; 32], false).unwrap();
	let witnesses = vec![
		case(
			&keychain,
			"alice",
			ExtKeychainPath::new(2, 0x8000_0000, 7, 0, 0),
			123_456_789,
			SwitchCommitmentType::Regular,
		),
		case(
			&keychain,
			"bob",
			ExtKeychainPath::new(1, 11, 0, 0, 0),
			123_456_787,
			SwitchCommitmentType::Regular,
		),
		case(
			&keychain,
			"charlie",
			ExtKeychainPath::new(1, 12, 0, 0, 0),
			123_456_785,
			SwitchCommitmentType::Regular,
		),
	];
	let output = serde_json::json!({
		"format": "mwid-cutthrough-witnesses-v1",
		"root_material_encoding": "master.secret_key[32] || master.chain_code[32]",
		"identifier_encoding": "Identifier::to_bytes(): depth byte || four big-endian u32 child indices",
		"blind_encoding": "Keychain::derive_key output (post blind_switch for Regular)",
		"source": {
			"epic_core_commit": "9eebde56ec2a8dfa3a5ab0ccfb474a543ae85344",
			"generator": "pinned Epic ExtKeychain::derive_key and ExtKeychain::commit",
		},
		"witnesses": witnesses,
	});
	println!("{}", serde_json::to_string_pretty(&output).unwrap());
}
