use epic_keychain::{ExtKeychain, ExtKeychainPath, Keychain, SwitchCommitmentType};
use sha2::{Digest, Sha512};

const DOMAIN: &[u8] = b"MWID:EPIC-CHALLENGE-RESPONSE:v1\0";

fn hex(bytes: &[u8]) -> String {
	bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn emit_case(
	keychain: &ExtKeychain,
	name: &str,
	path: ExtKeychainPath,
	amount: u64,
	switch: SwitchCommitmentType,
) {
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
	let derived_blind = blind.as_ref();
	println!(
		"{}",
		serde_json::json!({
			"name": name,
			"root_secret_hex": hex(root_secret),
			"root_chain_code_hex": hex(root_chain_code),
			"identifier_witness_hex": hex(&identifier.to_bytes()),
			"depth": path.depth,
			"path_components": path.path.iter().map(|n| u32::from(*n)).collect::<Vec<_>>(),
			"amount": amount,
			"switch_type": format!("{switch:?}"),
			"blind_hex": hex(derived_blind),
			"commitment_hex": hex(&commitment.0),
			"anchor_p_hex": hex(&anchor),
		})
	);
}

fn main() {
	if std::env::args().nth(1).as_deref() == Some("--wallets") {
		let seeds: Vec<String> = serde_json::from_reader(std::io::stdin()).unwrap();
		assert!((1..=1000).contains(&seeds.len()));
		for (i, encoded) in seeds.iter().enumerate() {
			assert_eq!(encoded.len(), 64);
			let mut seed = [0u8; 32];
			for (j, b) in seed.iter_mut().enumerate() {
				*b = u8::from_str_radix(&encoded[j*2..j*2+2],16).unwrap();
			}
			let kc = ExtKeychain::from_seed(&seed,false).unwrap();
			let switch = if i % 2 == 0 {SwitchCommitmentType::Regular} else {SwitchCommitmentType::None};
			emit_case(&kc, &format!("wallet_{i}"),
				ExtKeychainPath::new(1+(i%4) as u8, 0x8000_0000, 7, 0x8000_0001, 3),
				100_000 + i as u64, switch);
		}
		return;
	}
	let keychain = ExtKeychain::from_seed(&[0x42; 32], false).unwrap();
	if std::env::args().nth(1).as_deref() == Some("--boundaries") {
		for amount in [0u64, u64::MAX] {
			for switch in [SwitchCommitmentType::None, SwitchCommitmentType::Regular] {
				emit_case(&keychain, &format!("boundary_{amount}_{switch:?}"),
					ExtKeychainPath::new(1, 2, 0, 0, 0), amount, switch);
			}
		}
		return;
	}
	emit_case(
		&keychain,
		"regular_hardened_path",
		ExtKeychainPath::new(2, 0x8000_0000, 7, 0, 0),
		123_456_789,
		SwitchCommitmentType::Regular,
	);
	emit_case(
		&keychain,
		"none_normal_path",
		ExtKeychainPath::new(1, 2, 0, 0, 0),
		42,
		SwitchCommitmentType::None,
	);
}
