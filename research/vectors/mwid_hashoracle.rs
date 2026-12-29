//! Hash oracle over pinned Epic Core. Reads one protocol-v2 transaction as hex
//! from stdin and prints JSON with the canonical hashes Epic uses for input /
//! output / kernel ordering and cut-through matching, plus the round-trip
//! re-serialization. Also prints fixed blake2b self-test vectors so the
//! research logic crate can be tested against the same digest configuration
//! Epic uses (BLAKE2b, no key, no personalization, variable output length).
use blake2::blake2b::Blake2b;
use epic_core::{
    core::{hash::Hashed, transaction::Transaction},
    ser,
};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn digest(out_len: usize, data: &[u8]) -> String {
    let mut h = Blake2b::new(out_len);
    h.update(data);
    hex(h.finalize().as_bytes())
}

fn main() {
    let mut input = String::new();
    std::io::Read::read_to_string(&mut std::io::stdin(), &mut input).unwrap();
    let trimmed = input.trim();
    let bytes: Vec<u8> = (0..trimmed.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&trimmed[i..i + 2], 16).unwrap())
        .collect();
    let mut cursor: &[u8] = &bytes;
    let tx: Transaction = ser::deserialize(&mut cursor, ser::ProtocolVersion(2)).unwrap();
    let reserialized = ser::ser_vec(&tx, ser::ProtocolVersion(2)).unwrap();
    let out = serde_json::json!({
        "bytes_hex": hex(&bytes),
        "reserialized_hex": hex(&reserialized),
        "inputs": tx.body.inputs.iter().map(|i| i.hash().to_hex()).collect::<Vec<_>>(),
        "outputs": tx.body.outputs.iter().map(|o| o.hash().to_hex()).collect::<Vec<_>>(),
        "kernels": tx.body.kernels.iter().map(|k| k.hash().to_hex()).collect::<Vec<_>>(),
        "selftest": {
            "b256_empty": digest(32, b""),
            "b256_abc": digest(32, b"abc"),
            "b256_pattern300": digest(32, &(0u32..300).map(|i| (i % 251) as u8).collect::<Vec<u8>>()),
            "b512_empty": digest(64, b""),
            "b512_abc": digest(64, b"abc"),
        },
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}
