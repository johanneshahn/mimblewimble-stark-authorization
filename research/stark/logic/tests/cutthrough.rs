//! Conformance tests: our strict v2 parser/aggregator vs the frozen Epic
//! fixtures. Ground truth: `cutthrough-v1.json` (canonical bytes) and
//! `cutthrough-hashes.json` (Epic BLAKE2B-256 hashes from the pinned core).

use epic_stark_logic::blake2b;
use epic_stark_logic::effect::{
    aggregate, kernel_hash, parse_v2, sum_offsets, Anchor, EffectError, Limits, TxEffect,
};

const VECTORS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors");

fn load(name: &str) -> serde_json::Value {
    let path = format!("{VECTORS}/{name}");
    serde_json::from_str(&std::fs::read_to_string(path).expect("fixture readable")).unwrap()
}

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

fn anchors(v: &serde_json::Value) -> Vec<Anchor> {
    v["protected_records"]
        .as_object()
        .unwrap()
        .values()
        .map(|r| {
            Anchor {
                record: unhex(r["record"].as_str().unwrap())
                    .try_into()
                    .expect("record is 98 bytes"),
            }
        })
        .collect()
}

fn effect(v: &serde_json::Value, name: &str) -> TxEffect {
    let bytes = unhex(v[name]["bytes_hex"].as_str().unwrap());
    parse_v2(&bytes, &anchors(v), &Limits::default()).expect("fixture parses")
}

fn hexs(v: &serde_json::Value, tx: &str, field: &str, i: usize) -> String {
    v[tx][field][i].as_str().unwrap().to_string()
}

#[test]
fn blake2b_matches_epic_selftests() {
    let v = load("cutthrough-hashes.json");
    let st = &v["blake2b_selftest"];
    let pattern: Vec<u8> = (0u32..300).map(|i| (i % 251) as u8).collect();
    let cases: [(usize, Vec<u8>, &str); 5] = [
        (32, vec![], st["b256_empty"].as_str().unwrap()),
        (32, b"abc".to_vec(), st["b256_abc"].as_str().unwrap()),
        (32, pattern, st["b256_pattern300"].as_str().unwrap()),
        (64, vec![], st["b512_empty"].as_str().unwrap()),
        (64, b"abc".to_vec(), st["b512_abc"].as_str().unwrap()),
    ];
    for (out_len, data, want) in cases {
        let mut out = vec![0u8; out_len];
        blake2b::digest(out_len, &data, &mut out);
        assert_eq!(hex::encode(out), want, "blake2b-{out_len} mismatch");
    }
}

#[test]
fn record_hashes_match_epic_ground_truth() {
    let fx = load("cutthrough-v1.json");
    let gh = load("cutthrough-hashes.json");
    for name in ["t1", "t2", "aggregate"] {
        let e = effect(&fx, name);
        for (i, r) in e.inputs.iter().enumerate() {
            assert_eq!(hex::encode(r.hash()), hexs(&gh, name, "inputs", i));
        }
        for (i, r) in e.outputs.iter().enumerate() {
            assert_eq!(hex::encode(r.hash()), hexs(&gh, name, "outputs", i));
        }
        for (i, k) in e.kernels.iter().enumerate() {
            assert_eq!(hex::encode(kernel_hash(k)), hexs(&gh, name, "kernels", i));
        }
    }
}

#[test]
fn parse_roundtrip_t1() {
    let fx = load("cutthrough-v1.json");
    let bytes = unhex(fx["t1"]["bytes_hex"].as_str().unwrap());
    let e = parse_v2(&bytes, &anchors(&fx), &Limits::default()).unwrap();
    assert_eq!(e.to_bytes(), bytes);
    assert_eq!(hex::encode(e.digest()), fx["t1"]["sha256_hex"].as_str().unwrap());
    // The input is anchored to Alice, the output to Bob.
    let alice = &fx["protected_records"]["alice"];
    assert_eq!(hex::encode(e.inputs[0].anchor), alice["anchor_p_hex"].as_str().unwrap());
    let want: [u8; 33] = unhex(alice["commitment_hex"].as_str().unwrap()).try_into().unwrap();
    assert_eq!(e.inputs[0].commitment, want);
    let bob = &fx["protected_records"]["bob"];
    assert_eq!(hex::encode(e.outputs[0].anchor), bob["anchor_p_hex"].as_str().unwrap());
    let want: [u8; 33] = unhex(bob["commitment_hex"].as_str().unwrap()).try_into().unwrap();
    assert_eq!(e.outputs[0].commitment, want);
}

#[test]
fn parse_roundtrip_t2() {
    let fx = load("cutthrough-v1.json");
    let bytes = unhex(fx["t2"]["bytes_hex"].as_str().unwrap());
    let e = parse_v2(&bytes, &anchors(&fx), &Limits::default()).unwrap();
    assert_eq!(e.to_bytes(), bytes);
    assert_eq!(hex::encode(e.digest()), fx["t2"]["sha256_hex"].as_str().unwrap());
    let bob = &fx["protected_records"]["bob"];
    assert_eq!(hex::encode(e.inputs[0].anchor), bob["anchor_p_hex"].as_str().unwrap());
    let charlie = &fx["protected_records"]["charlie"];
    assert_eq!(hex::encode(e.outputs[0].anchor), charlie["anchor_p_hex"].as_str().unwrap());
}

#[test]
fn aggregate_matches_fixture() {
    let fx = load("cutthrough-v1.json");
    let gh = load("cutthrough-hashes.json");
    let t1 = effect(&fx, "t1");
    let t2 = effect(&fx, "t2");
    let agg = aggregate(&[t1.clone(), t2.clone()], &Limits::default()).unwrap();
    assert_eq!(agg.to_bytes(), unhex(fx["aggregate"]["bytes_hex"].as_str().unwrap()));
    assert_eq!(hex::encode(agg.digest()), fx["aggregate"]["sha256_hex"].as_str().unwrap());
    // Bob vanishes via cut-through; only Alice in and Charlie out remain.
    assert_eq!(agg.inputs.len(), 1);
    assert_eq!(agg.outputs.len(), 1);
    let charlie = &fx["protected_records"]["charlie"];
    assert_eq!(hex::encode(agg.outputs[0].anchor), charlie["anchor_p_hex"].as_str().unwrap());
    // Kernels keep Epic's BLAKE2B-256 order: t1 kernel first, then t2.
    assert_eq!(agg.kernels.len(), 2);
    assert_eq!(agg.kernels[0], unhex(fx["t1"]["kernels_hex"][0].as_str().unwrap()));
    assert_eq!(agg.kernels[1], unhex(fx["t2"]["kernels_hex"][0].as_str().unwrap()));
    for (i, k) in agg.kernels.iter().enumerate() {
        assert_eq!(hex::encode(kernel_hash(k)), hexs(&gh, "aggregate", "kernels", i));
    }
    // The aggregate offset is the group-order sum of the two offsets.
    assert_eq!(agg.offset, sum_offsets(&[t1.offset, t2.offset]));
    assert_eq!(hex::encode(agg.offset), fx["aggregate"]["offset_hex"].as_str().unwrap());
}

#[test]
fn offsets_sum_in_group_order() {
    // True n-1: decrement n's big-endian bytes (only the last byte changes).
    let mut n_minus_1: [u8; 32] =
        hex::decode("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")
            .unwrap()
            .try_into()
            .unwrap();
    n_minus_1[31] = 0x40;
    let mut one = [0u8; 32];
    one[31] = 1;
    let mut two = [0u8; 32];
    two[31] = 2;
    let mut three = [0u8; 32];
    three[31] = 3;
    assert_eq!(sum_offsets(&[]), [0u8; 32]);
    assert_eq!(sum_offsets(&[n_minus_1, one]), [0u8; 32]);
    assert_eq!(sum_offsets(&[n_minus_1, two]), one);
    assert_eq!(sum_offsets(&[one, two]), three);
}

#[test]
fn parser_rejects_malformed_transactions() {
    let fx = load("cutthrough-v1.json");
    let bytes = unhex(fx["t1"]["bytes_hex"].as_str().unwrap());
    let anch = anchors(&fx);
    let lim = Limits::default();

    let mut extra = bytes.clone();
    extra.push(0);
    assert_eq!(parse_v2(&extra, &anch, &lim), Err(EffectError::TrailingBytes));
    assert_eq!(parse_v2(&bytes[..bytes.len() - 1], &anch, &lim), Err(EffectError::Truncated));
    assert_eq!(parse_v2(&bytes, &[], &lim), Err(EffectError::MissingAnchor));

    // Proof length prefix beyond MAX_PROOF_SIZE (5134); prefix sits at 124..132.
    let mut long = bytes.clone();
    long[124..132].copy_from_slice(&5135u64.to_be_bytes());
    assert_eq!(parse_v2(&long, &anch, &lim), Err(EffectError::ProofTooLong));

    // Offset equal to the secp256k1 group order is not canonical.
    let mut bad = bytes.clone();
    bad[..32].copy_from_slice(&unhex("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"));
    assert_eq!(parse_v2(&bad, &anch, &lim), Err(EffectError::NonCanonicalOffset));

    assert_eq!(
        parse_v2(&bytes, &anch, &Limits { max_kernels: 0, ..Limits::default() }),
        Err(EffectError::CountTooLarge)
    );
}

#[test]
fn aggregator_enforces_order_and_anchors() {
    let fx = load("cutthrough-v1.json");
    let agg_bytes = unhex(fx["aggregate"]["bytes_hex"].as_str().unwrap());
    let anch = anchors(&fx);
    let lim = Limits::default();
    // Layout: offset 0..32, counts 32..56, input 56..90, output 90..807,
    // kernels 807..913 and 913..1019 (106 bytes each).
    let k_start = 32 + 24 + 34 + 717;
    assert_eq!(k_start, 807);

    // Swap the two kernels -> not sorted by hash any more.
    let mut swapped = agg_bytes.clone();
    let a: Vec<u8> = swapped[k_start..k_start + 106].to_vec();
    let b: Vec<u8> = swapped[k_start + 106..k_start + 212].to_vec();
    swapped[k_start..k_start + 106].copy_from_slice(&b);
    swapped[k_start + 106..k_start + 212].copy_from_slice(&a);
    assert_eq!(parse_v2(&swapped, &anch, &lim), Err(EffectError::NotSorted));

    // Duplicate a kernel (count 2 -> 3, same kernel twice adjacent) ->
    // equal adjacent canonical hashes, Epic's DuplicateError.
    let mut dup = agg_bytes[..k_start].to_vec();
    dup[48..56].copy_from_slice(&3u64.to_be_bytes());
    dup.extend_from_slice(&agg_bytes[k_start..k_start + 106]);
    dup.extend_from_slice(&agg_bytes[k_start..k_start + 106]);
    dup.extend_from_slice(&agg_bytes[k_start + 106..k_start + 212]);
    assert_eq!(parse_v2(&dup, &anch, &lim), Err(EffectError::Duplicate));

    // Same (features, C) but different anchor across effects -> mismatch.
    let t1 = effect(&fx, "t1");
    let mut t2 = effect(&fx, "t2");
    t2.inputs[0].anchor[0] ^= 1;
    assert_eq!(aggregate(&[t1, t2], &lim), Err(EffectError::AnchorMismatch));
}
