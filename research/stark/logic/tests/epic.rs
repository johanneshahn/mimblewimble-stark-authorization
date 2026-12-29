use epic_stark_logic::{evaluate, Witness};
use serde_json::Value;

fn bytes<const N: usize>(v: &Value) -> [u8; N] {
    hex::decode(v.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

fn cases() -> Vec<Value> {
    let data: Value =
        serde_json::from_str(include_str!("../../../vectors/epic-derivation-v1.json")).unwrap();
    let mut cases = data["cases"].as_array().unwrap().clone();
    cases.extend(
        serde_json::from_str::<Vec<Value>>(include_str!("../../../vectors/boundaries.json"))
            .unwrap(),
    );
    cases
}

fn witness(v: &Value) -> Witness {
    Witness {
        root: bytes(&v["root_secret_hex"]),
        chain: bytes(&v["root_chain_code_hex"]),
        id: bytes(&v["identifier_witness_hex"]),
        blind: bytes(&v["blind_hex"]),
        amount: v["amount"].as_u64().unwrap(),
        switch: u8::from(v["switch_type"] == "Regular"),
    }
}

#[test]
fn distinct_wallets_match_public_manifest() {
    let read = |name: &str| -> Vec<Value> {
        let file = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../vectors")
            .join(name);
        serde_json::from_slice(&std::fs::read(file).expect("missing wallet fixture")).unwrap()
    };
    let cases = read("wallets.json");
    let public = read("wallets-public.json");
    assert!(cases.len() >= 10);
    assert_eq!(cases.len(), public.len());
    let mut keys = std::collections::BTreeSet::new();
    let mut commitments = std::collections::BTreeSet::new();
    for (private, statement) in cases.iter().zip(public) {
        let w = witness(private);
        assert!(keys.insert(w.root));
        assert_eq!(statement.as_object().unwrap().len(), 3);
        let out = evaluate(&w).unwrap();
        assert!(commitments.insert(out.commitment));
        assert_eq!(out.commitment, bytes::<33>(&statement["commitment_hex"]));
        assert_eq!(out.anchor, bytes::<64>(&statement["anchor_p_hex"]));
        assert_ne!(bytes::<32>(&statement["context_hex"]), [0; 32]);
    }
}

#[test]
fn six_epic_cases() {
    let cases = cases();
    assert_eq!(cases.len(), 6);
    for v in cases {
        let out = evaluate(&witness(&v)).unwrap();
        assert_eq!(out.commitment, bytes::<33>(&v["commitment_hex"]));
        assert_eq!(out.anchor, bytes::<64>(&v["anchor_p_hex"]));
    }
}

#[test]
fn reject_bad_inputs() {
    let w = witness(&cases()[0]);
    let mut id = w.id;
    id[0] = 5;
    for other in [
        Witness { id, ..w },
        Witness { root: [0; 32], ..w },
        Witness { switch: 2, ..w },
        Witness {
            blind: [0; 32],
            ..w
        },
        Witness {
            amount: w.amount ^ 1,
            ..w
        },
    ] {
        assert!(evaluate(&other).is_none());
    }
}

#[test]
fn all_depths_and_unused_fields() {
    let paths: Vec<Value> =
        serde_json::from_str(include_str!("../../../vectors/paths.json")).unwrap();
    let mut w = witness(&cases()[1]);
    for p in paths {
        w.id = bytes(&p["identifier"]);
        w.blind = bytes(&p["prefix_secrets"][w.id[0] as usize]);
        let out = evaluate(&w).unwrap();
        assert_eq!(out.anchor, bytes::<64>(&p["anchor"]));
        if w.id[0] < 4 {
            w.id[16] ^= 1;
            let changed = evaluate(&w).unwrap();
            assert_ne!(changed.anchor, out.anchor);
            assert_eq!(changed.commitment, out.commitment);
        }
    }
}
