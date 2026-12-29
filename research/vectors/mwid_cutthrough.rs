//! Synthetic deterministic A -> B -> C transactions from pinned Epic Core.
use epic_core::{
    core::{transaction::{self, Weighting}, KernelFeatures, Transaction, TxKernel},
    libtx::{aggsig, build, proof::ProofBuilder},
    ser::{self, ProtocolVersion},
};
use keychain::{BlindingFactor, ExtKeychain, Identifier, Keychain};
use sha2::{Digest, Sha256, Sha512};
use util::secp::key::{PublicKey, SecretKey};

const DOMAIN: &[u8] = b"MWID:EPIC-CHALLENGE-RESPONSE:v1\0";
fn hex(bytes:&[u8])->String { bytes.iter().map(|b|format!("{b:02x}")).collect() }

fn anchor(kc:&ExtKeychain,id:&Identifier)->String {
    let mut h=Sha512::new(); h.update(DOMAIN); h.update(kc.master.secret_key.as_ref());
    h.update(&kc.master.chain_code[..]); h.update(id.to_bytes()); hex(&h.finalize())
}

fn finish<'a>(kc:&ExtKeychain,builder:&ProofBuilder<'a,ExtKeychain>,elems:Vec<Box<build::Append<ExtKeychain,ProofBuilder<'a,ExtKeychain>>>>,tag:u8)->Transaction {
    let (mut tx,sum)=build::partial_transaction(Transaction::empty(),elems,kc,builder).unwrap();
    let secp=kc.secp();
    let total=sum.secret_key(&secp).unwrap();
    let k1=SecretKey::from_slice(&secp,&[tag;32]).unwrap();
    let k2=secp.blind_sum(vec![total],vec![k1.clone()]).unwrap();
    let mut kernel=TxKernel::with_features(KernelFeatures::Plain{fee:2});
    kernel.excess=secp.commit(0,k1.clone()).unwrap();
    let pubkey=kernel.excess.to_pubkey(&secp).unwrap();
    let nonce=SecretKey::from_slice(&secp,&[tag+32;32]).unwrap();
    let nonce_pub=PublicKey::from_secret_key(&secp,&nonce).unwrap();
    kernel.excess_sig=aggsig::calculate_partial_sig(&secp,&k1,&nonce,&nonce_pub,Some(&pubkey),&kernel.msg_to_sign().unwrap()).unwrap();
    tx.offset=BlindingFactor::from_secret_key(k2);
    tx.replace_kernel(kernel)
}

fn tx_json(tx:&Transaction, version:ProtocolVersion, records:&std::collections::BTreeMap<String,serde_json::Value>, input_owner:&str,output_owner:&str)->serde_json::Value {
    tx.validate(Weighting::AsTransaction).unwrap();
    let bytes=ser::ser_vec(tx,version).unwrap();
    let decoded:Transaction=ser::deserialize(&mut &bytes[..],version).unwrap();
    let canonical=ser::ser_vec(&decoded,version).unwrap();
    serde_json::json!({
      "bytes_hex":hex(&bytes), "canonical_reserialization_hex":hex(&canonical),
      "sha256_hex":hex(&Sha256::digest(&bytes)), "epic_validated":true,
      "offset_hex":tx.offset.to_hex(),
      "inputs":[records[input_owner]["record"].clone()],
      "outputs":[{"owner":output_owner,"record":records[output_owner]["record"].clone(),
                  "bytes_hex":hex(&ser::ser_vec(&tx.outputs()[0],version).unwrap())}],
      "kernels_hex":tx.body.kernels.iter().map(|k|hex(&ser::ser_vec(k,version).unwrap())).collect::<Vec<_>>()
    })
}

fn main() {
    let version=ProtocolVersion(2);
    let kc=ExtKeychain::from_seed(&[0x42;32],false).unwrap();
    let builder=ProofBuilder::new(&kc);
    let ids=[
        ("alice",ExtKeychain::derive_key_id(2,0x80000000,7,0,0)),
        ("bob",ExtKeychain::derive_key_id(1,11,0,0,0)),
        ("charlie",ExtKeychain::derive_key_id(1,12,0,0,0)),
    ];
    let amounts=[123456789,123456787,123456785];
    let mut records=std::collections::BTreeMap::new();
    for ((name,id),amount) in ids.iter().zip(amounts) {
        let commitment=kc.commit(amount,id,&keychain::SwitchCommitmentType::Regular).unwrap();
        let features="00".to_string(); let c=hex(&commitment.0); let p=anchor(&kc,id);
        records.insert((*name).to_string(),serde_json::json!({
            "features_hex":features,"commitment_hex":c,"anchor_p_hex":p,
            "record":format!("00{c}{p}")
        }));
    }
    let t1=finish(&kc,&builder,vec![build::input(amounts[0],ids[0].1.clone()),build::output(amounts[1],ids[1].1.clone())],1);
    let t2=finish(&kc,&builder,vec![build::input(amounts[1],ids[1].1.clone()),build::output(amounts[2],ids[2].1.clone())],2);
    let aggregate=transaction::aggregate(vec![t1.clone(),t2.clone()]).unwrap();
    aggregate.validate(Weighting::AsTransaction).unwrap();
    let output=serde_json::json!({
      "format":"mwid-cutthrough-v1", "protocol_version":2,
      "source":{"epic_core_commit":"9eebde56ec2a8dfa3a5ab0ccfb474a543ae85344"},
      "protected_records":records,
      "t1":tx_json(&t1,version,&records,"alice","bob"),
      "t2":tx_json(&t2,version,&records,"bob","charlie"),
      "aggregate":tx_json(&aggregate,version,&records,"alice","charlie")
    });
    println!("{}",serde_json::to_string_pretty(&output).unwrap());
}
