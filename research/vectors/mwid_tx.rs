//! Isolated Epic core example: generate or validate synthetic transaction bytes.
use epic_core::{core::{KernelFeatures, Transaction, transaction::Weighting}, libtx::{build, proof::ProofBuilder}, ser::{self, ProtocolVersion}};
use keychain::{ExtKeychain, Keychain};
use std::io::Read;

fn hex(bytes:&[u8])->String { bytes.iter().map(|b| format!("{b:02x}")).collect() }

fn main() {
    let version=ProtocolVersion(2);
    if std::env::args().nth(1).as_deref()==Some("check") {
        let mut bytes=Vec::new();
        std::io::stdin().take(1_048_577).read_to_end(&mut bytes).unwrap();
        assert!(bytes.len()<=1_048_576);
        let mut source=&bytes[..];
        let tx:Transaction=ser::deserialize(&mut source,version).unwrap();
        assert!(source.is_empty());
        assert_eq!(ser::ser_vec(&tx,version).unwrap(),bytes);
        tx.validate(Weighting::AsTransaction).unwrap();
        assert_eq!(tx.inputs().len(),1);
        println!("{}",hex(&tx.inputs()[0].commit.0));
        return;
    }
    let kc=ExtKeychain::from_seed(&[0x42;32],false).unwrap();
    let builder=ProofBuilder::new(&kc);
    for target in [11,12] {
        let tx=build::transaction(KernelFeatures::Plain{fee:2},vec![
            build::input(123456789,ExtKeychain::derive_key_id(2,0x80000000,7,0,0)),
            build::output(123456787,ExtKeychain::derive_key_id(1,target,0,0,0)),
        ],&kc,&builder).unwrap();
        tx.validate(Weighting::AsTransaction).unwrap();
        println!("{}",hex(&ser::ser_vec(&tx,version).unwrap()));
    }
}
