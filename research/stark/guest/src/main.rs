#![no_main]

use epic_stark_logic::{evaluate, Witness, JOURNAL};
use risc0_zkvm::guest::env;
risc0_zkvm::guest::entry!(main);

fn main() {
    let mut input = [0u8; 186];
    env::read_slice(&mut input);
    let w = Witness {
        root: input[0..32].try_into().unwrap(),
        chain: input[32..64].try_into().unwrap(),
        id: input[64..81].try_into().unwrap(),
        blind: input[81..113].try_into().unwrap(),
        amount: u64::from_be_bytes(input[113..121].try_into().unwrap()),
        switch: input[121],
    };
    let result = evaluate(&w).expect("invalid witness");
    env::commit_slice(JOURNAL);
    env::commit_slice(&input[122..154]);
    env::commit_slice(&result.commitment);
    env::commit_slice(&result.anchor);
    env::commit_slice(&input[154..186]);
}
