# Source Ledger

Sources are references, not axioms. Exact commits are recorded for code before making implementation-specific claims; a project URL alone does not establish that an implementation matches a specification.

## Grin protocol and implementation

- Grin core commit reviewed: [`f3cb6f8025a9d2d7523f2974adb5d1ee49a23380`](https://github.com/mimblewimble/grin/tree/f3cb6f8025a9d2d7523f2974adb5d1ee49a23380) (API head resolved 2026-12-26). Relevant files: `core/src/core/transaction.rs`, `core/src/core/committed.rs`, `core/src/core/block.rs`, `core/src/consensus.rs`, `chain/src/txhashset/txhashset.rs`, `chain/src/txhashset/utxo_view.rs`, `keychain/src/keychain.rs`.
- Grin protocol documentation: <https://docs.grin.mw/wiki/introduction/mimblewimble/mimblewimble/> — consulted 2026-12-26. It describes the public transaction components and says the compact chain state includes mined issuance, UTXOs, and kernels.
- Grin technical introduction: [`doc/intro.md`](https://github.com/mimblewimble/grin/blob/f3cb6f8025a9d2d7523f2974adb5d1ee49a23380/doc/intro.md).
- Grin pruning/cut-through: [`doc/pruning.md`](https://github.com/mimblewimble/grin/blob/f3cb6f8025a9d2d7523f2974adb5d1ee49a23380/doc/pruning.md).
- Grin switch commitments: [`doc/switch_commitment.md`](https://github.com/mimblewimble/grin/blob/f3cb6f8025a9d2d7523f2974adb5d1ee49a23380/doc/switch_commitment.md).
- These documents are protocol references, not proof that all implementations are identical.

## Epic Cash

- Epic core: [`EpicCash/epic` commit `9eebde56ec2a8dfa3a5ab0ccfb474a543ae85344`](https://github.com/EpicCash/epic/tree/9eebde56ec2a8dfa3a5ab0ccfb474a543ae85344), API `master` head resolved 2026-12-26. Relevant files reviewed: `core/src/core/transaction.rs`, `core/src/core/committed.rs`, `core/src/core/block.rs`, `chain/src/txhashset/txhashset.rs`, `keychain/src/keychain.rs`, `keychain/src/types.rs`, and `keychain/src/extkey_bip32.rs`.
- Epic wallet: [`EpicCash/epic-wallet` commit `b3c4095d0a694c0130a7223701bf3ec805935533`](https://github.com/EpicCash/epic-wallet/tree/b3c4095d0a694c0130a7223701bf3ec805935533), API `master` head resolved 2026-12-26. `libwallet/src/slate.rs` reviewed for interactive Slate contents and finalization.
- Epic's actual proof dependency: the pinned core `Cargo.lock` selects `grin_secp256k1zkp` 0.8.1 from [`EpicCash/rust-secp256k1-zkp` commit `1131a20920576413cd949e012a160561080324c1`](https://github.com/EpicCash/rust-secp256k1-zkp/tree/1131a20920576413cd949e012a160561080324c1). The Rust binding's `.gitmodules` pins its C submodule to [`EpicCash/secp256k1-zkp` commit `69adeea7667cfe99bbeb381a683ecf20bc448108`](https://github.com/EpicCash/secp256k1-zkp/tree/69adeea7667cfe99bbeb381a683ecf20bc448108).
- Epic key derivation/commit references: pinned `keychain/src/keychain.rs` (`ExtKeychain::derive_key`, `ExtKeychain::commit`), `keychain/src/types.rs` (`Identifier`, `ExtKeychainPath`, `SwitchCommitmentType`), and `keychain/src/extkey_bip32.rs` (`ExtendedPrivKey::ckd_priv`). `blind_switch` is in the pinned secp C `src/modules/commitment/main_impl.h`; Pedersen wrapper calls are in pinned `rust-secp256k1-zkp/src/pedersen.rs`.
- Rangeproof-specific pinned files: Epic core [`core/src/libtx/proof.rs`](https://github.com/EpicCash/epic/blob/9eebde56ec2a8dfa3a5ab0ccfb474a543ae85344/core/src/libtx/proof.rs), [`core/src/libtx/build.rs`](https://github.com/EpicCash/epic/blob/9eebde56ec2a8dfa3a5ab0ccfb474a543ae85344/core/src/libtx/build.rs), [`core/src/libtx/reward.rs`](https://github.com/EpicCash/epic/blob/9eebde56ec2a8dfa3a5ab0ccfb474a543ae85344/core/src/libtx/reward.rs), and [`core/src/core/transaction.rs`](https://github.com/EpicCash/epic/blob/9eebde56ec2a8dfa3a5ab0ccfb474a543ae85344/core/src/core/transaction.rs); Rust wrapper [`src/pedersen.rs`](https://github.com/EpicCash/rust-secp256k1-zkp/blob/1131a20920576413cd949e012a160561080324c1/src/pedersen.rs); C implementation [`src/modules/bulletproofs/rangeproof_impl.h`](https://github.com/EpicCash/secp256k1-zkp/blob/69adeea7667cfe99bbeb381a683ecf20bc448108/src/modules/bulletproofs/rangeproof_impl.h), [`src/modules/bulletproofs/main_impl.h`](https://github.com/EpicCash/secp256k1-zkp/blob/69adeea7667cfe99bbeb381a683ecf20bc448108/src/modules/bulletproofs/main_impl.h), and [`include/secp256k1_bulletproofs.h`](https://github.com/EpicCash/secp256k1-zkp/blob/69adeea7667cfe99bbeb381a683ecf20bc448108/include/secp256k1_bulletproofs.h).
- Repository identification cross-checked against the EpicCash GitHub organization page, which lists `epic` (node) and `epic-wallet` (CLI wallet) as public repositories. These pins are snapshots, not a claim that every deployed node uses them.

## Research references

- Formal Analysis of Mimblewimble: <https://www.mdpi.com/1424-8220/21/17/5951>.
- Non-interactive Mimblewimble Transactions, Revisited: <https://eprint.iacr.org/2022/265>.
- Bulletproofs: Short Proofs for Confidential Transactions and More: <https://eprint.iacr.org/2017/1066> — background reference only; no claim that its DLP-based security guarantees hold under the adversary model considered here.
- Blockstream Research Calla: <https://github.com/BlockstreamResearch/calla> — pin revision before relying on code.

## RISC Zero stack (proof system)

The [Metal investigation](research/stark/metal-investigation.md) distinguishes the macOS dependency build requirement from CPU execution of segment and recursive proving on the tested stack.

The proof system is built on RISC Zero. Pins are recorded in `research/stark/{host,guest}/Cargo.lock` and `research/stark/guest/Cargo.toml` `[patch.crates-io]`:

- `risc0-zkvm` =3.2.0, `risc0-zkp` =3.0.6, `risc0-binfmt` =3.0.6, `risc0-zkos-v1compat` =2.2.3, `risc0-zkvm-platform` =2.2.3.
- `risc0-circuit-keccak`, `risc0-circuit-recursion`, `risc0-circuit-rv32im` =4.2.0 (guest lock); `risc0-core` =3.0.2, `risc0-groth16` =3.0.7 (transitive). The Groth16 crates are pulled in by the SDK but are not the accepted proof type; this work uses STARK receipts only.
- `risc0-sys` 1.5.1: `metal_build.py` fetches the crate archive from crates.io and verifies SHA-256 `5adc13370a09ba9432afcbe69719975eb52029bf2e4b45242b7a7fceffd1f0f4` before patching a copy under gitignored `host/target/` to type ambiguous Metal zero literals. Nothing is vendored in-tree.
- Guest `[patch.crates-io]` pins RISC Zero's forks of RustCrypto `crypto-bigint` (rev `3ab63a6f1048833f7047d5a50532e4a4cc789384`) and `k256` from the elliptic-curves repo (rev `7d4a8d6477e258ce4169ee4669cf92aee0582c39`), resolved from `guest/Cargo.lock` at build time.
- RISC Zero crates are licensed Apache-2.0.

## Third-party components

No third-party source is vendored in this repository. Dependencies are fetched via Cargo (and, for `risc0-sys`, via the checksum-pinned archive above) under permissive licenses (RISC Zero crates Apache-2.0; RustCrypto crates Apache-2.0 OR MIT). The `research/vectors/mwid_*.rs` files are original examples written for this project that depend on the pinned Epic crates above; they are not copies of Epic source. Epic, Grin, and secp256k1-zkp appear only as the commit pins listed in this ledger.
