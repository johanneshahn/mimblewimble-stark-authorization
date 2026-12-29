# mimblewimble-stark-authorization

> Research and proof of feasibility for DLP-independent output authorization in Mimblewimble using recursive STARK proofs, with Epic Cash as the reference implementation.

## The idea

Mimblewimble (as used by Epic Cash and Grin) hides amounts and recipients. To stop anyone spending someone else's protected output, every node must be able to check: *whoever wants to spend this protected output possesses the secret wallet key behind its public part.* Today that check rests on a single assumption — that recovering the private key `k` from the public value `H = kG` (the elliptic-curve discrete-log problem, "EC DLP") is infeasible. If that assumption fails, say on a large quantum computer, the whole scheme falls: an attacker recovers keys and forges protected spends.

This prototype removes that dependency from the **spend critical path**. Instead of proving knowledge of an EC secret at spend time, the wallet derives an authorization secret offline from the wallet root and binds it to the output commitment `C` and public key `P` under SHA-512/HMAC. At spend time the prover presents only a hash-consistent proof that it knows that secret — no elliptic-curve scalar multiplication, no BIP32-style derivation, no blinding-factor dependency. The soundness of the authorization path is therefore **hash-only**: it does not rely on EC DLP hardness. Curve arithmetic still happens, but only in an offline **credential** produced once per protected output that never sits on the spend path (and in a fused v1 baseline kept for A/B comparison).

This is a **research prototype / proof of feasibility** — not a production system, and not an inflation-detection or inflation-prevention mechanism. See [Honest limitations](#honest-limitations) and [`THREAT_MODEL.md`](THREAT_MODEL.md).

## How it works

The proof system is built on [RISC Zero](https://www.risczero.com/) (STARKs over RISC-V guests) and composes recursively:

- **`auth_credential`** (offline, once per protected output): proves knowledge of the wallet derivation secret and derives `auth_secret = HMAC-SHA512(root_secret, AUTH_DOMAIN ‖ C ‖ P)`, publishing `h_auth = SHA512(auth_secret)` in its journal. This is the only place curve derivation happens on the split path.
- **`auth_input_v2`** (spend leaf): proves `SHA512(presented) == h_auth` from the credential journal, plus the transaction effect. No EC, no derivation.
- **`authorized_tx_v2`** (transaction): folds one leaf claim per protected input and pins the leaf and credential guest image IDs, so a rogue credential guest cannot forge a claim.
- **`cutthrough_v3`** (block root): performs Mimblewimble cut-through over the transaction effects and binds the receipt to the authenticated anchor-set digest, so direct block import needs no mempool history.

All decision functions, journal builders, and digests live in one shared **`logic`** crate that both the guests and the host call identically, so guest and validator cannot drift. The host verifies a composite STARK, recursively compresses it, and serializes the receipt; a receiver accepts only `InnerReceipt::Succinct`, checks the exact journal, and verifies against an **image-ID allowlist** computed from its own local guest program and kernel. An unapproved credential image is rejected even if every STARK verifies.

## Measured results

One machine (Apple M4 Pro, CPU-only), one locked release toolchain, identical fixtures. Full methodology and raw samples: [`research/stark/credential-split-benchmark.md`](research/stark/credential-split-benchmark.md).

| Stage | Split chain | Fused v1 baseline | Ratio |
|---|---:|---:|---:|
| Spend-leaf proving | 22.4 s | 117.8 s | **5.25×** |
| End-to-end critical path | 129.8 s | 320.8 s | **2.47×** |
| Root receipt (serialized) | 223,674 B | 223,610 B | — |
| Root verification (stored wire) | ~62 ms | ~46 ms | — |
| Credential proving (offline, once per output) | ~129–137 s, peak RSS ~9.9 GiB | n/a | n/a |

The leaf delta is the EC delta: moving `evaluate` (secp256k1 derivation) off the spend path. Transaction and root stages are hash-based and unchanged. The end-to-end ratio is lower than the leaf ratio (Amdahl): the unchanged transaction + root stages do not shrink.

## Honest limitations

- **Research prototype only.** Not production security, not consensus-ready, not audited.
- **Not inflation detection or prevention.** This work makes protected-output authorization independent of EC DLP. It does not detect or prevent monetary inflation and makes no supply-integrity claim.
- **Not general post-quantum security.** Only the spend critical path is made DLP-independent. Curve derivation still occurs in the offline credential (and in the fused baseline); the credential itself is not post-quantum.
- **Residual assumptions:** RISC Zero STARK soundness, SHA-512/HMAC collision resistance, and integrity of the validator's image-ID allowlist. EC `evaluate` remains in the credential guest and the fused leaf.
- **Single-machine numbers.** All timings and sizes are one-machine measurements on synthetic fixtures, not consensus or production claims. Proof bytes are not wire-deterministic across runs; the verifiable commitments are the journals and the image IDs.
- **Privacy leakage.** The root receipt and journal are public and reveal the protected-spend graph of the block.

Full limit and production-gate discussion: [`research/stark/README.md`](research/stark/README.md) (§ "Limits, privacy, and production gates").

## Build and reproduce

Requirements: Rust 1.99.1 and Python 3 with Xcode Metal tools (host proving uses Metal kernels). Dependencies are pinned by the committed `Cargo.lock` files; the Cargo commands below use `--locked`. From `research/stark/`:

```sh
# Logic crate (pure decision functions) — plain cargo is correct here
cargo test --locked --release --manifest-path logic/Cargo.toml

# Build guest images, then run/check the chain
sh build_guest.sh --locked
python3 metal_build.py run --release --locked -- execute

# Clean rebuild of the whole split chain (guests -> credentials -> leaves -> txs -> root -> verify -> validate)
sh reprove_split.sh
```

The host crate must be driven through `metal_build.py` (it patches a checksum-pinned `risc0-sys` to type ambiguous Metal zero literals); never plain-cargo the host crate. Guest rebuilds are content-deterministic; proving is not wire-deterministic.

Fixture conformance (pure Python, no prover): from the repository root, `python3 -m unittest discover -s research/vectors -p 'test_*.py'`.

## Repository layout

- `research/stark/` — the STARK experiment: `logic/` (shared decision crate), `guest/` (RISC-V guests), `host/` (prover/validator), `metal_build.py` + `build_guest.sh` + `reprove_split.sh` (reproducibility), `README.md` (technical record), `SUMMARY.md` (German executive summary), `credential-split-benchmark.md` (measurements).
- `research/vectors/` — pinned test fixtures (synthetic seeds, public by design), `EPIC_DERIVATION_RELATION.md` (the Epic reference predicate the logic crate implements), `mwid_*.rs` (original examples depending on pinned Epic crates).
- `THREAT_MODEL.md` — adversary model and what is / is not proven.
- `SOURCES.md` — exact upstream commits and dependency pins.

## License

MIT — see [`LICENSE`](LICENSE). Third-party components are fetched via Cargo under permissive licenses; nothing is vendored. See the third-party-components note in [`SOURCES.md`](SOURCES.md).
