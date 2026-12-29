# mimblewimble-stark-authorization

> Research and proof of feasibility for DLP-independent output authorization in Mimblewimble using recursive STARK proofs, with Epic Cash as the reference implementation.

## The idea

Can a validator check authorization for a protected output even if elliptic-curve discrete logarithms (EC DLP) become easy? This prototype adds a **public authorization anchor** `P` to the record for an output commitment `C`. `P` is a domain-separated SHA-512 digest of wallet derivation data, not an elliptic-curve public key. The prototype assumes an authenticated association between `C` and `P`; it does not change deployed Epic Cash consensus.

The wallet proves the Epic derivation once per output, then reuses that credential when authorizing a transaction. The offline guest computes curve points to check the commitment. The additional authorization check relies on secret wallet material bound to `P`, rather than the difficulty of recovering a scalar from a point. The split spend guests perform no wallet curve derivation. They verify the credential recursively and bind knowledge of an output-specific secret to a transaction effect.

This is a **research prototype / proof of feasibility** — not a production system, and not an inflation-detection or inflation-prevention mechanism. See [Honest limitations](#honest-limitations) and [`THREAT_MODEL.md`](THREAT_MODEL.md).

## How it works

The proof system is built on [RISC Zero](https://www.risczero.com/) (STARKs over RISC-V guests) and composes recursively:

- **`auth_credential`** (offline, once per protected output): proves knowledge of the wallet derivation secret and derives `auth_secret = HMAC-SHA512(root_secret, AUTH_DOMAIN ‖ C ‖ P)`, publishing `h_auth = SHA512(auth_secret)` in its journal. This is the only place curve derivation happens on the split path.
- **`auth_input_v2`** (spend leaf): proves `SHA512(presented) == h_auth` from the credential journal, plus the transaction effect. No EC, no derivation.
- **`authorized_tx_v2`** (transaction): folds one leaf claim per protected input and pins the leaf and credential guest image IDs, so a rogue credential guest cannot forge a claim.
- **`cutthrough_v3`** (block root): performs Mimblewimble cut-through over the transaction effects and binds the receipt to the authenticated anchor-set digest, so direct block import needs no mempool history.

The guests and validator share decision and journal code in `logic`. The validator accepts only a succinct root receipt. It reconstructs the expected journal using locally approved leaf, transaction and credential image IDs, checks exact equality, then verifies the receipt under the approved root image. A valid proof for a different program is not sufficient.

## Measured results

One Apple M4 Pro, CPU proving, fixed release build and synthetic fixtures. Proving medians cover five paired trials. The critical path sums two leaves, two transaction proofs and one root, excluding credential issuance. [Methodology and raw samples](research/stark/credential-split-benchmark.md).

| Stage | Split chain | Fused v1 baseline | Ratio |
|---|---:|---:|---:|
| Spend-leaf proving | 22.4 s | 117.8 s | **5.25×** |
| End-to-end critical path | 129.8 s | 320.8 s | **2.47×** |
| Root receipt (serialized) | 223,674 B | 223,610 B | — |
| Root verification (stored wire) | ~62 ms | ~46 ms | — |
| Credential proving (offline, once per output) | ~129–137 s, peak RSS ~9.9 GiB | n/a | n/a |

The largest measured change was in leaf proving, consistent with moving `evaluate` offline. Transaction and root proving times were similar across variants. The memory figure comes from a separate credential-only run.

## Honest limitations

- **Research prototype only.** Not production security, not consensus-ready, not audited.
- **Not inflation detection or prevention.** This work makes protected-output authorization independent of EC DLP. It does not detect or prevent monetary inflation and makes no supply-integrity claim.
- **No formal post-quantum guarantee.** Executing curve arithmetic in the credential guest does not itself require DLP hardness. DLP independence is a design goal for this authorization relation, not a proof of quantum security for the credential, proof system or protocol.
- **Assumptions:** secret wallet material, SHA-512 preimage and second-preimage resistance, HMAC-SHA512 pseudorandomness, binding SHA-256 digests, recursive STARK knowledge soundness, authenticated anchors and trusted guest image IDs. See the [threat model](THREAT_MODEL.md).
- **Single-machine numbers.** All timings and sizes are one-machine measurements on synthetic fixtures, not consensus or production claims. Proof bytes are not wire-deterministic across runs; the verifiable commitments are the journals and the image IDs.
- **Privacy.** The root journal commits to the aggregate and anchor set by digest. The validator separately receives both transaction effects, so it can match an output of the first to an input of the second, even when cut-through removes it from the aggregate. The root receipt alone does not list those links.

Full limit and production-gate discussion: [`research/stark/README.md`](research/stark/README.md) (§ "Limits, privacy, and production gates").

## Build and reproduce

Tested on macOS with Rust 1.99.1 and Python 3. Guest builds use Rust nightly with `rust-src` for `-Z build-std`. Xcode Metal tools are required to build host dependencies. With the tested RISC Zero 3.2.0 stack, [both segment and recursive proving ran on the CPU](research/stark/metal-investigation.md). `--locked` enforces the committed dependency locks, not a compiler version. From `research/stark/`:

```sh
# Logic crate (pure decision functions) — plain cargo is correct here
cargo test --locked --release --manifest-path logic/Cargo.toml

# Build guest images, then run the execution check
sh build_guest.sh --locked
python3 metal_build.py run --release --locked -- execute

# Clean rebuild of the whole split chain (guests -> credentials -> leaves -> txs -> root -> verify -> validate)
sh reprove_split.sh
```

The host crate must be driven through `metal_build.py` (it patches a checksum-pinned `risc0-sys` to type ambiguous Metal zero literals); never plain-cargo the host crate. Guest rebuilds are content-deterministic; proving is not wire-deterministic.

Fixture conformance (pure Python, no prover): from the repository root, `python3 -m unittest discover -s research/vectors -p 'test_*.py'`.

## Repository layout

- `research/stark/` — the STARK experiment: `logic/` (shared decision crate), `guest/` (RISC-V guests), `host/` (prover/validator), `metal_build.py` + `build_guest.sh` + `reprove_split.sh` (reproducibility), `README.md` (technical record), `SUMMARY.md` (German executive summary), `credential-split-benchmark.md` (measurements).
- `research/vectors/` — synthetic fixtures and `mwid_*.rs` examples. The [Epic derivation predicate](research/EPIC_DERIVATION_RELATION.md) describes the reference relation.
- `THREAT_MODEL.md` — adversary model and what is / is not proven.
- `SOURCES.md` — exact upstream commits and dependency pins.

## License

MIT — see [`LICENSE`](LICENSE). Third-party components are fetched via Cargo under permissive licenses; nothing is vendored. See the third-party-components note in [`SOURCES.md`](SOURCES.md).
