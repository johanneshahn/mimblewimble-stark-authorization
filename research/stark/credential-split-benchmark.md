# Credential-split benchmark — split chain vs fused v1 chain

Research measurement, not a production claim. It compares the corrected
Option B credential-split chain (credential receipts published offline per
protected output, spend path re-derives only `h_auth = SHA512(auth_secret)`)
against the fused v1 chain (wallet derivation inlined in every spend leaf),
on one machine, one locked release toolchain, identical fixtures. Root
dominance and speedup are treated as hypotheses, not conclusions.

Harness: `host/src/cutthrough/benchmark_v2.rs`, subcommand
`split-benchmark`. Every fresh receipt is checked against the same
independent expectations the artifact prove paths use before writing
artifacts, so no timed receipt could be rejected downstream. Artifacts are
never written by the benchmark; sizes come from the stored artifact files.

## Methodology

- Machine: Apple M4 Pro, CPU-only, macOS; identical locked release
  toolchain for both variants (`python3 metal_build.py`, risc0-zkvm 3.2.0,
  circuits 4.2.0, zkp 3.0.6).
- Proving: fresh succinct proving (`ProverOpts::succinct()`), strictly
  sequential, wall time via `Instant`. One warmup chain per variant
  (discarded), then five paired trials with alternating order — split-first
  on even trials, fused-first on odd — so thermal and memory pressure
  spread across both variants.
- B5 (critical path) per trial: two leaf proves, two transaction proves,
  one root prove, each stage chained from the previous stage's fresh
  receipts. B1 credential proving and verification are excluded from B5
  and reported separately: credentials are offline, produced once per
  protected output, and never sit on the spend path.
- B4 verification: timed `Session` check of the stored root wire (split and
  fused), including decoding and receipt verification.
- B6 sizes: stored artifact files. For receipts, serialized bytes, on-disk
  bytes, and the root-only validator payload are one number — the split
  root artifact is asserted byte-identical to `codec().serialize` of its
  receipt, which is exactly the `validate_candidate` input.
- Peak RSS: the whole run executes under `/usr/bin/time -l`, so one number
  covers the entire process including all proving chains.

## EC-free spend path — inspection

The split chain's claim: all secp256k1 work happens at credential time.
Inspection of the three spend-path guests and the logic functions they
call:

```sh
cd research/stark
grep -rn "k256\|secp\|ProjectivePoint\|AffinePoint\|GENERATOR\|EncodedPoint" \
  guest/src/bin/auth_input_v2.rs \
  guest/src/bin/authorized_tx_v2.rs \
  guest/src/bin/cutthrough_v3.rs
# no matches (exit 1)
grep -n "evaluate(" logic/src/lib.rs
# 63:pub fn evaluate(w: &Witness) -> Option<Output> {
# 160:    let out = evaluate(w).ok_or(AuthorizeError::Derivation)?;   // authorize_input (fused v1 leaf)
# 568:    let out = evaluate(w).ok_or(CredError::Derivation)?;        // authorize_credential (split credential guest)
```

`evaluate` (logic/src/lib.rs:63–151) is the only curve-arithmetic code in
the crate; it is called from exactly two places — the fused v1 leaf decision
and the split credential guest. The split spend-path decision functions
(`authorize_input_v2`, `authorize_tx_v2`, `cutthrough_v3`), their journal
builders, `claims_digest_v2`, `check_tx_claim_v2`, `anchor_set_digest`,
`derive_auth_secret` and `auth_hash` contain no k256 symbols; the "group
order" mentions in `effect.rs` are comments over byte-level modular
arithmetic. The k256 dependency itself is declared only in
`logic/Cargo.toml:8`. The fused chain still uses `evaluate` at every leaf,
which is the property the split chain removes.

## Results

Recorded run: `sh build_guest.sh --locked`, then
`/usr/bin/time -l host/target/release/epic-stark-host split-benchmark`
from `research/stark`, 2026-12-29, Apple M4 Pro. Total wall time 2,980.52 s
(49.7 min); user 37,953.99 s, sys 108.70 s; 374,410,611,407,344 instructions
retired; 133,209,409,238,241 cycles elapsed.

### Summary table

| Stage | Split (median/min/max) | Fused (median/min/max) | Ratio |
|---|---|---|---:|
| B1 credential proving (offline) | 128.8 s / 137.4 s (alice, bob) | n/a | n/a |
| B2 spend-leaf prove | 22.4 s / 22.3 s / 22.6 s | 117.8 s / 117.4 s / 119.8 s | 5.25x |
| B3 tx prove | 22.4 s / 22.3 s / 22.5 s | 22.5 s / 22.4 s / 22.7 s | 1.00x |
| B4 root prove | 40.2 s / 40.0 s / 40.6 s | 40.2 s / 40.0 s / 40.3 s | 1.00x |
| B4 root verify (stored wire) | 61.8 ms | 46.3 ms | n/a |
| B5 end-to-end chain | 129.8 s / 129.5 s / 130.6 s | 320.8 s / 320.4 s / 323.2 s | 2.47x |

B2/B3 samples pool the two claims per trial (10 leaf, 10 tx samples); B4/B5
pool the five roots and five end-to-end chains. Fused stored-artifact
verifies from the same run: leaves 13.9 ms / 9.9 ms, txs 27.8 ms / 26.3 ms.

### Raw samples (five paired trials, alternating order)

| Trial | Split leaves | Fused leaves | Split txs | Fused txs | Split root | Fused root |
|---|---|---|---|---|---:|---:|
| 0 (split first) | 22.4, 22.4 | 117.7, 117.7 | 22.4, 22.4 | 22.4, 22.4 | 40.0 | 40.2 |
| 1 (fused first) | 22.6, 22.5 | 117.4, 118.1 | 22.5, 22.5 | 22.4, 22.6 | 40.4 | 40.3 |
| 2 (split first) | 22.5, 22.6 | 118.0, 119.8 | 22.5, 22.4 | 22.6, 22.7 | 40.6 | 40.0 |
| 3 (fused first) | 22.4, 22.4 | 117.8, 117.8 | 22.4, 22.3 | 22.6, 22.4 | 40.2 | 40.1 |
| 4 (split first) | 22.3, 22.4 | 118.1, 117.7 | 22.5, 22.3 | 22.5, 22.4 | 40.2 | 40.2 |

All values seconds. Warmup chains (one per variant, discarded) preceded the
trials; the alternating order showed no order effect in these samples.

### B6 wire sizes (stored artifacts)

| Artifact | Split bytes | Fused bytes |
|---|---:|---:|
| Credential | 223,674 | — |
| Leaf | 223,674 | 223,610 |
| Transaction | 223,602 | 223,538 |
| Root | 223,674 | 223,610 |

The measured split leaf, transaction and root receipts are each 64 B larger
than their fused counterparts. Their journals add a 32-byte credential image
ID; only the credential journal contains `h_auth`. The split root artifact is asserted byte-identical to the
serialized receipt, which is exactly the `validate_candidate` input, so
serialized bytes, disk bytes, and the root-only validator payload are one
number per artifact.

### Peak memory

The whole benchmark process peaked at **12,323,028,992 bytes (~11.5 GiB)**
(`maximum resident set size` under `/usr/bin/time -l`), covering B1
credential proving, twelve fresh chains (two warmups plus ten trials), and
all verification in one process. Attribution run: `split-credentials` in
isolation peaked at **10,648,158,208 bytes (~9.9 GiB)** (proving 119.4 s /
118.8 s in that run), so credential proving — full EC derivation — is the
single largest memory consumer, above the fused root prover's documented
~5.0 GiB. The residual ~1.6 GiB is plausibly allocator retention across
consecutive proves in one process; per-stage attribution would need
separate processes. Verification stayed in the tens of milliseconds in both
chains: the prover/verifier asymmetry is unchanged by the split.

### Observations

- **Leaf timing difference.** 117.8 − 22.4 ≈ 95.4 s per fused leaf,
  consistent with moving `evaluate` (secp256k1 derivation) off the spend
  path; the split leaf proves only the `h_auth` check plus the tx effect.
- **Tx and root are untouched**, as designed: both chains' tx effect checks
  and root cut-through are hash-based. Root proving (~40 s) is now the
  single longest split-chain stage, while in the fused chain the leaf pair
  (235.6 s) dominates it.
- **Amdahl dilution.** The end-to-end ratio (2.47x) is far below the leaf
  ratio (5.25x) because the unchanged tx + root stages (~85 s) do not
  shrink. The split removes the derivation cost, not the aggregation cost.
- **B1 is real but offline.** ~129–137 s and ~9.9 GiB, once per protected
  output, never on the spend path. The entire split online critical path
  (129.8 s) is on the order of one credential proof.
- **Proof bytes are not deterministic across runs.** Every re-proved
  artifact — credentials, leaves, txs, root, in both the isolated
  credential run and the full reprove script — differs at the wire level
  from its predecessor, while every stage verifies against the same
  independent expectations and the same guest image IDs, and serialized
  sizes are stable (223,674 / 223,602 B). The verifiable commitments are
  the journals and the image IDs; the committed fixtures
  (`../vectors/*.json`) pin those, not proof bytes. Verification does not
  depend on wire determinism.

### Limits

One machine, CPU-only local prover, synthetic two-claim fixture
(`../vectors/cutthrough-v1.json`), five paired trials. These numbers bound
what the credential split changes on this harness; they are not a consensus
or production claim, and the fused chain remains the protocol-identical
baseline for the A/B comparison.
