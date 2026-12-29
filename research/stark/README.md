# Epic STARK experiment — 2026-12-28

RISC Zero 3.2.0, local proving, development mode disabled. The host verifies a composite STARK, recursively compresses it, then serializes the whole `Receipt` with bincode fixed integers. The receiver accepts only `InnerReceipt::Succinct`, checks the exact journal and verifies with an image ID computed from its local program and kernel. The transport uses no Groth16 wrapper. The SDK includes Groth16 dependencies; they are not the accepted proof type.

## Measured run

Apple M4 Pro, 48 GiB, release build, synthetic cases from `../vectors/epic-derivation-v1.json`. One run per case, two segments each. Guest image `fed6703801a62e640c006740f27ec58779fdaa46cd8579e7b8f63d45dc293f4c` (current build after the v2 anchor-set guest rebuild; the initial 2026-12-28 run with guest image `60ab2af8…` measured 93.517/92.965 s generation).

| Case | User cycles | Composite bytes | Recursive bytes | Generation | Verification |
|---|---:|---:|---:|---:|---:|
| Regular | 1,443,691 | 549,964 | 223,586 | 92.932 s | 9.589 ms |
| None | 1,452,985 | 549,964 | 223,586 | 91.145 s | 9.586 ms |

Generation includes composite verification and recursion, excludes final serialization. Verification includes deserialization, public journal comparison and SDK verification. Bytes include the journal but exclude network framing and the initial challenge. Peak resident memory for the combined process was 13,997,670,400 bytes (`/usr/bin/time -l` in a separate run), not a verifier-only figure. Size and verification meet the provisional targets; memory and generation time do not. The earlier MPCitH measurement was one insecure repetition, so the two sizes compare implementation costs only.

The initial stock curve build used 24 segments and the first proving attempt timed out after 20 minutes. The guest now pins RISC Zero's k256 and crypto-bigint accelerators in `guest/Cargo.toml`. The host-native reference tests use stock RustCrypto. The `logic` crate implements the [Epic reference predicate](../EPIC_DERIVATION_RELATION.md); both versions must match pinned Epic fixtures.

## Reproduction on the measured macOS setup

From `research/stark/`, with Rust 1.99.1, nightly `61893d563` with rust-src, Python with tarfile data filters and Xcode Metal tools:

```sh
cargo test --locked --release --manifest-path logic/Cargo.toml
sh build_guest.sh --locked
python3 metal_build.py run --release --locked -- execute
/usr/bin/time -l host/target/release/epic-stark-host succinct
```

The `execute` command compiles the host with the guest ELF embedded and checks the journal without proving. Rebuild both after guest edits. `metal_build.py` uses a checksum-pinned local copy of `risc0-sys` 1.5.1 under `host/target/` to type three ambiguous Metal zero literals as `Fp(0u)`. This build workaround requires separate review. The dependency also emits runtime `free` signature warnings with this compiler.

## Binding to finalized Epic transaction bytes

The pinned Epic core example [mwid_tx.rs](../vectors/mwid_tx.rs) generated two individually valid protocol-v2 transactions from the same synthetic input commitment, with equal amount and fee but different destination key IDs. Each canonical serialized transaction was 913 bytes. An independent `check` invocation parsed all bytes, required canonical reserialization, validated the transaction under `Weighting::AsTransaction`, required exactly one input and returned its commitment. Both input commitments matched the anchored Regular fixture.

The host context is `SHA256("MWID:EPIC:SPEND:v1\0" || chain_id[32] || protocol_version_be_u32 || length_be_u32 || finalized_tx_bytes)`. Every transaction byte and the chain ID changed this context in the exhaustive byte-mutation layout test. The existing guest commits the 32-byte context alongside chain, C and P. A real recursive STARK receipt for transaction A was 223,586 bytes and took 90.70 s including local proof generation and checks. It verified against A and was rejected against the independently computed context for transaction B. Truncated Epic bytes failed independent parsing/validation.

This establishes functional binding to the exact pre-aggregation transaction bytes under the context hash assumption. It does not establish a collision bound, consensus deployment or authorization after those bytes disappear. Nodes must validate the transaction bytes and derive expected input coverage outside the guest; multi-input spends need one covered anchor per protected input. Block aggregation and cut-through require a recursive proof that carries forward the validity and effects of these pre-aggregation transactions. Hashing the post-cut-through block instead would prove a different statement.

Reproduce after copying `mwid_tx.rs` into pinned Epic core's `core/examples/` and building it:

```sh
python3 metal_build.py run --release --locked -- tx-demo
```

## Hash-prefix tree experiment

The [test host](host/src/tree/prefix.rs) validates the entire canonical list, then partitions by the first bit of `SHA256("MWID:EPIC:BUCKET:v1\0" || C[33])`. It preserves commitment order within each group. Only the host partition changed; the existing batch and two-child root guests are reused. A receiver must apply the same rule to independently expected statements. This is a one-bit prefix tree, not a full sparse Merkle tree.

The ten sorted fixtures split into positions 1,4,6,7,9,10 and 2,3,5,8. All ten single removals preserved membership of every remaining input in the layout test. Position 3, which previously shifted both positional groups, was removed and restored with real receipts. The previous root failed the updated journal check at each transition. The cache retains only the latest receipt per branch.

| State | Reused branches | Branch work | Total incl. root and verification | Verification | Root bytes |
|---|---:|---:|---:|---:|---:|
| Initial 6+4 | 0 | 75.44 s | 94.36 s | 9.57 ms | 223,290 |
| Remove third, 6+3 | 1 | 24.29 s | 43.10 s | 9.71 ms | 223,290 |
| Restore third, 6+4 | 1 | 29.31 s | 48.19 s | 9.85 ms | 223,290 |

One sample per state, sequential branch generation, existing leaves loaded before timing. No paired timing of the same positional deletion was taken. Only the smaller bucket changed; updates to the larger bucket may cost more. Empty buckets are rejected in this probe. Skew, simultaneous changes, context invalidation and actual node integration remain open. These times are not a 60-second deadline guarantee.

After `batch-leaves 10`, run `python3 metal_build.py test --release --locked -- prefix::prefix_churn --ignored --nocapture`.

## Simulated mempool updates

The `churn` test in `host/src/tree.rs` removes the eighth sorted input, then restores it with its original receipt. Both updates reuse the first five-item branch and rebuild the right branch and root. One local run per update; existing leaf receipts were loaded before timing.

| Update | Right branch | Root | Verify | Total | Root bytes |
|---|---:|---:|---:|---:|---:|
| 10 → 9 | 29.48 s | 18.81 s | 9.63 ms | 48.30 s | 223,290 |
| 9 → 10 | 37.68 s | 18.73 s | 9.59 ms | 56.42 s | 223,290 |

The previous root failed the updated journal check each time. After exact restoration, the original cached root also verified in 9.54 ms. This assumes identical public contexts and does not establish current UTXO validity. A separate digest test removes the third input: shifting the sixth into the first group invalidates both branches. That case was not timed. Epic's 60 s target (`core/src/consensus.rs:45`) is an average, not a guaranteed window. These isolated updates do not measure continuous arrivals, network delay, cut-through or block production.

After `tree-build`, run `python3 metal_build.py test --release --locked -- tree::tests::churn --ignored --nocapture`.

## Two-stage tree: ten wallets

Same ten existing leaf receipts and machine as the flat run. Two concurrent five-item batches took 69.54 and 71.59 s. The root added 18.94 s, bringing elapsed time to **90.53 s** versus **65.06 s** flat. Rebuilding only the root from the saved branches took **19.09 s** (1.77 GB peak RSS for that process). Separate verification took **9.79 ms**. Both branches and the root each measured **223,290 bytes**. Single samples; tree timing includes local artifact handling and checks, flat timing excludes those. Leaf generation excluded in both.

The verifier validates the full sorted list before splitting at five and binds the approved batch image and ordered child digests. Both assumptions are required. Tests cover a duplicate across the split, a changed context and missing or repeated branches. Precomputation only helps if the exact ordered groups and contexts remain usable. No changing mempool or real block was measured.

After `batch-leaves 10`, with the rebuilt guest and host:

```sh
python3 metal_build.py run --release --locked -- tree-build
host/target/release/epic-stark-host tree-root
host/target/release/epic-stark-host tree-verify
python3 metal_build.py test --release --locked -- tree::tests::real_tree --ignored
```

## Variable batches from ten distinct wallets

Ten independent synthetic seeds, five Regular and five None. Each serialized leaf measured 223,586 bytes and took 92.03–99.59 s including verification. Each row reuses a prefix of the same sorted set, once per leaf. Single release run per size on the Apple M4 Pro above. The [batch guest](guest/src/bin/batch.rs) produced one segment at every tested size; image `7231711ef874ed38f38f14d10c054302de78b73904f74e81ccc456a898329fc8`.

| Wallets | Incoming bytes | Aggregate bytes | Aggregation s | Verify ms | Peak aggregator RSS GB | Guest cycles |
|---:|---:|---:|---:|---:|---:|---:|
| 2 | 447172 | 223290 | 18.89 | 9.77 | 1.77 | 19606 |
| 3 | 670758 | 223290 | 24.45 | 9.77 | 1.79 | 27785 |
| 5 | 1117930 | 223290 | 38.22 | 9.83 | 2.30 | 43228 |
| 10 | 2235860 | 223290 | 65.06 | 9.81 | 2.31 | 82606 |

Aggregation times include assumption resolution and proving, excluding leaf generation, input file decoding and final verification. Separate verification times include decoding and checking the aggregate, excluding disk reads and reconstructing public expectations. The size excludes those public data. The guest's 1–1000 guard is a bound, not evidence of scalability beyond ten. No padding or duplicated leaf is needed for odd counts.

The [host](host/src/batch.rs) reconstructs `SHA256("MWID:EPIC:STARK:BATCH:v1\0" || leaf_image || count_be_u32 || sorted_journals)` from `wallets-public.json`. The guest verifies each claim and checks matching chain and strictly increasing commitments. The ten-leaf test rejects missing assumptions and changed expected lists or contexts at positions 1, 6 and 10, plus replacement of receipt 6 with receipt 5. Completeness is relative to the supplied public list. Synthetic contexts are not transaction authorizations; a real validator must reconstruct coverage from authenticated consensus data, including cut-through.

From `research/stark/` after building the guests:

```sh
python3 metal_build.py run --release --locked -- batch-leaves 10
for n in 2 3 5 10; do
    /usr/bin/time -l host/target/release/epic-stark-host batch-aggregate "$n"
    host/target/release/epic-stark-host batch-verify "$n"
done
python3 metal_build.py test --release --locked -- batch::tests::coverage --ignored
```

## Recursive two-receipt experiment

Two distinct commitments from the original **same synthetic root** were proved in separate prover calls. Each verified leaf was serialized separately. The [pair guest](guest/src/bin/pair.rs) requests both leaf claims via `env::verify`. Both must have the leaf domain, the same chain, and strictly increasing 33-byte commitments. The aggregator supplies the two receipts via `add_assumption`, resolving the claims during proving. No witness is passed to the aggregator guest.

The pair journal is `SHA256("MWID:EPIC:STARK:PAIR:v1\0" || leaf_image[32] || journal_A[180] || journal_B[180])`. The [host](host/src/pair.rs) recomputes it from the approved leaf ELF and [public test manifest](host/public-pair.json). It independently pins the pair image through its local ELF. The fixed chain is 32 copies of `0x42`; the final 32-byte fields are copies of `0x01` and `0x02`, respectively, standing in for future spend contexts. The verification command reads only the aggregate artifact and uses the built-in public expectations. This research executable also contains synthetic fixtures for its other modes.

| Stage | Serialized receipt bytes | Measured time |
|---|---:|---:|
| None leaf | 223,586 | 91.13 s |
| Regular leaf | 223,586 | 91.01 s |
| Aggregate only | 223,290 | 18.95 s |
| Verify aggregate in separate process | 223,290 input | 9.82 ms |

One run on the same machine. The pair guest used 18,474 user cycles, one segment. Peak RSS for the aggregation process was 1,774,272,512 bytes. The verification timer includes decoding and receipt verification, excluding startup, disk read and deriving expected images and digest. Pair image: `c6dbff06f95e223fa69c4fcc03c3ad8018cdf5eb0eb448b61b12f1b7eb790591`. The 447,172 incoming bytes still reach the aggregator. The 223,290-byte outgoing receipt excludes the public spend data that validators need independently.

After building the guest binaries as above, from `research/stark/`:

```sh
python3 metal_build.py run --release --locked -- leaves
/usr/bin/time -l host/target/release/epic-stark-host aggregate
/usr/bin/time -l host/target/release/epic-stark-host verify-pair
python3 metal_build.py test --release --locked -- pair::tests::real_receipts --ignored
```

Files under `host/target/pair-demo/` are local synthetic artifacts. The negative checks exercise missing and duplicated assumptions, changed context, leaf and pair image substitution, truncation and seal corruption. Separate layout tests reject an omitted, duplicate, reordered or mixed-chain statement. This two-item experiment does not establish scaling or complete block coverage. A validator must derive the authorized spends from rules and authenticated state, including those hidden by cut-through. A list supplied solely by a miner cannot establish completeness. Actual transaction effects, pruning and consensus validation are still open.

## Boundary of the single-receipt result

The 186-byte guest input contains root scalar, chain code, 17-byte Identifier, blind, big-endian u64 amount, switch byte, synthetic 32-byte chain ID and fresh 32-byte challenge. The journal contains only `MWID:EPIC:STARK:v1\0 || chain_id || C[33] || P[64] || challenge`. The verifier gets expected C and P from fixtures. Both cases rejected substituted fields, wrong image, truncated bytes and repeated use of a consumed session. One in-memory session consumes its first attempt, even on failure.

The guest computes four parent points and HMACs but has data-dependent branches. Different cycle counts were observed. Equal wire size in two examples does not prove privacy. Further work: independent review of the accelerated guest, execution leakage and exact theorem/knowledge extraction under the intended adversary model; durable session handling; authenticated creation-time anchor and integration. No numerical security level, unique historical opening or supply guarantee follows from these measurements.

## Cut-through authorization and direct block import

The cut-through fixtures (`../vectors/cutthrough-v1.json`) pin the canonical
`Alice→Bob→Charlie` result: `T1: A→B`, `T2: B→C`, and `aggregate([T1,T2])`,
where Bob's intermediate output `B` exists before aggregation and vanishes
after it. Both kernels survive and the aggregate offset equals the pinned Epic
output. The [logic crate](logic/src/effect.rs) parses and aggregates these
bytes natively and is byte-identical to the pinned aggregate.

Three recursive receipt stages bind each protected spend to its finalized
transaction and fold them into one block-level receipt:

| Stage | Artifact | Serialized bytes | Proving | Notes |
|---|---|---:|---:|---|
| Leaf | `leaf-alice`, `leaf-bob` | 223,610 | 124.41 s / 130.33 s | wallet derivation + one tx effect |
| Transaction | `tx-t1`, `tx-t2` | 223,538 | ~24.6 s each | one child claim per protected input |
| Root | `root` | 223,610 | 44.22 s | cut-through of both effects |

The root receipt verifies in **99.5 ms** against an independently reconstructed
expectation. Root image `9710faa9f839431e3408055315539c1bcfe1084d4c229d5b1b2973879159ea95`.
Peak resident memory on the Apple M4 Pro above: **~5.0 GiB for the root prover**
(5,388,943,360 bytes) versus **~11.9 MiB for verification** (12,468,224 bytes).
The prover/verifier asymmetry is the operative property: block construction is
memory-heavy, full-node verification is not.

Reproduce after building the guests and leaves:

```sh
python3 metal_build.py run --release --locked -- cutthrough-leaves
python3 metal_build.py run --release --locked -- cutthrough-txs
/usr/bin/time -l host/target/release/epic-stark-host cutthrough-root
host/target/release/epic-stark-host cutthrough-root-verify
host/target/release/epic-stark-host cutthrough-validate
python3 metal_build.py test --release --locked -- cutthrough --ignored
python3 metal_build.py test --release --locked --test direct_import -- --ignored
```

### Direct block import

`host/src/cutthrough/validator.rs` answers the consensus question: given a
finalized block and authenticated external state, can a full node accept the
root receipt **without** mempool history, leaf receipts, or secrets?

`validate_candidate(context, final_effect, receipt_wire, authenticated_utxos, approved_images)`
runs, in order:

1. **Format.** Receipt wire is at most `MAX_PROOF_BYTES` (1 MiB) and decodes
   with a bounded bincode reader; anything else is `ProofFormat`.
2. **Receipt type.** Only `InnerReceipt::Succinct` is accepted; a `Fake` or
   wrapped receipt is `ReceiptType`.
3. **Expected journal.** The validator rebuilds the 192-byte root journal from
   public block data — `chain_id`, `guest_version`, SHA-256 of the published
   aggregate effect, and the SHA-256 set digest of the node's own
   authenticated anchor records — and requires byte equality. A tampered
   aggregate or any claim that is not the pinned one fails here (`Journal`).
4. **Receipt verification.** `Receipt::verify` runs against the approved root
   image; a claim-digest mismatch maps to `Image`, other failures to `Journal`.
5. **Effect reconstruction.** The validator re-parses both candidate
   transactions with the pinned native parser, classifies every pre-cut input
   as intermediate (produced inside the block) or external (authenticated),
   re-runs the pure Epic aggregation, and byte-compares the result against the
   published aggregate. Mismatches map to `Effect`/`Aggregate`/`Coverage`.

The accepted path returns the external protected spends that enter the UTXO
set and the cut-through intermediates authorized inside the block. Coverage is
enforced twice: the guest parser rejects any candidate whose inputs do not
resolve to the supplied anchor records, and the v2 anchor-set digest binds the
receipt to the exact authenticated set — so a node missing an anchor the block
still consumes (e.g. a cut-through intermediate) rejects at journal equality
(`Journal`), and a duplicate anchor cannot stand in for a missing distinct
record. `Coverage` remains a defensive error of the reconstruction step.

The whole `cutthrough-validate` demo runs this against the real root receipt in
**13.4 ms**: honest input accepted (`external=[Alice]`, `intermediate=[Bob]`),
altered transaction rejected (`Aggregate`), missing anchor rejected (`Journal` —
the anchor-set digest is part of the expected journal, so a receipt proven
against an anchor set the node does not authenticate fails journal equality
before the coverage classification; `Coverage` remains a defensive error for
coverage failures that survive journal equality).

### Credential split tier (v2/v3 chain)

The fused chain above carries the full wallet derivation witness through every
spend-leaf proof. The split tier moves derivation offline: each protected
output gets one credential receipt, and the spend path presents only an
authorization secret. This is the corrected Option B — the secret is derived
from the wallet root, not the blinding factor:

- `auth_secret = HMAC-SHA512(key = root_secret, msg = AUTH_DOMAIN ‖ C ‖ P)`
  with `AUTH_DOMAIN = b"MWID:EPIC:AUTHSECRET:v1\0"`, and
  `h_auth = SHA512(auth_secret)` published in the credential journal.
- The leaf guest proves `SHA512(presented) == h_auth` from the credential
  journal; no EC scalar multiplication, no BIP32-style derivation, and no
  blinding-factor dependency remains in the spend path. Proof soundness does
  not rely on EC DLP tractability.
- `sk`, `r`, `v`, and `switch_type` stay private; the public index `i` remains
  Epic's 17-byte `Identifier`, and `P = SHA512(domain ‖ root ‖ chain ‖ i)` as
  before.

The split chain coexists with the fused v1 chain, which stays source-level
protocol-identical as the A/B baseline. The fused guests were rebuilt on
2026-12-29 after the additive logic changes drifted codegen, so current fused
image IDs differ from the original 2026-12-28 run recorded above (current
fused root image `71157fc8…`, printed by `cutthrough-root-verify`); the fused
measurements there remain the historical record of that build.

| Stage | Guest | Journal | Prove time | Receipt bytes |
|---|---|---:|---:|---:|
| Credential (offline, once per output) | `auth_credential` v1 | 224 B | 128.8 s / 137.4 s | 223,674 B |
| Spend leaf | `auth_input_v2` v2 | 224 B | 22.4 s | 223,674 B |
| Transaction | `authorized_tx_v2` v2 | 188 B | 22.4 s | 223,602 B |
| Root | `cutthrough_v3` v3 | 224 B | 40.2 s | 223,674 B |

Full image IDs: credential
`4f8bb338195eadc5f1c1e35a3657c65415b2da1db165d3c198bfa9611180cd6b`, leaf
`b47b7405051a269dc387d468026e3eab75d8cae10304a491fe485903adc71e8a`, tx
`5b73dcefa8cc3d1e92b24333f9b4369e613272128995e1e32fd643fd137ef15f`, root
`e7ec0313c51f0975fcab94b092f028bf2d275d23228163a1f58fa04c36789d16`. The first
three are pinned by `../vectors/cutthrough-v3-synthetic.json`; the root image
is printed by `split-root-verify`. The rogue-credential guest has no pinned
ID — its image is computed from its ELF at test time and must be rejected.

Journal layouts (all `chain_id` 32 B, `guest_version` u64 BE):

- Credential (224 B): `MWID:EPIC:AUTHCRED:v1\0`(22) ‖ chain ‖ version(1) ‖
  features(1) ‖ C(33) ‖ P(64) ‖ h_auth(64).
- Leaf v2 (224 B): `MWID:EPIC:AUTHINPUT:v2\0`(23) ‖ chain ‖ version(2) ‖
  effect_digest(32) ‖ C(33) ‖ P(64) ‖ cred_image(32). The effect digest is
  the same SHA-256 of the finalized transaction bytes the fused v1 journal
  commits to, so leaf receipts stay bound to exact tx bytes.
- Tx v2 (188 B): `MWID:EPIC:AUTHTX:v2\0`(20) ‖ chain ‖ version(2) ‖
  effect_digest(32) ‖ leaf_image(32) ‖ cred_image(32) ‖ claims_digest(32).
  Both guest images are committed, so the validator pins the full provenance
  of the tx receipt; `authorize_tx_v2` additionally checks each claim's
  `cred_image` against the credential guest, which rejects claims a rogue
  credential guest could forge.
- Root v3 (224 B): `MWID:EPIC:CUTTHROUGH:v3\0`(24) ‖ chain ‖ version(3) ‖
  leaf_image(32) ‖ tx_image(32) ‖ cred_image(32) ‖ aggregate_digest(32) ‖
  anchor_set_digest(32).

Coverage and anchor semantics mirror the fused tier exactly: `(features, C)`
must identify exactly one input record whose anchor equals the credential's
`P`, and claims must cover all and only the transaction's input records — so
cut-through intermediates are authorized like any other input, and direct
block import needs no mempool history. The validator runs the same
journal-equality-before-`receipt.verify` pattern with `Tier::Split`
(`split-validate` demo); the split receipts run +64 B over fused because each
journal carries the extra `h_auth`/image bindings.

Commands, from `research/stark`:

- `sh reprove_split.sh` — clean rebuild of the whole split chain: guests →
  credentials → leaves → txs → root → verify → validate. Guest rebuilds are
  content-deterministic; proving is not wire-deterministic (see the benchmark
  doc), so re-proven artifacts differ at wire level while journals, image
  IDs, and serialized sizes stay stable.
- Subcommands: `split-credentials`, `split-leaves`, `split-txs`, `split-root`
  (each with a `-verify` variant), `split-validate`, `split-benchmark`.
- Artifact tests: `python3 metal_build.py test --release --locked --
  cutthrough --ignored` (5 stored-receipt checks, fast), and
  `python3 metal_build.py test --release --locked --test direct_import_split
  -- --ignored` (7 direct-import tests). The full benchmark is the
  `split-benchmark` subcommand under `/usr/bin/time -l`, not a cargo test.
- Results: `credential-split-benchmark.md` — leaf proving 5.25× faster,
  end-to-end critical path 2.47× (129.8 s vs 320.8 s), tx and root unchanged,
  credential prover peak RSS ~9.9 GiB.

### Limits, privacy, and production gates

**Unsupported by the current fixtures and journals.** Coinbase and
HeightLocked outputs (only Plain features, byte value 0, are accepted by the
parser); legacy output migration; more than two transactions per root receipt;
a journal that binds block height or previous block hash (the root journal
commits to `chain_id`, `guest_version`, child image IDs, the aggregate digest
and the anchor-set digest — block binding is deferred to the consensus layer
that embeds this receipt).

**Privacy leakage.** The serialized succinct root receipt carries digests of
the aggregate and anchor set in its journal. The validator separately receives
both transaction effects and the aggregate in `FinalEffect`, and authenticated
records. It can classify external and intermediate inputs and link a matching
output to its spend across the two transactions. The root journal itself does
not enumerate these links. See [visibility by receipt](../../THREAT_MODEL.md#what-observers-learn).

**Production gates (must close before any consensus use).**

- **Anchor-set binding (closed in v2).** The v1 root journal did not commit
  to the anchor set used during proving: `TxEffect::to_bytes` serializes
  inputs/outputs as `features || C` only (no `P`), so a receipt proven under
  an extended or substituted anchor set still matched the validator's
  P-blind expected journal — the proof was decoupled from the node's
  authenticated state. The regression test
  `real_import_receipt_under_extended_anchor_set_is_rejected` demonstrates
  the v1 acceptance and the v2 rejection. The v2 root journal (192 bytes)
  appends `anchor_set_digest`: SHA-256 over the sorted, deduplicated
  98-byte `(features ‖ C ‖ P)` records of the authenticated anchor set
  (set semantics; the empty set commits to the SHA-256 of no bytes). The
  validator reconstructs this digest from its own authenticated state and
  requires byte equality before verifying the proof; a receipt proven under
  any other anchor set is rejected (`Journal`) even though every P-blind
  field still matches. Guest and validator share the same logic function
  (`anchor_set_digest`), so no format drift is possible.
- **Intermediate-anchor `P` availability.** Direct import needs the full
  `(features,C,P)` record of every intermediate anchor to check cut equality.
  The authenticated UTXO set as specified carries `C` and `P`; the pipeline
  must guarantee intermediates are resolvable at import time (they are, inside
  the block, but not after cut-through removes them from state).
- **State sync.** `authenticated_utxos` must be a trustworthy, complete,
  authenticated snapshot at the block's tip; the validator trusts it as given.
- **Proof-size and time review.** ~223 kB per block root and ~40 s proving are
  acceptable for a prototype, not for mainnet; real deployment needs batched
  or amortized proving and a budget review.
- **Multi-input protected spends.** The current relation covers one protected
  input per leaf; blocks with many protected spends per transaction need the
  recursion extended.

No claim of supply-inflation detection, custom axioms, or production readiness
follows from this experiment.
