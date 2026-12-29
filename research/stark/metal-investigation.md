# Metal backend utilization investigation (RISC Zero 3.2.0, Apple M4 Pro)

Status: COMPLETE — investigation only. No changes to proof relation, security
parameters, or implementation. Question: is Metal acceleration actually active
for (a) segment proving and (b) recursive proving; profile both phases
independently; identify CPU fallback paths.

References reviewed:
- https://github.com/risc0/risc0/issues/3753
- https://github.com/risc0/risc0/issues/3801 (5.0 Metal cold start on M4)
- https://github.com/risc0/risc0/issues/3836 (main-legacy deprecation)
- https://github.com/risc0/risc0/pull/3688, .../pull/3721, .../pull/3764
- https://github.com/risc0/risc0/security/advisories/GHSA-g6qg-9j8p-7j87
- https://github.com/risc0/risc0/security/advisories/GHSA-2hwm-f3w3-mqh4
- https://github.com/AnubisQuantumCipher/risc0-metal-hybrid
- https://github.com/AnubisQuantumCipher/r0-metal-doctor

## Verdict

**No. Neither phase uses Metal in our resolved dependency set** (risc0-zkvm
3.2.0, risc0-zkp 3.0.6, risc0-circuit-rv32im 4.2.0, risc0-circuit-recursion
4.2.0, risc0-sys 1.5.1). All proving runs on CPU (rayon + C++ kernels), exactly
as risc0/risc0#3753 (still open) reports for the release-3.0 line. The
GPU-related artifacts in our binary (Metal.framework linkage, embedded
metallib, compiled MetalHal) are dead weight — compiled and linked, but no code
path ever dispatches to them. The "Mac Metal bug" suspicion is confirmed in
this sense: Metal is shipped but deliberately disabled (commented-out selection
branches) in the pinned release line — not a runtime malfunction on our side.

## Evidence log

### Static evidence (resolved sources, ~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/)

1. **Segment prover — Metal branch commented out.**
   `risc0-circuit-rv32im-4.2.0/src/prove/mod.rs:45-56`: `segment_prover()`
   selects `hal::cuda` under `feature = "cuda"`, else falls through to
   `hal::cpu`; the macOS/aarch64 Metal branch is commented out (lines 49-50).
   `prove/hal/` contains only `cpu.rs`, `cuda.rs`, `mod.rs` — there is **no
   metal.rs at all** (removed upstream; PR #2952 per issue #3753).

2. **Recursion prover — Metal branch commented out; metal.rs is a dead file.**
   `risc0-circuit-recursion-4.2.0/src/prove/mod.rs:82-92`: `recursion_prover()`
   has the Metal branch commented out (lines 86-87); selection happens at
   `mod.rs:146`. `prove/hal/mod.rs` declares `pub(crate) mod cpu;` and
   (cuda-gated) `cuda`, while `// pub mod metal;` is **commented out** — so the
   existing `prove/hal/metal.rs` is never compiled.

3. **zkvm entry points.** `risc0-zkvm-3.2.0/src/host/server/prove/prover_impl.rs:236,262`
   call `risc0_circuit_rv32im::prove::segment_prover()` → CPU (no `cuda`
   feature in our build: risc0-zkvm features are `prove`, `disable-dev-mode`).

4. **`metal` feature is inert; `metal` crate is linked regardless.**
   `metal = ["prove"]` in risc0-zkvm 3.2.0, risc0-zkp 3.0.6, and
   risc0-circuit-recursion 4.2.0 — no Metal backend behind it. The `metal`
   Rust crate (0.29.0, in our Cargo.lock) is a **non-optional** macOS/iOS
   target dependency of zkp and recursion → always compiled on Mac. Hence
   `Metal.framework` appears in `otool -L target/release/epic` and
   `libmetal-*.rlib` exists in `target/release/deps/` — linkage without usage.

5. **risc0-zkp MetalHal: compiled, embedded, unreachable.**
   `risc0-zkp-3.0.6/src/hal/mod.rs:21-22` declares `pub mod metal;` under a
   target-only cfg (macos+aarch64 / ios), no feature gate. `src/hal/metal.rs`
   (MetalHal, MetalHalPoseidon2, MetalHalSha256) embeds the metallib via
   `include_bytes!(env!("ZKP_METAL_PATH"))` (metal.rs:47); build.rs:19-24 sets
   `ZKP_METAL_PATH` from `DEP_RISC0_SYS_METAL_KERNELS_ZKP`. Grep across
   risc0-zkp / circuit-rv32im / circuit-recursion / zkvm sources: **zero
   references to `MetalHal` or `hal::metal` outside metal.rs itself** (its own
   definitions and unit tests). The provenance of the `metal` crate in
   Cargo.lock is explained by (4), not by an enabled feature.

6. **risc0-sys 1.5.1 compiles Metal kernels unconditionally on macOS — this is
   why `metal_build.py` exists.** `build.rs:35-40,63-82`: on macOS/iOS it runs
   `build_metal_kernels()` over `kernels/zkp/metal/{eltwise,fri,mix,ntt,
   poseidon2,sha,zk}.metal` → `metal_kernels_zkp.metallib` (artifact present:
   `host/target/release/build/risc0-sys-19bed2333de07c5d/out/`). Our workaround
   patches three ambiguous integer literals in `poseidon2.metal`
   (`cells[0] = 0;` → `cells[0] = Fp(0u);`) so the current Metal toolchain can
   compile the shaders. **The workaround fixes the build, not GPU activation:**
   the metallib is compiled, embedded (via 5), linked — and never executed.

7. **Docs bug persists in 3.2.0.** `risc0-zkvm-3.2.0/src/lib.rs:57` still
   claims: "Deprecated - Metal GPU acceleration for the prover is now enabled
   by default on Apple Silicon." False for this release line (the same claim
   issue #3753 reports for release-3.0; PR #3764 fixes the docs on release-3.0).

8. **External state.**
   - risc0/risc0#3753 (open): release-3.0 docs wrong; Metal branches commented
     out in PR #2952 (rv32im segment) and #3114 (recursion). PR #3688
     (merged 2026-01-30) re-enables Metal for **both** provers — but only on
     the 5.0 line; see "Update 2026-12-29" below for where that line lives
     now and why it must not be used.
   - AnubisQuantumCipher/risc0-metal-hybrid: vendored `[patch.crates-io]`
     against risc0-circuit-rv32im **4.0.4** (pinned zkvm 3.0.5 / zkp 3.0.4);
     hybrid lane = generic STARK ops (NTT, FRI, Merkle, hashing) on GPU via
     risc0's orphaned Metal HAL, circuit kernels (witgen/accumulate/eval_check)
     on CPU over unified memory; measured **1.70x** on both benchmark
     workloads; receipts verify on the stock verifier; explicitly **not**
     recursion/lift/join; not third-party-reproduced yet.
   - AnubisQuantumCipher/r0-metal-doctor: observes the lane from runtime log
     module paths (`hal::cpu` vs `hal::metal`, RUST_LOG=debug); reports
     `cpu-observed` for stock risc0. (Our host initializes no tracing
     subscriber, so we used `sample` stacks instead — same evidentiary value.)

### Runtime evidence (this machine: Apple M4 Pro, 14 cores, 48 GB, macOS 27.2.1)

Method: host has no tracing subscriber → no RUST_LOG lane logs; instead
`/usr/bin/time -l` (CPU accounting) + `/usr/bin/sample` (5 s stack windows)
on two fresh proving runs. Release binaries built via `metal_build.py`
(patched risc0-sys), in-process `LocalProver` (no r0vm server).

**Run A — recursion-heavy: `epic-stark-host aggregate`** (pair aggregation over
2 cached JOURNAL leaf receipts; guest 18,474 cycles, 1 segment, 223,290 B):
- 21.70 s real / 231.57 s user / 1.93 s sys → ~10.6x parallelism, CPU-bound.
- Sample at t+5 s (2,277 samples): **0 Metal/MTLCommand frames** in the call
  graph. Hot frames: `risc0_zkp::hal::cpu::CpuHal<BabyBear>::hash_fold` /
  `hash_rows`, `poseidon2_mix`, `full_round`, `risc0::FpExt`, with
  `risc0_circuit_recursion` C++ kernels (`..._cpu_eval_check`,
  `..._cpu_accum`). → Recursion lane = **CPU**, Poseidon2-hashing dominated.

**Run B — segment-heavy: `epic-stark-host leaves`** (re-proves both JOURNAL
leaf receipts; deterministic inputs, identical statements as baseline):
- Leaf 1: 97.11 s; leaf 2: 92.16 s; total 189.33 s real / 2352.20 s user /
  12.50 s sys → ~12.4x parallelism on 14 cores, fully CPU-saturated.
- Sample at t+40 s (2,513 samples): **0 Metal/MTLCommand frames**. Hot frames:
  `risc0_circuit_rv32im::prove::hal::cpu::CpuCircuitHal::eval_check` (914),
  C++ kernel `risc0_circuit_rv32im_cpu_poly_fp` (567),
  `SegmentProverImpl<CpuHal>::prove_core`. Generic STARK ops (NTT/FRI/Merkle)
  did not appear in this window; the window caught constraint evaluation.
  → Segment lane = **CPU**, constraint-evaluation dominated in this window.

Both runs exited 0 and verified their receipts. The sample reports' binary
image sections list Metal.framework (linked, dead); no Metal dispatch frame
exists in any call graph.

## Profiling results (both phases independently)

| Phase | Workload | Wall | User CPU | Parallelism | Lane | Hot work |
|---|---|---|---|---|---|---|
| Segment proving (rv32im, CPU) | 1 leaf receipt | 92.2–97.1 s | — | ~12.4x (14 cores) | cpu-observed | eval_check, poly_fp |
| Recursive proving (recursion circuit, CPU) | pair aggregate (2 leaves) | 21.7 s | 231.6 s | ~10.6x | cpu-observed | Poseidon2 hash_fold/rows |
| Recursive compression (baseline) | per-leaf succinct compress | ~13–16 s | — | — | cpu-observed | recursion circuit |
| Full pipeline (baseline) | 2-input cut-through spend | ~5.7 min prove / ~100 ms verify | — | — | cpu-observed | — |

Leaf receipts: 223,586 B each (this run) — consistent with baseline 223,610 B
root image scale; cycle counts stable.

## CPU fallback paths (exact locations)

1. `risc0-circuit-rv32im-4.2.0/src/prove/mod.rs:45-56` — `segment_prover()`;
   Metal branch commented at :49-50; no `prove/hal/metal.rs` exists.
2. `risc0-circuit-recursion-4.2.0/src/prove/mod.rs:82-92` — `recursion_prover()`;
   Metal branch commented at :86-87; selection at :146; `prove/hal/mod.rs`
   metal module commented out (dead `metal.rs`).
3. `risc0-zkvm-3.2.0/src/host/server/prove/prover_impl.rs:236,262` — zkvm →
   rv32im `segment_prover()` entry used by our `LocalProver` calls.
4. `risc0-zkp-3.0.6/src/hal/metal.rs` — MetalHal compiled + metallib embedded
   (`ZKP_METAL_PATH`), zero non-test call sites → unreachable.
5. `cuda` is the only live GPU path in the resolved line; not enabled
   (risc0-zkvm features: `prove`, `disable-dev-mode`). On macOS there is
   effectively no CUDA anyway — CPU is the only fallback in practice.

## Implications for performance optimization (no implementation yet)

- CPU is already saturated during proving (12.4x of 14 cores) — no headroom
  from thread-count tuning; rayon already uses all cores.
- Option A: move to risc0 5.0 "m3" (PR #3688 re-enables Metal for **both**
  provers there — but that line is now abandoned; see "Update 2026-12-29"
  below, which investigates Option A to completion). Different architecture →
  would require re-validation of relation, image IDs, receipts, and the whole
  benchmark suite.
- Option B: port AnubisQuantumCipher/risc0-metal-hybrid to our pinned versions
  (their patch targets rv32im 4.0.4; ours is 4.2.0 → port + re-audit). Covers
  **segment proving only** (no recursion/lift/join). Their 1.70x is measured
  on k256-style workloads; our leaf is eval_check-heavy and their lane leaves
  eval_check/witgen/accumulate on CPU (floor 75–87% CPU) → realistic upside
  for our segment phase is below 1.7x; recursion phase unaffected.
- Option C: stay CPU-only. Remaining levers would be guest cycle reduction
  (relation change — out of scope by instruction) or proof-shape/ProverOpts
  tuning (implementation change — needs go-ahead).
- `metal_build.py` stays as-is regardless: it is a build fix (MSL shader
  compilation on the current toolchain), required for the current dependency
  line even though no Metal code ever runs.

## Update 2026-12-29 — Option A follow-up: where "5.0 / main" Metal actually is

Question under investigation: does the latest RISC Zero (5.0/main, "m3",
PR #3688) natively support Metal on Apple Silicon for **both** segment and
recursive proving — and if so, benchmark our relation against the CPU
baseline in an isolated worktree?

### Branch / release situation (shallow clone of risc0/risc0, fetched 2026-12-29)

- **No stable 5.0 exists.** Tags: `v5.0.0-rc.1` (2026-01-15, commit
  `1983e18`, branch `release-5.0`, frozen there since) — then the 3.x line
  `v3.0.3 … v3.0.6, v3.1.0, v3.2.0` (2026-12-15).
- **`main` = `v3.2.0`.** main HEAD `31f6d18` (2026-12-08) *is* the v3.2.0 tag
  commit; mainline development is the 3.x line again (zkvm 3.2.0, zkp 3.0.6,
  circuits 4.2.0 — identical to our pins).
- **`main-legacy` = the abandoned 5.0 line** (workspace version `5.0.0`),
  marked "this branch is no longer maintained" (#3836, merged 2026-11-11;
  last substantive work ~2026-11-10). flaub on #3801 (2026-11-11):
  "`main-legacy` is no longer maintained; current development is on `main`…
  The Metal HAL in `rv32im-sys/cxx` doesn't exist on `main`."
- **crates.io:** `risc0-zkvm` and friends published as `5.0.0-rc.1` on
  2026-01-14, **yanked 2026-11-19**. Only access path to "5.0" today: git
  dependency on `main-legacy`.

### Metal code situation

**`main` (3.2.0, maintained): no Metal prover at all.**
- `risc0/circuit/rv32im-sys/` has **no `cxx/` directory** — the C++/Metal HAL
  code is gone (not merely commented out), so the commented selector cannot be
  re-enabled without restoring the HAL.
- Metal selectors still commented out: `rv32im/src/prove/mod.rs:49-50`,
  `recursion/src/prove/mod.rs:86-87`.
- zkp Metal kernels (`risc0/sys/kernels/zkp/metal/*.metal`) are still
  compiled on macOS by `risc0-sys` build.rs (dead code) — this is why
  `metal_build.py` remains necessary on our line.
- Docs still falsely claim Metal is "enabled by default on Apple Silicon"
  (`zkvm/src/lib.rs:57`, README feature table) — #3753 open, docs fix #3764
  unmerged as of 2026-11-11.

**`main-legacy` (5.0.0, abandoned): Metal active in both provers.**
- Segment: `rv32im/src/prove.rs:94-101` — `segment_prover(po2)` selects
  `ProverContext::new_metal(po2)` under
  `cfg(any(all(target_os = "macos", target_arch = "aarch64"), target_os = "ios"))`.
- Recursion: `recursion/src/prove/mod.rs:83-95` — `recursion_prover()`
  selects `hal::metal::recursion_prover()` on the same cfg (after `dual`/`cuda`).
- Build: `rv32im-sys/build.rs:597-599` `is_metal()` = target OS macos/ios
  (**no feature gate — automatic on Apple Silicon**); compiles Metal kernels
  `data_witgen`, `accum_witgen`, `eval_check` + C++ `hal.cpp` + installs the
  metallib. `recursion-sys/build.rs:30-32` calls `build_metal_kernels()`
  (`eval_check`, `step_compute_accum`, `step_verify_accum`) on the same target
  condition.
- History: PR #3688 "Enable metal support" (merged 2026-01-30, 40 files:
  `recursion/src/prove/hal/metal.rs` +208, `eval_check.metal` ~12.4k lines,
  rv32im-sys Metal HAL, `zkp/src/hal/metal.rs` 133 lines, `fri.metal`,
  `sha.metal`) + PR #3721 "Fix some m3 metal things" (merged 2026-02-24).
  "m3" = the new GPU prover architecture of this line (e.g.
  `risc0/circuit/hello-m3/`, m3-aware `receipt/succinct.rs`).
- The yanked rc.1 tag predates #3688 (2026-01-15 < 2026-01-30): the crates.io
  rc crates do **not** contain the Metal re-enablement — it exists only in
  `main-legacy` git history.

### Soundness — the decisive blocker

Two **critical** advisories, both fixed **only on the 3.x line**, both
post-dating the 5.0 line's abandonment:

1. **GHSA-g6qg-9j8p-7j87** (published 2026-11-11, fixed in zkvm 3.1.0):
   Groth16 wrapper output limbs not range-checked + recursion `BIT_AND_ELEM`
   non-canonical decomposition → a prover holding one valid Groth16 receipt
   can swap the claim digest (arbitrary image ID/journal/exit code).
2. **GHSA-2hwm-f3w3-mqh4** (published 2026-12-15, fixed in zkvm 3.2.0):
   three independent under-constrained circuits, each sufficient for
   forged-receipt attacks (arbitrary image ID, journal, exit code; all
   receipt kinds): (a) rv32im paging index not tied to paging mode →
   memory-tree aliasing, prover-chosen segment post-state; (b) recursion
   `INV`/`IS_ZERO`/`READ_IOP_BODY` result addresses unconstrained →
   extension-field rebinding; (c) Groth16 wrapper field elements read from
   the STARK proof not range-checked.

Patched set: `risc0-zkvm` 3.2.0, `risc0-circuit-rv32im`/`-recursion` 4.2.0
(regenerated circuits), `risc0-groth16` 3.0.7 + new trusted setup
(2026-12-01.1). The 5.0/main-legacy line was declared dead **before** both
fixes, has never received them, and shares the zirgen-generated circuit
lineage — its soundness must be treated as **unverified and likely
affected** (the advisories' semver ranges technically list only 3.x crates,
since 5.0.0 > 3.2.0 numerically — but the defects are circuit-level and the
5.0 line predates every fix). Workaround per advisory: none.

Our pinned stack (zkvm 3.2.0 + circuits 4.2.0 + zkp 3.0.6 — zkp 3.0.6
already carries the Poseidon254 hash fix from GHSA-g6qg) **is** the patched
set; our validator verifies via `Receipt::verify` of zkvm 3.2.0 (fixed
verifier path), gated on `InnerReceipt::Succinct` + journal byte-equality.
On-disk artifacts: only `host/public-pair.json` (2026-12-28); all receipts
reproducible via `reprove_artifacts.sh` against the locked, patched stack.

### Quality of the 5.0 Metal path (community evidence)

- #3801 (2026-09-03, **closed unmerged** 2026-11-11 — one day before the
  branch was declared dead): on an M4, the rv32im Metal backend eagerly
  builds compute pipeline states for every kernel at HAL construction →
  **4 min 33 s of cold start at po2 14** (each segment proof constructs a
  new HAL). Lazy-pipeline fix never merged.
- #3753 comment (2026-06-13/15, M4 Max, stock 3.0.5 + community hybrid):
  recursion `eval_check` witgen is CPU-bound in both lanes and accounts for
  **~87 %** of proof time → even a working GPU segment prover leaves the
  dominant cost on CPU unless recursion witgen is GPU-accelerated too
  (5.0 has Metal `eval_check` kernels, but performance is unmeasured and
  unmaintained).

### Verdict on Option A

The benchmark precondition ("5.0 natively supports Metal for both provers
on Apple Silicon") is true **only** for the abandoned, yanked, almost
certainly unsound `main-legacy` branch — and false for current `main`
(3.2.0), which contains no rv32im Metal HAL at all. A benchmark on
`main-legacy` would require: git-dependency build of an unmaintained tree
(Rust 1.97 toolchain per its `rust-toolchain.toml`), porting guest + host +
validator to the m3-era API (receipt/seal/prover changes), and would produce
numbers from a stack that (a) cannot be upgraded to (no fixed release
exists), (b) carries unpatched critical soundness bugs, and (c) has a known
unfixed ~4.5 min Metal cold-start defect on M4-class machines. **Recommendation:
do not port or benchmark 5.0.** Keep the 3.2.0 CPU baseline as the canonical
performance record; re-evaluate when risc0 ships Metal on a maintained,
soundness-patched line (watch #3753, #3764, and any 3.x Metal revival). The
only interim GPU data point is the third-party `risc0-metal-hybrid`
(~1.70x, segment-only, unreproduced).

## Conclusion

The suspected Mac Metal issue is real but upstream and by-design-in-this-line:
risc0 release-3.x ships Metal kernels and a MetalHal that are compiled,
embedded, and linked, while every prover selection path falls back to CPU
(commented-out branches, dead module, inert `metal` feature, misleading docs —
issue #3753, still open). On this M4 Pro, both segment and recursive proving
are pure-CPU and CPU-saturated. Any Metal acceleration would require Option A
or B above — implementation changes pending explicit go-ahead.

**Post-script (2026-12-29):** Option A was investigated to completion — see
"Update 2026-12-29" above. Result: 5.0/m3 Metal exists only on the abandoned
`main-legacy` branch (yanked crates, unpatched critical soundness bugs,
unfixed ~4.5 min M4 cold-start defect); current `main` (= v3.2.0) contains no
rv32im Metal HAL at all. Recommendation: stay on the soundness-patched 3.2.0
CPU line (Option C) unless upstream re-enables Metal on a maintained release.
