//! Entry point for the ignored full-benchmark test, kept outside the
//! `cutthrough` module tree so `-- cutthrough --ignored` runs only the
//! fast artifact checks. The recorded benchmark run uses the
//! `split-benchmark` subcommand under `/usr/bin/time -l` for peak RSS.

#[test]
#[ignore = "the full ~50 min split-vs-fused benchmark; use the split-benchmark subcommand"]
fn benchmark_fresh_chains() {
    crate::cutthrough::benchmark_v2::benchmark().unwrap();
}
