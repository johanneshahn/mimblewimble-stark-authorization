#!/bin/sh
set -eu
# Same feature signal as risc0-build 3.x for the supported bigint2 accelerator.
export RISC0_FEATURE_bigint2=''
export RUSTFLAGS='-C passes=lower-atomic -C link-arg=-Ttext=0x00200800 -C link-arg=--fatal-warnings -C panic=abort --cfg getrandom_backend="custom"'
exec cargo +nightly build -Z build-std=std,panic_abort -Z build-std-features=compiler-builtins-mem \
  --target riscv32im-risc0-zkvm-elf \
  --manifest-path "$(dirname "$0")/guest/Cargo.toml" --release --quiet "$@"
