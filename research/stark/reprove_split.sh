#!/bin/sh
set -eu
# Reproduce every split artifact end-to-end on a clean artifact directory:
# guest build -> credentials -> leaves -> transactions -> root -> root
# verification -> direct-import validation. Resolves its own directory;
# only touches host/target/cutthrough-demo-split (fused artifacts stay
# put). Artifact paths are CARGO_MANIFEST_DIR-absolute, so CWD is
# irrelevant to the prove stages; only the clean-up below is path-based.
cd "$(dirname "$0")"
rm -rf host/target/cutthrough-demo-split
echo "== build guests"
sh build_guest.sh --locked
echo "== split-credentials"
python3 metal_build.py run --release --locked -- split-credentials
echo "== split-leaves"
python3 metal_build.py run --release --locked -- split-leaves
echo "== split-txs"
python3 metal_build.py run --release --locked -- split-txs
echo "== split-root"
python3 metal_build.py run --release --locked -- split-root
echo "== split-root-verify"
python3 metal_build.py run --release --locked -- split-root-verify
echo "== split-validate"
python3 metal_build.py run --release --locked -- split-validate
echo "== all split stages completed and verified"