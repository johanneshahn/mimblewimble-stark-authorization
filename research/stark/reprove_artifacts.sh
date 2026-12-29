#!/bin/sh
# Re-prove all demo artifacts against the rebuilt (v2) guest ELFs.
set -eu
cd "$(dirname "$0")/host"
PY=../metal_build.py
run() {
    echo "=== $* ==="
    python3 "$PY" run --release --locked -- "$@"
}
run cutthrough-leaves
run cutthrough-txs
run cutthrough-root
run cutthrough-root-verify
run cutthrough-validate
run batch-leaves 10
run batch-aggregate 2
run batch-aggregate 3
run batch-aggregate 5
run batch-aggregate 10
run tree-build
run leaves
run aggregate
echo "=== ALL ARTIFACTS RE-PROVED ==="
