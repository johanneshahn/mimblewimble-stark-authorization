# Epic derivation vectors

`cutthrough-v1.json` is a deterministic pinned Epic Core fixture for `Alice → Bob → Charlie`. T1 and T2 use one synthetic root with distinct Identifiers; T1's Bob output is T2's input. The aggregate removes Bob's intermediate commitment but preserves both kernels and sums both offsets. `P` is recorded beside current Epic bytes because deployed serialization has no such field. Copy `mwid_cutthrough.rs` into pinned Epic Core's `core/examples/`, then run `cargo run --locked --offline --quiet -p epic_core --example mwid_cutthrough`. Stdout must equal the fixture byte-for-byte.

`cutthrough-hashes.json` freezes Epic's canonical BLAKE2B-256 record hashes for the same fixture. `cutthrough_hashes.py` runs `mwid_hashoracle.rs` inside the pinned Epic checkout, so the input/output/kernel hashes and the BLAKE2b self-test vectors are Epic's own ordering/cut-through hashes (`blake2-rfc` 0.2.18, 32-byte digests, unkeyed). The logic crate's internal no_std BLAKE2b implementation, record hashes, v1 kernel hash preimages, and aggregate kernel order must reproduce this file exactly; `research/stark/logic/tests/cutthrough.rs` asserts that against both fixtures.

For the ten-wallet batch, `wallets-seeds.json` contains deliberately public synthetic seeds. Never use these for funds. Copy `mwid_vector.rs` to the pinned checkout as below and run `python3 research/vectors/wallets.py /path/to/epic-core` from the research repo root with cached Cargo dependencies. This checks `wallets.json` and `wallets-public.json` against the sorted pinned output. The public fixture uses synthetic context hashes of commitments only.

`boundaries.json` holds four additional synthetic cases. With the same pinned checkout and `mwid_vector.rs` below, run `cargo run --locked -p epic_keychain --example mwid_vector -- --boundaries`. Parse each stdout line as JSON and compare the resulting list with this file. The same normal child at index 2 is reused deliberately to isolate amount and switch effects.

`paths.json` supplements the main fixture with synthetic pre-switch secrets at each prefix, including the root. Copy `mwid_paths.rs` into the pinned checkout's `keychain/examples/` and run `cargo run --locked -p epic_keychain --example mwid_paths` there. Compare stdout to `paths.json`. The generator calls `derive_key` with `None` for each prefix of the five paths; this gives the input to `blind_switch`, never the final `Regular` blind. The values provide private host hints to the test executor's point gadget. Never populate these test files with wallet data.

`epic-derivation-v1.json` contains synthetic-only values emitted by the pinned Epic keychain and secp256k1-zkp implementation. The fixture stores `i` as test-only private witness data: the exact 17-byte Epic `Identifier` used inside the SHA-512 anchor and Epic KDF. The public statement has no Identifier field.

To regenerate the two cases with the pinned implementation:

1. Check out Epic core commit `9eebde56ec2a8dfa3a5ab0ccfb474a543ae85344` (its `Cargo.lock` pins Rust secp commit `1131a20920576413cd949e012a160561080324c1`).
2. Copy `mwid_vector.rs` into that checkout's `keychain/examples/` directory.
3. Run `cargo run --locked -p epic_keychain --example mwid_vector` from the Epic checkout root. It emits one JSON object per vector case. Compare its `blind_hex`, `commitment_hex`, `identifier_witness_hex`, `switch_type`, and `amount` fields to the fixture; `anchor_p_hex` is the specified SHA-512 over the domain tag, 64-byte root material, and exact 17-byte Identifier.
4. Run `python3 -m unittest discover -s research/vectors -p 'test_*.py' -v` to validate the fixture encoding and anchor values.

The vector seed and key material are synthetic test values; never replace them with a wallet's production seed or key.
