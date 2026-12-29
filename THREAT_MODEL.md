# Threat Model

## What is protected, and against whom

Epic Cash / Mimblewimble hides amounts and recipients. The security of a protected output reduces to one claim: *only the holder of the secret wallet key behind the output's public part can spend it.* This prototype's threat model assumes an adversary who can **break the elliptic-curve discrete-log problem (EC DLP)** — classically or, more plausibly, on a large quantum computer — and thereby recover private keys from public values and forge classic Mimblewimble spends of protected outputs.

The objective is **not** to detect or prevent inflation, and **not** to make the whole protocol post-quantum. The objective is to make **authorization of a protected spend** not depend on EC DLP hardness, so that breaking EC DLP does not by itself let an adversary forge a spend of a protected output through this path.

## The DLP-independent authorization path

The split chain moves all curve work offline into a **credential**, produced once per protected output:

1. The wallet derives `auth_secret = HMAC-SHA512(root_secret, AUTH_DOMAIN ‖ C ‖ P)`; the `auth_credential` guest proves knowledge of the derivation secret bound to the specific output commitment `C` and public key `P`, and publishes `h_auth = SHA512(auth_secret)` in its journal.
2. At spend time the `auth_input_v2` leaf guest proves only `SHA512(presented) == h_auth`, plus the transaction effect. No EC scalar multiplication, no BIP32-style derivation, and no blinding-factor dependency remains on the spend path.

Because the spend-time check is a hash relation over a value bound to `(C, P)`, its soundness rests on the collision/preimage resistance of SHA-512 and HMAC — **not** on EC DLP tractability. The authorization secret is bound to the specific output and derived from the wallet root secret, so it is not transferable to another output and cannot be recomputed from `C` and `P` alone.

## Rogue credentials and anchor binding

Proving a statement is not the same as approving it. The validator enforces two independent gates:

- **Image-ID allowlist.** A receiver verifies each receipt against guest image IDs computed from its own local guest program and kernel, accepts only `InnerReceipt::Succinct`, and requires exact journal equality. A **rogue credential guest** — one that "proves" a credential it is not entitled to — has a different ELF and therefore a different image ID, and is rejected even if every STARK it emits verifies. `authorized_tx_v2` additionally pins the credential guest image ID into the transaction journal, so a forged credential claim cannot be folded into a transaction receipt.
- **Anchor-set binding.** The root journal commits to a digest of the node's own authenticated anchor set (the `(features ‖ C ‖ P)` records). A receipt proven under an anchor set the node does not authenticate fails journal equality before proof verification. Coverage is enforced twice (guest parser and anchor-set digest), so cut-through intermediates are authorized like any other input and direct block import needs no mempool history.

Wrong output, wrong secret, or wrong transaction all fail: the credential binds to `(C, P)`, the leaf binds to the finalized transaction bytes via an effect digest, and the root binds to the anchor set — so these receipts are not transferable bearer tokens.

## Residual assumptions

DLP-independent spend-path soundness does **not** make the system unconditionally secure. It still assumes:

- **RISC Zero STARK soundness**, including the correctness of the RISC-V execution and recursion stack.
- **SHA-512 and HMAC collision/preimage resistance.**
- **Integrity of the validator's image-ID allowlist** and of the authenticated anchor set it reconstructs from its own state.
- **The credential remains EC-dependent.** Curve derivation (`evaluate`) is still present in the `auth_credential` guest and in the fused v1 baseline leaf. The offline credential is therefore *not* DLP-independent; only the spend critical path is. Fully removing EC from credential issuance is out of scope for this prototype.

## Honest limitations

- Research prototype only. Not production security, not consensus-ready, not audited.
- Not inflation detection or prevention. No supply-integrity claim.
- Not general post-quantum security. Only the spend critical path is DLP-independent; the credential and the fused baseline still use EC.
- Single-machine measurements on synthetic fixtures. Proof bytes are not wire-deterministic across runs; the verifiable commitments are the journals and the image IDs.
- The root receipt and journal are public and reveal the protected-spend graph of the block.

See [`research/stark/README.md`](research/stark/README.md) (§ "Limits, privacy, and production gates") for the full production-gate list, and [`README.md`](README.md) for the concept overview.
