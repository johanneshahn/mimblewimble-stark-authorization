# Threat model

## Authorization goal

Assume an adversary can compute elliptic-curve discrete logarithms. The goal is that this ability alone should not authorize spending a protected output with an existing authenticated record `features ‖ C ‖ P`. Here `C` is the output commitment and `P` is the **public authorization anchor**. The prototype takes these records as inputs; it does not establish their provenance or upgrade legacy outputs.

## What the proof checks

1. The credential guest runs `evaluate` to reproduce `C` and `P`. The anchor is `SHA512(DOMAIN ‖ root ‖ chain ‖ id)`, where `chain` is the wallet chain code, distinct from the network `chain_id`. The guest derives `auth_secret = HMAC-SHA512(root, AUTH_DOMAIN ‖ C ‖ P)` and publishes `h_auth = SHA512(auth_secret)` in the credential journal.
2. The spend leaf verifies a credential assumption and checks a private preimage of `h_auth`. It binds the output to the transaction effect. The credential receipt alone is insufficient. Someone with both the secret and credential can use them for this output; the leaf does not require the wallet root again.
3. The transaction guest checks leaf coverage and image consistency. The root verifies two transaction claims and commits to the cut-through aggregate and anchor set. The validator checks the expected journal and verifies a succinct receipt under the approved root image. Only the aggregate and anchor set are bound by those root digests, not a unique decomposition into transactions.

## Required assumptions

- **Wallet secrecy and entropy.** The root must remain unpredictable given public derivation data. Protect witnesses and the output-specific secret, including during proving. Repository fixtures are deliberately public.
- **Hash and MAC properties.** Assume SHA-512 preimage resistance for published hashes and second-preimage resistance for fixed bindings, HMAC-SHA512 pseudorandomness under the secret root, and collision and second-preimage resistance for SHA-256 effect, claim and anchor-set digests. These are assumptions, not a reduction for the composed construction.
- **Proof system.** Assume knowledge soundness of the STARKs including recursive composition, correct guest execution, assumption verification and receipt verification. Witness confidentiality additionally depends on proof privacy and handling outside the proof system.
- **Trusted state and programs.** The verifier needs authentic, complete anchor records, correct chain and version context and a trusted guest image-ID allowlist. It compares the leaf, transaction and credential IDs in the journal to approved values and uses the approved root ID for verification. A valid proof under an arbitrary image is insufficient.

The credential checks EC arithmetic as part of the Epic derivation relation. Computing points does not itself assume that discrete logarithms are hard. The intended independent binding comes from the authenticated anchor and secret derivation. No formal post-quantum security result follows for the credential, spend proof or protocol.

## What observers learn

Each journal is public to holders of that receipt. The split path serializes receipts separately; the root payload does not include the child receipts.

| Data available | Visible relationships |
|---|---|
| Credential journal | Features, `C`, `P` and `h_auth` associate a credential with an output. |
| Spend-leaf journal | `C` and `P` are linked to an effect digest. Matching digests can group leaves or identify a known transaction. |
| Transaction journal | An effect digest and a digest of the claims, not an explicit list of inputs. |
| Succinct root receipt | The 224-byte v3 journal contains a tag, chain ID, version, leaf/transaction/credential image IDs, aggregate digest and anchor-set digest. These permit comparison with known data but do not enumerate transactions or anchors. |
| Validator inputs | `FinalEffect` supplies `tx1`, `tx2` and `aggregate`. The validator sees input/output groupings and can match intermediate commitments across the two transactions. Separate authenticated records associate commitments with anchors. |

This describes explicit fields, not a proof of unlinkability. The root alone does not publish a complete transaction graph. Timing, auxiliary information and access to other receipts can change what an observer infers.

## Scope

This unaudited two-transaction experiment does not establish monetary balance, detect inflation, implement consensus or provide a general post-quantum protocol. See [production gates](research/stark/README.md#limits-privacy-and-production-gates), [journal builders](research/stark/logic/src/lib.rs) and [validator](research/stark/host/src/cutthrough/validator.rs).
