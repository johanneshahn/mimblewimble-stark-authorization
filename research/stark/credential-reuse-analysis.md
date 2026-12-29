# Credential-reuse analysis: can a receipt-time derivation credential be replayed after an EC-DLP break?

Status: analysis only, no implementation changes. Investigates the proposed
leaf split (receipt-time *derivation credential* + spend-time *coverage*
binding) against an external attacker under a fully broken EC discrete-log
problem (DLP). Grounded in the committed baseline `5f3e8ea`.

## 1. Threat model

Premise (the research target): EC-DLP is broken. Consequences, in order of
relevance:

- **Pedersen binding is gone.** `C = r·G + v·H` can be opened to arbitrary
  `(r', v')`. An attacker can therefore *construct a protocol-valid, balancing
  Mimblewimble spend transaction* for any output, including a victim's, without
  knowing the victim's secret. This is the documented caveat: protocol-level
  Pedersen binding remains an EC-DLP assumption; hiding is information-
  theoretic. (Baseline `SUMMARY`/`README`.)
- **Hash security is untouched by an EC-DLP break — but it is quantum-exposed.**
  SHA-512 / HMAC-SHA512 / SHA-256 preimage and collision resistance do not
  depend on EC-DLP. Inverting the BIP32-style derivation chain or the anchor
  `P = SHA512(domain‖root‖chain‖id)` costs 2^256 work classically — a bound set
  by `root`'s 256-bit entropy, *not* by the hash width. Under a quantum
  adversary Grover's algorithm halves the exponent to ~2^128, **provided**
  `root` carries the full 256 bits of entropy assumed; a low-entropy (e.g.
  password-derived) `root` lowers the bound further. 128 bits is the accepted
  post-quantum level, so the authorization guarantee survives — but one must not
  claim 256-bit *quantum* security. (Established earlier: the authorization
  relation is DLP-independent sound.)

So under a broken DLP the attacker no longer needs to *break* the output to
spend it — he can build the spend tx freely. The **only** remaining defense is
the authorization layer (the STARK receipts). That is exactly the layer this
split would restructure, so it is the layer under attack.

Attacker capability assumed for the reuse question: the attacker has obtained a
previously generated, valid derivation credential `R_cred` for the victim's
output `(C_A, P_A)`. The receipt wire is a transferable ~223 KB object (wallet
compromise, backup leak, any disclosure path). Note the credential is *not*
broadcast by the protocol today — it stays prover-side and is consumed by
recursive `env::verify` — so this is a "leaked bearer object" scenario, not a
protocol-leak scenario.

## 2. The naive split is vulnerable: the credential becomes a bearer token

Proposed naive split:

- **Credential (receipt time):** guest proves `evaluate(w)` over
  `(witness, claimed (C,P), chain)` only — no tx, no anchors. Journal binds
  `tag ‖ chain ‖ version ‖ C ‖ P`. Spend-agnostic.
- **Coverage (spend time):** guest takes `R_cred` + spend tx `T'` + anchors;
  recursively verifies `R_cred`; checks `(C_A, P_A)` is a protected input of
  `T'`.

The coverage guest's acceptance predicate is:

```
valid_stark(R_cred)  ∧  journal(R_cred) = (tag, chain, version, C_A, P_A)  ∧  covered(C_A, P_A, T')
```

This predicate **contains no reference to the spender's secret**. An external
attacker holding `R_cred` satisfies it by:

1. Building his own balancing spend tx `T'` that consumes `(C_A, P_A)` — free
   under the broken DLP (§1).
2. Running the coverage guest: `R_cred` verifies (valid proof, journal binds
   `(C_A,P_A)`), and `(C_A,P_A)` is covered in `T'` because he built `T'` to
   include it.
3. Folding into tx/root receipts; the validator recomputes the expected root
   journal from `T'` + the authenticated anchor set, the images are approved,
   the STARK verifies. **Accepted.**

Result: the attacker authorizes his own spend of the victim's output without
knowing the derivation secret. Possession of the receipt wire *is* the
authorization, for **any** transaction covering `(C_A, P_A)`. That downgrades
the guarantee from "proof of knowledge of the derivation secret" to "possession
of a proof that someone once knew the secret" — a bearer-token weakness, and a
strict downgrade of the research goal.

## 3. Why the current fused design resists this

In the baseline the leaf proof is *not* spend-agnostic:

- `authorize_input(w, claimed, tx, anchors, limits)` (`logic/src/lib.rs:152`)
  runs `parse_v2(tx, …)`, then `evaluate(w)`, then requires the claimed
  `(C,P)` to match the derivation **and** to be covered by exactly one input of
  `tx`, and returns `effect.digest()` — the digest of the **specific spend
  transaction's** `TxEffect`.
- The leaf journal commits that `effect_digest`
  (`tag ‖ chain ‖ version ‖ effect_digest ‖ C ‖ P`, `lib.rs:181`).
- `authorize_tx` (`lib.rs:255`) rejects any claim whose `effect_digest` field is
  not the tx's own digest (`lib.rs:268` → `AuthTxError::Claim`), and the
  `authorized_tx` guest recursively verifies every claim against an approved
  leaf receipt (`guest/src/bin/authorized_tx.rs:66`, "a claim without a valid
  leaf receipt can never reach the journal").

Consequences for the attacker:

- **Cross-transaction reuse fails.** A leaf receipt proven for the victim's tx
  `T` carries `effect_digest(T)`. Presenting it against the attacker's `T'`
  fails at `lib.rs:268` (digest mismatch). Recursive `env::verify` cannot save
  it: the receipt is well-formed but its journal simply does not attest `T'`.
- **Forging a fresh leaf proof for `T'` fails.** The guest must execute
  `evaluate(w)`, which requires a witness whose HMAC-SHA512 chain yields exactly
  `w.blind` and whose commitment equals `C_A`, with anchor `P_A`. Under the
  broken DLP the attacker can open `C_A` to arbitrary `(r', v')`, but he would
  then have to invert the HMAC chain to land on a witness deriving to one of
  those openings — a preimage problem, EC-DLP-independent. The guest's EC
  operations are *computational*; their hardness is not what the check relies
  on.

So the fused design's anti-reuse property is the conjunction: **witness
consumption at spend time** (`evaluate(w)`) **plus a transaction-bound journal**
(`effect_digest`), enforced recursively.

## 4. Which DLP-independent mechanism binds a new tx to the owner's authorization

Candidate mechanisms, classified:

| Mechanism | DLP-independent? | Sufficient alone? |
|---|---|---|
| Tx hash binding (`effect_digest`, `claims_digest`, `anchor_set_digest`) | yes (SHA-256) | **no** — attacker computes `digest(T')` for his own tx |
| Anchor `P = SHA512(domain‖root‖chain‖id)` | yes (SHA-512) | **no** — per-output, not per-tx; only stops *cross-output* reuse |
| Recursive receipt verification (`env::verify`) | yes | **no** — proves a receipt exists, not *who may use it for which tx* |
| Witness consumption at spend time (`evaluate(w)`) | yes (SHA-512/HMAC preimage) | **no** alone — spend-agnostic it is the bearer credential |

**Sufficiency condition.** The spend-time acceptance predicate must (i) *consume
the owner's secret* so a thief without it fails, **and** (ii) *bind the specific
tx* so a valid receipt for `T` does not attest `T'`. The fused `authorized_input`
is exactly `(i) ∧ (ii)`. The naive split has **neither** at spend time.

**Negative result.** No mechanism based only on public data can bind a new tx to
the owner's authorization, because every public binding (tx hash, set digest,
anchor) is computable by the attacker for his own tx. The binding must live
*inside a proof the attacker cannot produce* — i.e. a proof that consumes the
derivation secret. Reusability (spend-independence) and spend-binding
(anti-reuse) are mutually exclusive here: a receipt valid for *any* future spend
of `(C,P)` is, by definition, a bearer token for `(C,P)`.

## 5. Design options that preserve the guarantee

- **Option A — keep the fused leaf (current baseline).** Spend-time pays the
  full derivation + commitment proof (~90–130 s per leaf). Safe by construction.
  Optimize elsewhere (Metal/GPU backend, segment size, etc.).
- **Option B — credential publishes a hash of an *output-specific authorization
  secret derived from the wallet root*; spend-time proves knowledge of it
  cheaply.**

  *Why not hash the blinding factor (the first instinct, and it is unsafe):*
  `h = SHA512(blind)` fails under a broken DLP **when the output amount is
  known**. The commitment is `C = blind·G + amount·H` (`lib.rs:104,119`), so
  with `amount` known, `C − amount·H = blind·G` and `blind = log_G(C − amount·H)`
  is recoverable by ECDLP. An attacker who recovers `blind` just presents it to
  pass a spend-time `SHA512(blind) = h` check — the "knowledge" proof is
  bypassed entirely. **Hashing a value that is computable from public data gives
  no knowledge guarantee.** (Epic hides `amount` behind the commitment, but a
  sound design must not *rely* on that hiding surviving; and any amount leak —
  weak range proof, off-chain disclosure — re-opens the break.)

  *Corrected design — derive a fresh secret from `root`, not from `blind`:*

  ```
  auth_secret = HMAC-SHA512(key = root, msg = AUTH_DOMAIN ‖ C ‖ P)
  h_auth      = SHA512(auth_secret)
  credential journal = tag ‖ chain ‖ version ‖ C ‖ P ‖ h_auth
  ```

  `AUTH_DOMAIN` is a new domain tag (e.g. `b"MWID:EPIC:AUTHSECRET:v1\0"`),
  distinct from the derivation `DOMAIN` (`lib.rs:22`), so the credential
  derivation is independent of the blinding derivation; `C ‖ P` make it
  output-specific. The credential guest runs `evaluate(w)` (proving `root`
  derives to the claimed `(C,P)`), then computes `auth_secret` and commits
  `h_auth`. The spend-time guest recursively verifies the credential
  (extracting `(C,P,h_auth)`), checks `SHA512(presented) = h_auth` (one hash),
  checks `(C,P)` coverage in `T'`, and pins `effect_digest(T')`.

  - *Why this is safe:* `auth_secret` is keyed by `root`, the wallet master
    secret. Unlike `blind`, **`root` is not recoverable from public data even
    under a broken DLP**: it enters public data only as a SHA-512 preimage input
    to the anchor `P = SHA512(DOMAIN ‖ root ‖ chain ‖ id)` (`lib.rs:68–74`) and
    inside the one-way HMAC derivation chain. Recovering it costs 2^256 work
    classically and ~2^128 under Grover (256-bit secret at full entropy) — still
    infeasible, and EC-DLP-independent. So the attacker cannot compute
    `auth_secret`, and cannot produce any `r'` with `SHA512(r') = h_auth`
    (SHA-512 preimage; ~2^128 quantum).
    Both requirements of §4 hold: the spend-time predicate consumes a secret the
    thief does not have, and binds `T'` via `effect_digest`.
  - *The published binding must be a hash, never an EC commitment:* under a
    broken DLP an attacker could recover any scalar from a published Pedersen
    commitment (ECDLP), but not from `SHA512(auth_secret)`.
  - *Cost:* the credential (receipt time) still runs the full `evaluate(w)`
    derivation + commitment (~90–130 s, once per output, offline/async). Spend
    time drops to the recursive-verification class (~10–20 s, cf. pair/tree
    aggregation at ~19 s) plus one SHA-512 and the coverage/effect-digest hashes
    — **no secp256k1 EC on the spend critical path**.
  - *Caveats:* new guest + journal layout ⇒ new image IDs and a full re-prove of
    every artifact; needs its own RED/GREEN TDD cycle; `AUTH_DOMAIN` and the
    exact `C ‖ P` context must be frozen and domain-separated; publishing
    `h_auth` is safe (preimage) but is a new public field to review.
- **Option C — credential precomputes key material, spend-time still consumes
  the full witness.** Rejected: re-deriving the key from `root` requires the same
  scalar multiplications (`lib.rs:82–84, 104–106, 119`), so no EC work leaves the
  critical path. No real gain.

## 6. Verdict

1. **Yes** — under the naive split, a previously generated derivation credential
   is reusable by an external attacker to authorize a *different* spend
   transaction after an EC-DLP break: it is a bearer token, and the broken DLP
   makes constructing the spend tx free. The node accepts because the coverage /
   tx / root chain never references the spender's secret.
2. **The DLP-independent mechanism that binds a new tx to the original owner's
   authorization is a spend-time proof that (i) consumes the derivation secret
   and (ii) commits the transaction's `effect_digest` in its journal** — the
   conjunction the fused `authorized_input` already implements and the naive
   split drops. Public-data binding alone (hashes, anchors, set digests) is
   necessary but never sufficient, because the attacker can compute those for
   his own transaction.
3. If receipt-time precomputation is still wanted, **Option B** is the only
   variant that keeps the guarantee while moving the heavy EC work off the spend
   critical path. Its published secret-binding must be a SHA-512 hash of a
   secret that is *not* recoverable from public data — an output-specific
   `auth_secret = HMAC(root, AUTH_DOMAIN ‖ C ‖ P)`, **not** a hash of the
   blinding factor (recoverable via ECDLP when the amount is known) and **not**
   an EC commitment (recoverable via ECDLP under a broken DLP).
