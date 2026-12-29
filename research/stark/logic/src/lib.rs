#![no_std]

extern crate alloc;

pub mod blake2b;
pub mod effect;

use hex_literal::hex;
use hmac::{Hmac, Mac};
use k256::{
    elliptic_curve::{
        sec1::{FromEncodedPoint, ToEncodedPoint},
        PrimeField,
    },
    AffinePoint, EncodedPoint, FieldElement, ProjectivePoint, Scalar,
};
use sha2::{Digest, Sha256, Sha512};

use alloc::vec::Vec;
use crate::effect::{aggregate, parse_v2, Anchor, EffectError, Limits};

pub const DOMAIN: &[u8] = b"MWID:EPIC-CHALLENGE-RESPONSE:v1\0";
pub const JOURNAL: &[u8] = b"MWID:EPIC:STARK:v1\0";

#[derive(Clone, Copy)]
pub struct Witness {
    pub root: [u8; 32],
    pub chain: [u8; 32],
    pub id: [u8; 17],
    pub blind: [u8; 32],
    pub amount: u64,
    pub switch: u8,
}
pub struct Output {
    pub commitment: [u8; 33],
    pub anchor: [u8; 64],
}

// Epic's H and J have even y. Use canonical SEC1 bytes, not J's raw C storage.
const H: [u8; 33] = hex!("0250929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0");
const J: [u8; 33] = hex!("02b860f56795fc03f3c21685383d1b5a2f2954f49b7e398b8d2a0193933621155f");

fn point(bytes: &[u8; 33]) -> Option<ProjectivePoint> {
    let encoded = EncodedPoint::from_bytes(bytes).ok()?;
    Some(ProjectivePoint::from(Option::<AffinePoint>::from(
        AffinePoint::from_encoded_point(&encoded),
    )?))
}

fn commitment(p: ProjectivePoint) -> Option<[u8; 33]> {
    let enc = p.to_affine().to_encoded_point(false);
    let y = Option::<FieldElement>::from(FieldElement::from_bytes(enc.y()?))?;
    let mut result = [0; 33];
    result[0] = 9 ^ y.sqrt().is_some().unwrap_u8();
    result[1..].copy_from_slice(enc.x()?);
    Some(result)
}

fn scalar(bytes: [u8; 32]) -> Option<Scalar> {
    Scalar::from_repr(bytes.into()).into()
}

pub fn evaluate(w: &Witness) -> Option<Output> {
    let depth = usize::from(w.id[0]);
    if depth > 4 || w.switch > 1 {
        return None;
    }
    let anchor = Sha512::new()
        .chain_update(DOMAIN)
        .chain_update(w.root)
        .chain_update(w.chain)
        .chain_update(w.id)
        .finalize()
        .into();
    let mut key = scalar(w.root)?;
    if key == Scalar::ZERO {
        return None;
    }
    let mut chain = w.chain;
    // Always compute four HMACs and parent points. Only active slots advance.
    for (i, index) in w.id[1..].chunks_exact(4).enumerate() {
        let public = (ProjectivePoint::GENERATOR * key)
            .to_affine()
            .to_encoded_point(true);
        let mut secret = [0; 33];
        secret[1..].copy_from_slice(&key.to_bytes());
        let mut mac = Hmac::<Sha512>::new_from_slice(&chain).ok()?;
        mac.update(if index[0] & 128 != 0 {
            &secret
        } else {
            public.as_bytes()
        });
        mac.update(index);
        let result = mac.finalize().into_bytes();
        if i < depth {
            let left = scalar(result[..32].try_into().ok()?)?;
            key += left;
            if left == Scalar::ZERO || key == Scalar::ZERO {
                return None;
            }
            chain.copy_from_slice(&result[32..]);
        }
    }
    let value = point(&H)? * Scalar::from(w.amount);
    let initial = commitment(ProjectivePoint::GENERATOR * key + value)?;
    let xj = (point(&J)? * key).to_affine().to_encoded_point(true);
    let digest = Sha256::new()
        .chain_update(initial)
        .chain_update(xj.as_bytes())
        .finalize();
    if w.switch == 1 {
        key += scalar(digest.into())?;
    }
    if key.to_bytes()[..] != w.blind {
        return None;
    }
    Some(Output {
        anchor,
        commitment: commitment(ProjectivePoint::GENERATOR * key + value)?,
    })
}

/// Domain-separated journal tag for the `authorized_input` leaf receipt.
pub const AUTHORIZED_INPUT: &[u8] = b"MWID:EPIC:AUTHINPUT:v1\0";

/// Version of the authorized-input guest logic committed in every receipt.
pub const AUTHORIZED_INPUT_GUEST_VERSION: u64 = 1;

/// Why a proposed authorized-input receipt was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorizeError {
    /// The transaction bytes failed canonical v2 parsing.
    Effect(EffectError),
    /// The derivation predicate rejected the witness.
    Derivation,
    /// The evaluated `(C, P)` did not match the claimed protected record.
    ClaimMismatch,
    /// The claimed `(features, C)` did not identify exactly one input record.
    Coverage,
    /// The resolved input anchor did not match the claimed `P`.
    InputAnchor,
}

/// Leaf decision: authorize one protected input of a finalized transaction.
///
/// The guest parses the consensus encoding itself rather than trusting the
/// host. `anchors` are the authenticated protected records for the transaction
/// (inputs and outputs), supplied by the host from authenticated state; the
/// wire-only effect digest and the coverage check do not depend on them, so a
/// faulty anchor list can only cause rejection, never a false authorization.
/// Returns the `TxEffect` digest on success.
pub fn authorize_input(
    w: &Witness,
    claimed: &[u8; 98],
    tx: &[u8],
    anchors: &[Anchor],
    limits: &Limits,
) -> Result<[u8; 32], AuthorizeError> {
    let effect = parse_v2(tx, anchors, limits).map_err(AuthorizeError::Effect)?;
    let out = evaluate(w).ok_or(AuthorizeError::Derivation)?;
    let claimed_c: [u8; 33] = claimed[1..34].try_into().unwrap();
    let claimed_p: [u8; 64] = claimed[34..98].try_into().unwrap();
    if out.commitment != claimed_c || out.anchor != claimed_p {
        return Err(AuthorizeError::ClaimMismatch);
    }
    let claimed_features = claimed[0];
    let matches: Vec<&effect::InputRecord> = effect
        .inputs
        .iter()
        .filter(|i| i.features == claimed_features && i.commitment == claimed_c)
        .collect();
    if matches.len() != 1 {
        return Err(AuthorizeError::Coverage);
    }
    if matches[0].anchor != claimed_p {
        return Err(AuthorizeError::InputAnchor);
    }
    Ok(effect.digest())
}

/// Canonical journal bytes for an `AuthorizedInput` receipt:
/// `tag || chain_id(32) || guest_version(u64 BE) || effect_digest(32) || C(33) || P(64)`.
pub fn authorized_input_journal(
    chain_id: &[u8; 32],
    guest_version: u64,
    effect_digest: &[u8; 32],
    commitment: &[u8; 33],
    anchor: &[u8; 64],
) -> Vec<u8> {
    let mut j = Vec::with_capacity(AUTHORIZED_INPUT.len() + 32 + 8 + 32 + 33 + 64);
    j.extend_from_slice(AUTHORIZED_INPUT);
    j.extend_from_slice(chain_id);
    j.extend_from_slice(&guest_version.to_be_bytes());
    j.extend_from_slice(effect_digest);
    j.extend_from_slice(commitment);
    j.extend_from_slice(anchor);
    j
}

/// Domain-separated journal tag for the `authorized_tx` receipt.
pub const AUTHORIZED_TX: &[u8] = b"MWID:EPIC:AUTHTX:v1\0";

/// Version of the authorized-tx guest logic committed in every receipt.
pub const AUTHORIZED_TX_GUEST_VERSION: u64 = 1;

/// Domain-separated journal tag for the cut-through (root) receipt.
///
/// v2 extends the v1 journal with an anchor-set digest (see
/// [`cutthrough_journal`]); v1 receipts are structurally invalid under v2.
pub const CUTTHROUGH: &[u8] = b"MWID:EPIC:CUTTHROUGH:v2\0";

/// Version of the cut-through guest logic committed in every receipt.
pub const CUTTHROUGH_GUEST_VERSION: u64 = 2;

/// Byte length of a canonical `AuthorizedInput` claim journal.
pub const AUTHORIZED_INPUT_LEN: usize =
    AUTHORIZED_INPUT.len() + 32 + 8 + 32 + 33 + 64;

/// Byte length of a canonical `AuthorizedTx` journal.
pub const AUTHORIZED_TX_LEN: usize = AUTHORIZED_TX.len() + 32 + 8 + 32 + 32 + 32;

/// Byte length of a canonical cut-through (root) journal, v2:
/// tag || chain_id(32) || guest_version(8) || leaf_image(32) || tx_image(32)
/// || aggregate_digest(32) || anchor_set_digest(32).
pub const CUTTHROUGH_LEN: usize = CUTTHROUGH.len() + 32 + 8 + 32 + 32 + 32 + 32;

// `AuthorizedInput` claim layout: tag || chain_id(32) || guest_version(8)
// || effect_digest(32) || C(33) || P(64).
const CLAIM_CHAIN: usize = AUTHORIZED_INPUT.len();
const CLAIM_VERSION: usize = CLAIM_CHAIN + 32;
const CLAIM_DIGEST: usize = CLAIM_VERSION + 8;
const CLAIM_C: usize = CLAIM_DIGEST + 32;
const CLAIM_P: usize = CLAIM_C + 33;

/// Why a proposed transaction authorization was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthTxError {
    /// The transaction bytes failed canonical v2 parsing.
    Effect(EffectError),
    /// A claim is not a well-formed `AuthorizedInput` journal for this context.
    Claim,
    /// Claims do not cover all and only the transaction's protected inputs.
    Coverage,
}

/// Transaction decision: authorize one complete transaction effect from its
/// leaf claims.
///
/// Every claim must be a canonical `AuthorizedInput` journal bound to this
/// chain and to this transaction's effect digest, and the claims must cover
/// all and only the transaction's input records bijectively, matched on
/// `(C, P)`. Returns `(effect_digest, claims_digest)`. The guest additionally
/// verifies each claim against an approved leaf receipt via the recursion
/// syscall; a claim without a valid receipt can never reach the journal.
pub fn authorize_tx(
    tx: &[u8],
    anchors: &[Anchor],
    limits: &Limits,
    chain_id: &[u8; 32],
    claims: &[[u8; AUTHORIZED_INPUT_LEN]],
) -> Result<([u8; 32], [u8; 32]), AuthTxError> {
    let effect = parse_v2(tx, anchors, limits).map_err(AuthTxError::Effect)?;
    let digest = effect.digest();
    for claim in claims {
        if claim[..CLAIM_CHAIN] != *AUTHORIZED_INPUT
            || claim[CLAIM_CHAIN..CLAIM_VERSION] != *chain_id
            || claim[CLAIM_VERSION..CLAIM_DIGEST] != AUTHORIZED_INPUT_GUEST_VERSION.to_be_bytes()
            || claim[CLAIM_DIGEST..CLAIM_C] != digest
        {
            return Err(AuthTxError::Claim);
        }
    }
    for input in &effect.inputs {
        let covered = claims
            .iter()
            .filter(|c| {
                c[CLAIM_C..CLAIM_P] == *input.commitment.as_slice()
                    && c[CLAIM_P..] == *input.anchor.as_slice()
            })
            .count();
        if covered != 1 {
            return Err(AuthTxError::Coverage);
        }
    }
    if claims.len() != effect.inputs.len() {
        return Err(AuthTxError::Coverage);
    }
    Ok((digest, claims_digest(claims)))
}

/// Canonical set digest of leaf claims: SHA-256 over the claim journals sorted
/// by `(C, P)`, independent of submission order.
pub fn claims_digest(claims: &[[u8; AUTHORIZED_INPUT_LEN]]) -> [u8; 32] {
    let mut sorted: Vec<&[u8; AUTHORIZED_INPUT_LEN]> = claims.iter().collect();
    sorted.sort_unstable_by_key(|c| (&c[CLAIM_C..CLAIM_P], &c[CLAIM_P..]));
    let mut h = Sha256::new();
    for c in sorted {
        h = h.chain_update(c);
    }
    h.finalize().into()
}

/// Canonical journal bytes for an `AuthorizedTx` receipt:
/// `tag || chain_id(32) || guest_version(u64 BE) || effect_digest(32)
///  || leaf_image(32) || claims_digest(32)`.
pub fn authorized_tx_journal(
    chain_id: &[u8; 32],
    guest_version: u64,
    effect_digest: &[u8; 32],
    leaf_image: &[u8; 32],
    claims_digest: &[u8; 32],
) -> Vec<u8> {
    let mut j = Vec::with_capacity(AUTHORIZED_TX_LEN);
    j.extend_from_slice(AUTHORIZED_TX);
    j.extend_from_slice(chain_id);
    j.extend_from_slice(&guest_version.to_be_bytes());
    j.extend_from_slice(effect_digest);
    j.extend_from_slice(leaf_image);
    j.extend_from_slice(claims_digest);
    j
}

/// Why a proposed cut-through aggregation was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CutthroughError {
    /// The transaction bytes failed canonical v2 parsing or aggregation.
    Effect(EffectError),
    /// A child journal is not a well-formed `AuthorizedTx` journal for this context.
    Claim,
}

/// Root decision: cut-through aggregate two authorized transaction effects.
///
/// Each child journal must be a canonical `AuthorizedTx` journal bound to
/// this chain, this leaf image, and the effect digest of the matching
/// transaction. On success the logic crate's aggregation transition (already
/// verified against Epic's pinned fixture) runs and the aggregate effect
/// digest is returned. The guest additionally verifies both child journals
/// against approved `authorized_tx` receipts via the recursion syscall.
pub fn cutthrough(
    tx1: &[u8],
    tx2: &[u8],
    anchors: &[Anchor],
    limits: &Limits,
    chain_id: &[u8; 32],
    leaf_image: &[u8; 32],
    claim1: &[u8; AUTHORIZED_TX_LEN],
    claim2: &[u8; AUTHORIZED_TX_LEN],
) -> Result<[u8; 32], CutthroughError> {
    let e1 = parse_v2(tx1, anchors, limits).map_err(CutthroughError::Effect)?;
    let e2 = parse_v2(tx2, anchors, limits).map_err(CutthroughError::Effect)?;
    check_tx_claim(claim1, &e1, chain_id, leaf_image)?;
    check_tx_claim(claim2, &e2, chain_id, leaf_image)?;
    let agg = aggregate(&[e1, e2], limits).map_err(CutthroughError::Effect)?;
    Ok(agg.digest())
}

// `AuthorizedTx` layout: tag || chain_id(32) || guest_version(8)
// || effect_digest(32) || leaf_image(32) || claims_digest(32).
const TX_CHAIN: usize = AUTHORIZED_TX.len();
const TX_VERSION: usize = TX_CHAIN + 32;
const TX_DIGEST: usize = TX_VERSION + 8;
const TX_LEAF_IMAGE: usize = TX_DIGEST + 32;
const TX_CLAIMS_DIGEST: usize = TX_LEAF_IMAGE + 32;

fn check_tx_claim(
    claim: &[u8; AUTHORIZED_TX_LEN],
    effect: &crate::effect::TxEffect,
    chain_id: &[u8; 32],
    leaf_image: &[u8; 32],
) -> Result<(), CutthroughError> {
    if claim[..TX_CHAIN] != *AUTHORIZED_TX
        || claim[TX_CHAIN..TX_VERSION] != *chain_id
        || claim[TX_VERSION..TX_DIGEST] != AUTHORIZED_TX_GUEST_VERSION.to_be_bytes()
        || claim[TX_DIGEST..TX_LEAF_IMAGE] != effect.digest()
        || claim[TX_LEAF_IMAGE..TX_CLAIMS_DIGEST] != *leaf_image
    {
        return Err(CutthroughError::Claim);
    }
    Ok(())
}

/// Canonical set digest of authenticated anchor records: SHA-256 over the
/// 98-byte `(features ‖ C ‖ P)` records, sorted bytewise with duplicates
/// removed. Set semantics: the same collection of distinct records yields the
/// same digest regardless of order or repetition; the empty set commits to
/// the SHA-256 of no bytes.
///
/// This binds a cut-through receipt to the exact set of authenticated anchors
/// it was proven against: a validator holding a different anchor set computes
/// a different digest and rejects, closing the v1 gap in which a receipt
/// proven under an extended or substituted anchor set still matched the
/// P-blind expected journal.
pub fn anchor_set_digest(records: &[[u8; 98]]) -> [u8; 32] {
    let mut sorted: Vec<&[u8; 98]> = records.iter().collect();
    sorted.sort_unstable();
    sorted.dedup();
    let mut h = Sha256::new();
    for r in sorted {
        h = h.chain_update(r);
    }
    h.finalize().into()
}

/// Canonical journal bytes for the cut-through (root) receipt:
/// `tag || chain_id(32) || guest_version(u64 BE) || leaf_image(32)
///  || tx_image(32) || aggregate_digest(32) || anchor_set_digest(32)`.
///
/// The trailing [`anchor_set_digest`] binds the receipt to the exact set of
/// authenticated anchor records used during proving. The validator
/// reconstructs the expected journal from its own authenticated state and
/// compares byte-for-byte: a receipt proven under any other anchor set is
/// rejected even though every P-blind field still matches.
pub fn cutthrough_journal(
    chain_id: &[u8; 32],
    guest_version: u64,
    leaf_image: &[u8; 32],
    tx_image: &[u8; 32],
    aggregate_digest: &[u8; 32],
    anchor_set_digest: &[u8; 32],
) -> Vec<u8> {
    let mut j = Vec::with_capacity(CUTTHROUGH_LEN);
    j.extend_from_slice(CUTTHROUGH);
    j.extend_from_slice(chain_id);
    j.extend_from_slice(&guest_version.to_be_bytes());
    j.extend_from_slice(leaf_image);
    j.extend_from_slice(tx_image);
    j.extend_from_slice(aggregate_digest);
    j.extend_from_slice(anchor_set_digest);
    j
}

// ---------------------------------------------------------------------------
// Credential split (corrected Option B): parallel v2/v3 chain.
//
// The fused v1 chain above is frozen and stays byte-identical. The split
// chain moves all secp256k1 work to credential time: a per-output
// authorization secret `auth_secret = HMAC-SHA512(key = root,
// msg = AUTH_DOMAIN ‖ C ‖ P)` is derived on demand from the wallet root, and
// only `h_auth = SHA512(auth_secret)` is published. The secret is never
// derived from the blinding factor (which an ECDLP against a known amount
// would expose) and never persisted; the wallet re-derives it at spend time.
// ---------------------------------------------------------------------------

/// Domain separator for the output-specific authorization secret.
/// Distinct from [`DOMAIN`] (the anchor domain) so derivation hashes cannot
/// collide across purposes.
pub const AUTH_DOMAIN: &[u8] = b"MWID:EPIC:AUTHSECRET:v1\0";

/// Domain-separated journal tag for the `auth_credential` receipt.
pub const AUTH_CREDENTIAL: &[u8] = b"MWID:EPIC:AUTHCRED:v1\0";

/// Version of the auth-credential guest logic committed in every receipt.
pub const AUTH_CREDENTIAL_GUEST_VERSION: u64 = 1;

/// Domain-separated journal tag for the v2 spend-leaf receipt.
pub const AUTH_INPUT_V2: &[u8] = b"MWID:EPIC:AUTHINPUT:v2\0";

/// Version of the v2 spend-leaf guest logic committed in every receipt.
pub const AUTH_INPUT_V2_GUEST_VERSION: u64 = 2;

/// Domain-separated journal tag for the v2 transaction receipt.
pub const AUTH_TX_V2: &[u8] = b"MWID:EPIC:AUTHTX:v2\0";

/// Version of the v2 transaction guest logic committed in every receipt.
pub const AUTH_TX_V2_GUEST_VERSION: u64 = 2;

/// Domain-separated journal tag for the v3 cut-through (root) receipt.
/// v1/v2 root journals are structurally invalid under this tag.
pub const CUTTHROUGH_V3: &[u8] = b"MWID:EPIC:CUTTHROUGH:v3\0";

/// Version of the v3 cut-through guest logic committed in every receipt.
pub const CUTTHROUGH_V3_GUEST_VERSION: u64 = 3;

/// Byte length of a canonical `AuthCredential` journal:
/// tag || chain_id(32) || guest_version(8) || features(1) || C(33) || P(64)
/// || h_auth(64).
pub const AUTH_CREDENTIAL_LEN: usize =
    AUTH_CREDENTIAL.len() + 32 + 8 + 1 + 33 + 64 + 64;

/// Byte length of a canonical v2 `AuthInput` journal:
/// tag || chain_id(32) || guest_version(8) || effect_digest(32) || C(33)
/// || P(64) || cred_image(32).
pub const AUTH_INPUT_V2_LEN: usize = AUTH_INPUT_V2.len() + 32 + 8 + 32 + 33 + 64 + 32;

/// Byte length of a canonical v2 `AuthorizedTx` journal:
/// tag || chain_id(32) || guest_version(8) || effect_digest(32) || leaf_image
/// || cred_image || claims_digest(32).
pub const AUTH_TX_V2_LEN: usize = AUTH_TX_V2.len() + 32 + 8 + 32 + 32 + 32 + 32;

/// Byte length of a canonical v3 cut-through (root) journal:
/// tag || chain_id(32) || guest_version(8) || leaf_image || tx_image
/// || cred_image || aggregate_digest(32) || anchor_set_digest(32).
pub const CUTTHROUGH_V3_LEN: usize =
    CUTTHROUGH_V3.len() + 32 + 8 + 32 + 32 + 32 + 32 + 32;

/// The output-specific authorization secret:
/// `HMAC-SHA512(key = root, msg = AUTH_DOMAIN ‖ C ‖ P)`.
///
/// Bound to the wallet root secret and to the exact public `(C, P)` pair of
/// one output, so the same root yields a different secret per output. Never
/// derived from the blinding factor: with a known amount, ECDLP recovers the
/// blinding factor from `(C, P)`, which would put authorization back on the
/// hard-problem side.
pub fn derive_auth_secret(root: &[u8; 32], commitment: &[u8; 33], anchor: &[u8; 64]) -> [u8; 64] {
    let mut mac = Hmac::<Sha512>::new_from_slice(root).expect("HMAC accepts any key length");
    mac.update(AUTH_DOMAIN);
    mac.update(commitment);
    mac.update(anchor);
    mac.finalize().into_bytes().into()
}

/// The published authorization hash: `SHA512(auth_secret)`.
pub fn auth_hash(auth_secret: &[u8; 64]) -> [u8; 64] {
    Sha512::digest(auth_secret).into()
}

// `AuthCredential` layout: tag || chain_id(32) || guest_version(8)
// || features(1) || C(33) || P(64) || h_auth(64).
const CRED_CHAIN: usize = AUTH_CREDENTIAL.len();
const CRED_VERSION: usize = CRED_CHAIN + 32;
const CRED_FEATURES: usize = CRED_VERSION + 8;
pub const CRED_C: usize = CRED_FEATURES + 1;
pub const CRED_P: usize = CRED_C + 33;
const CRED_H_AUTH: usize = CRED_P + 64;

/// Canonical journal bytes for an `AuthCredential` receipt:
/// `tag || chain_id(32) || guest_version(u64 BE) || features(1) || C(33)
///  || P(64) || h_auth(64)`.
pub fn credential_journal(
    chain_id: &[u8; 32],
    guest_version: u64,
    features: u8,
    commitment: &[u8; 33],
    anchor: &[u8; 64],
    h_auth: &[u8; 64],
) -> [u8; AUTH_CREDENTIAL_LEN] {
    let mut j = [0u8; AUTH_CREDENTIAL_LEN];
    j[..CRED_CHAIN].copy_from_slice(AUTH_CREDENTIAL);
    j[CRED_CHAIN..CRED_VERSION].copy_from_slice(chain_id);
    j[CRED_VERSION..CRED_FEATURES].copy_from_slice(&guest_version.to_be_bytes());
    j[CRED_FEATURES] = features;
    j[CRED_C..CRED_P].copy_from_slice(commitment);
    j[CRED_P..CRED_H_AUTH].copy_from_slice(anchor);
    j[CRED_H_AUTH..].copy_from_slice(h_auth);
    j
}

/// Why a proposed credential receipt was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredError {
    /// The derivation predicate rejected the witness.
    Derivation,
    /// The evaluated `(C, P)` did not match the claimed protected record.
    ClaimMismatch,
}

/// Credential decision: prove wallet derivation for one protected output and
/// publish its authorization hash.
///
/// Runs the same derivation predicate as the fused leaf tier ([`evaluate`]),
/// then derives the output-specific secret and returns `h_auth =
/// SHA512(auth_secret)`. The secret itself is derived on demand from the
/// wallet root at spend time and never persisted; only `h_auth` appears in
/// the journal. The guest binds the journal to the chain through
/// [`credential_journal`].
pub fn authorize_credential(w: &Witness, claimed: &[u8; 98]) -> Result<[u8; 64], CredError> {
    let out = evaluate(w).ok_or(CredError::Derivation)?;
    let claimed_c: [u8; 33] = claimed[1..34].try_into().unwrap();
    let claimed_p: [u8; 64] = claimed[34..98].try_into().unwrap();
    if out.commitment != claimed_c || out.anchor != claimed_p {
        return Err(CredError::ClaimMismatch);
    }
    let secret = derive_auth_secret(&w.root, &out.commitment, &out.anchor);
    Ok(auth_hash(&secret))
}

// `AuthInputV2` claim layout: tag || chain_id(32) || guest_version(8)
// || effect_digest(32) || C(33) || P(64) || cred_image(32).
const CLAIM_V2_CHAIN: usize = AUTH_INPUT_V2.len();
const CLAIM_V2_VERSION: usize = CLAIM_V2_CHAIN + 32;
const CLAIM_V2_DIGEST: usize = CLAIM_V2_VERSION + 8;
const CLAIM_V2_C: usize = CLAIM_V2_DIGEST + 32;
const CLAIM_V2_P: usize = CLAIM_V2_C + 33;
const CLAIM_V2_CRED_IMAGE: usize = CLAIM_V2_P + 64;

/// Canonical journal bytes for a v2 spend-leaf receipt:
/// `tag || chain_id(32) || guest_version(u64 BE) || effect_digest(32) || C(33)
///  || P(64) || cred_image(32)`.
///
/// The appended `cred_image` pins the credential guest that produced the
/// credential journal this leaf was proven against, so a validator holding a
/// different approved credential image computes a different expected journal
/// and rejects.
pub fn authorize_input_v2_journal(
    chain_id: &[u8; 32],
    guest_version: u64,
    effect_digest: &[u8; 32],
    commitment: &[u8; 33],
    anchor: &[u8; 64],
    cred_image: &[u8; 32],
) -> [u8; AUTH_INPUT_V2_LEN] {
    let mut j = [0u8; AUTH_INPUT_V2_LEN];
    j[..CLAIM_V2_CHAIN].copy_from_slice(AUTH_INPUT_V2);
    j[CLAIM_V2_CHAIN..CLAIM_V2_VERSION].copy_from_slice(chain_id);
    j[CLAIM_V2_VERSION..CLAIM_V2_DIGEST].copy_from_slice(&guest_version.to_be_bytes());
    j[CLAIM_V2_DIGEST..CLAIM_V2_C].copy_from_slice(effect_digest);
    j[CLAIM_V2_C..CLAIM_V2_P].copy_from_slice(commitment);
    j[CLAIM_V2_P..CLAIM_V2_CRED_IMAGE].copy_from_slice(anchor);
    j[CLAIM_V2_CRED_IMAGE..].copy_from_slice(cred_image);
    j
}

/// Why a proposed v2 spend-leaf authorization was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputV2Error {
    /// The transaction bytes failed canonical v2 parsing.
    Effect(EffectError),
    /// The credential journal is not a well-formed `AuthCredential` journal
    /// for this context (length, tag, chain, or version).
    Credential,
    /// `SHA512(presented) != h_auth`: the presented secret is not this
    /// output's authorization secret.
    Presented,
    /// The credential's `(features, C)` did not identify exactly one input
    /// record of the transaction.
    Coverage,
    /// The resolved input anchor did not match the credential's `P`.
    InputAnchor,
}

/// Spend-leaf decision v2: authorize one protected input of a finalized
/// transaction from a credential receipt journal plus the wallet's presented
/// authorization secret.
///
/// No secp256k1 work happens here: the wallet derivation was proven at
/// credential time. The guest additionally verifies the credential journal
/// against an approved `auth_credential` receipt via the recursion syscall,
/// bound to the credential guest image; a journal without a valid receipt can
/// never reach this decision. Coverage and anchor semantics mirror the fused
/// tier exactly: `(features, C)` must identify exactly one input record and
/// its anchor must equal the credential's `P`. Returns the `TxEffect` digest.
pub fn authorize_input_v2(
    presented: &[u8; 64],
    cred_journal: &[u8],
    tx: &[u8],
    anchors: &[Anchor],
    limits: &Limits,
    chain_id: &[u8; 32],
) -> Result<[u8; 32], InputV2Error> {
    if cred_journal.len() != AUTH_CREDENTIAL_LEN
        || cred_journal[..CRED_CHAIN] != *AUTH_CREDENTIAL
        || cred_journal[CRED_CHAIN..CRED_VERSION] != *chain_id
        || cred_journal[CRED_VERSION..CRED_FEATURES]
            != AUTH_CREDENTIAL_GUEST_VERSION.to_be_bytes()
    {
        return Err(InputV2Error::Credential);
    }
    let h_auth: [u8; 64] = cred_journal[CRED_H_AUTH..].try_into().unwrap();
    if auth_hash(presented) != h_auth {
        return Err(InputV2Error::Presented);
    }
    let effect = parse_v2(tx, anchors, limits).map_err(InputV2Error::Effect)?;
    let features = cred_journal[CRED_FEATURES];
    let claimed_c: [u8; 33] = cred_journal[CRED_C..CRED_P].try_into().unwrap();
    let claimed_p: [u8; 64] = cred_journal[CRED_P..CRED_H_AUTH].try_into().unwrap();
    let matches: Vec<&effect::InputRecord> = effect
        .inputs
        .iter()
        .filter(|i| i.features == features && i.commitment == claimed_c)
        .collect();
    if matches.len() != 1 {
        return Err(InputV2Error::Coverage);
    }
    if matches[0].anchor != claimed_p {
        return Err(InputV2Error::InputAnchor);
    }
    Ok(effect.digest())
}

/// Canonical set digest of v2 leaf claims: SHA-256 over the full 224-byte
/// claim journals sorted by `(C, P)` at v2 offsets, independent of submission
/// order.
pub fn claims_digest_v2(claims: &[[u8; AUTH_INPUT_V2_LEN]]) -> [u8; 32] {
    let mut sorted: Vec<&[u8; AUTH_INPUT_V2_LEN]> = claims.iter().collect();
    sorted.sort_unstable_by_key(|c| {
        (&c[CLAIM_V2_C..CLAIM_V2_P], &c[CLAIM_V2_P..CLAIM_V2_CRED_IMAGE])
    });
    let mut h = Sha256::new();
    for c in sorted {
        h = h.chain_update(c);
    }
    h.finalize().into()
}

/// Why a proposed v2 transaction authorization was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthTxV2Error {
    /// The transaction bytes failed canonical v2 parsing.
    Effect(EffectError),
    /// A claim is not a well-formed `AuthInput` v2 journal for this context.
    Claim,
    /// Claims do not cover all and only the transaction's protected inputs.
    Coverage,
}

/// Transaction decision v2: authorize one complete transaction effect from
/// its v2 leaf claims.
///
/// Identical `(C, P)` bijection semantics to [`authorize_tx`]: every claim
/// must be a canonical v2 leaf journal bound to this chain, this effect
/// digest, and this credential image, and the claims must cover all and only
/// the transaction's input records. The credential-image check rejects any
/// claim proven against a credential guest other than the approved one.
/// Returns `(effect_digest, claims_digest)`.
pub fn authorize_tx_v2(
    tx: &[u8],
    anchors: &[Anchor],
    limits: &Limits,
    chain_id: &[u8; 32],
    cred_image: &[u8; 32],
    claims: &[[u8; AUTH_INPUT_V2_LEN]],
) -> Result<([u8; 32], [u8; 32]), AuthTxV2Error> {
    let effect = parse_v2(tx, anchors, limits).map_err(AuthTxV2Error::Effect)?;
    let digest = effect.digest();
    for claim in claims {
        if claim[..CLAIM_V2_CHAIN] != *AUTH_INPUT_V2
            || claim[CLAIM_V2_CHAIN..CLAIM_V2_VERSION] != *chain_id
            || claim[CLAIM_V2_VERSION..CLAIM_V2_DIGEST]
                != AUTH_INPUT_V2_GUEST_VERSION.to_be_bytes()
            || claim[CLAIM_V2_DIGEST..CLAIM_V2_C] != digest
            || claim[CLAIM_V2_CRED_IMAGE..] != *cred_image
        {
            return Err(AuthTxV2Error::Claim);
        }
    }
    for input in &effect.inputs {
        let covered = claims
            .iter()
            .filter(|c| {
                c[CLAIM_V2_C..CLAIM_V2_P] == *input.commitment.as_slice()
                    && c[CLAIM_V2_P..CLAIM_V2_CRED_IMAGE] == *input.anchor.as_slice()
            })
            .count();
        if covered != 1 {
            return Err(AuthTxV2Error::Coverage);
        }
    }
    if claims.len() != effect.inputs.len() {
        return Err(AuthTxV2Error::Coverage);
    }
    Ok((digest, claims_digest_v2(claims)))
}

// `AuthorizedTxV2` journal layout: tag || chain_id(32) || guest_version(8)
// || effect_digest(32) || leaf_image(32) || cred_image(32) || claims_digest(32).
const TX_V2_CHAIN: usize = AUTH_TX_V2.len();
const TX_V2_VERSION: usize = TX_V2_CHAIN + 32;
const TX_V2_DIGEST: usize = TX_V2_VERSION + 8;
const TX_V2_LEAF_IMAGE: usize = TX_V2_DIGEST + 32;
const TX_V2_CRED_IMAGE: usize = TX_V2_LEAF_IMAGE + 32;
const TX_V2_CLAIMS_DIGEST: usize = TX_V2_CRED_IMAGE + 32;

/// Canonical journal bytes for a v2 `AuthorizedTx` receipt:
/// `tag || chain_id(32) || guest_version(u64 BE) || effect_digest(32)
///  || leaf_image(32) || cred_image(32) || claims_digest(32)`.
///
/// Both guest images are committed: `leaf_image` identifies the v2 leaf guest
/// and `cred_image` the credential guest, so the validator can pin the whole
/// provenance of the transaction receipt.
pub fn authorized_tx_v2_journal(
    chain_id: &[u8; 32],
    guest_version: u64,
    effect_digest: &[u8; 32],
    leaf_image: &[u8; 32],
    cred_image: &[u8; 32],
    claims_digest: &[u8; 32],
) -> [u8; AUTH_TX_V2_LEN] {
    let mut j = [0u8; AUTH_TX_V2_LEN];
    j[..TX_V2_CHAIN].copy_from_slice(AUTH_TX_V2);
    j[TX_V2_CHAIN..TX_V2_VERSION].copy_from_slice(chain_id);
    j[TX_V2_VERSION..TX_V2_DIGEST].copy_from_slice(&guest_version.to_be_bytes());
    j[TX_V2_DIGEST..TX_V2_LEAF_IMAGE].copy_from_slice(effect_digest);
    j[TX_V2_LEAF_IMAGE..TX_V2_CRED_IMAGE].copy_from_slice(leaf_image);
    j[TX_V2_CRED_IMAGE..TX_V2_CLAIMS_DIGEST].copy_from_slice(cred_image);
    j[TX_V2_CLAIMS_DIGEST..].copy_from_slice(claims_digest);
    j
}

/// Why a proposed v3 cut-through aggregation was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CutthroughV3Error {
    /// The transaction bytes failed canonical v2 parsing or aggregation.
    Effect(EffectError),
    /// A child journal is not a well-formed `AuthorizedTx` v2 journal for
    /// this context.
    Claim,
}

/// Check one v2 transaction child journal against its effect and images.
pub fn check_tx_claim_v2(
    claim: &[u8; AUTH_TX_V2_LEN],
    effect: &crate::effect::TxEffect,
    chain_id: &[u8; 32],
    leaf_image: &[u8; 32],
    cred_image: &[u8; 32],
) -> Result<(), CutthroughV3Error> {
    if claim[..TX_V2_CHAIN] != *AUTH_TX_V2
        || claim[TX_V2_CHAIN..TX_V2_VERSION] != *chain_id
        || claim[TX_V2_VERSION..TX_V2_DIGEST] != AUTH_TX_V2_GUEST_VERSION.to_be_bytes()
        || claim[TX_V2_DIGEST..TX_V2_LEAF_IMAGE] != effect.digest()
        || claim[TX_V2_LEAF_IMAGE..TX_V2_CRED_IMAGE] != *leaf_image
        || claim[TX_V2_CRED_IMAGE..TX_V2_CLAIMS_DIGEST] != *cred_image
    {
        return Err(CutthroughV3Error::Claim);
    }
    Ok(())
}

/// Root decision v3: cut-through aggregate two authorized transaction effects.
///
/// Each child journal must be a canonical v2 `AuthorizedTx` journal bound to
/// this chain, this leaf image, this credential image, and the effect digest
/// of the matching transaction. On success the aggregation transition (already
/// verified against Epic's pinned fixture) runs and the aggregate effect
/// digest is returned. The guest additionally verifies both child journals
/// against approved `authorized_tx_v2` receipts via the recursion syscall.
pub fn cutthrough_v3(
    tx1: &[u8],
    tx2: &[u8],
    anchors: &[Anchor],
    limits: &Limits,
    chain_id: &[u8; 32],
    leaf_image: &[u8; 32],
    cred_image: &[u8; 32],
    claim1: &[u8; AUTH_TX_V2_LEN],
    claim2: &[u8; AUTH_TX_V2_LEN],
) -> Result<[u8; 32], CutthroughV3Error> {
    let e1 = parse_v2(tx1, anchors, limits).map_err(CutthroughV3Error::Effect)?;
    let e2 = parse_v2(tx2, anchors, limits).map_err(CutthroughV3Error::Effect)?;
    check_tx_claim_v2(claim1, &e1, chain_id, leaf_image, cred_image)?;
    check_tx_claim_v2(claim2, &e2, chain_id, leaf_image, cred_image)?;
    let agg = aggregate(&[e1, e2], limits).map_err(CutthroughV3Error::Effect)?;
    Ok(agg.digest())
}

/// Canonical journal bytes for the v3 cut-through (root) receipt:
/// `tag || chain_id(32) || guest_version(u64 BE) || leaf_image(32)
///  || tx_image(32) || cred_image(32) || aggregate_digest(32)
///  || anchor_set_digest(32)`.
///
/// The three image fields pin the full guest provenance (leaf, transaction,
/// credential); the validator reconstructs the expected journal from its
/// approved images and compares byte-for-byte, so any chain proven under a
/// substituted guest image — including a rogue credential guest — is rejected
/// even though every effect-bound field still matches.
pub fn cutthrough_v3_journal(
    chain_id: &[u8; 32],
    guest_version: u64,
    leaf_image: &[u8; 32],
    tx_image: &[u8; 32],
    cred_image: &[u8; 32],
    aggregate_digest: &[u8; 32],
    anchor_set_digest: &[u8; 32],
) -> [u8; CUTTHROUGH_V3_LEN] {
    let mut j = [0u8; CUTTHROUGH_V3_LEN];
    j[..CUTTHROUGH_V3.len()].copy_from_slice(CUTTHROUGH_V3);
    j[CUTTHROUGH_V3.len()..CUTTHROUGH_V3.len() + 32].copy_from_slice(chain_id);
    let ver = CUTTHROUGH_V3.len() + 32;
    j[ver..ver + 8].copy_from_slice(&guest_version.to_be_bytes());
    let leaf = ver + 8;
    j[leaf..leaf + 32].copy_from_slice(leaf_image);
    let tx = leaf + 32;
    j[tx..tx + 32].copy_from_slice(tx_image);
    let cred = tx + 32;
    j[cred..cred + 32].copy_from_slice(cred_image);
    let agg = cred + 32;
    j[agg..agg + 32].copy_from_slice(aggregate_digest);
    j[agg + 32..].copy_from_slice(anchor_set_digest);
    j
}
