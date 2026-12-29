//! Task 5: simulated consensus direct block import.
//!
//! The validator below is the research reference for how a full node could
//! enforce proof-of-knowledge authorization for protected spends from the
//! contents of a *finalized block* alone — no mempool history, no leaf
//! receipts, no trust in the guest's own output. Every check is reconstructed
//! from the published candidate data (two finalized transactions plus the
//! published aggregate effect) and authenticated external state.
//!
//! This file is intentionally self-contained (no `use super::*`) so the
//! integration test `tests/direct_import.rs` can include it via `#[path]`
//! and exercise exactly the code the `cutthrough-validate` demo runs.
//!
//! Research prototype only: not consensus code, not production-ready. Known
//! gaps (journal without block height / prev hash, ...) are documented in
//! `research/stark/README.md`. The anchor-set binding gap was closed by the
//! v2 root journal (trailing `anchor_set_digest`).
//!
//! The validator enforces either receipt chain via [`Context::tier`]: the
//! fused chain (`Tier::Fused`, v2 root journal) or the credential-split
//! chain (`Tier::Split`, v3 root journal pinning the credential image).

use bincode::Options;
use epic_stark_logic::{anchor_set_digest, cutthrough_journal, cutthrough_v3_journal};
use epic_stark_logic::effect::{aggregate, parse_v2, Anchor, EffectError, Limits};
use risc0_zkp::verify::VerificationError;
use risc0_zkvm::sha::{Impl, Sha256};
use risc0_zkvm::{Digest, InnerReceipt, Receipt};
use std::collections::HashSet;
use std::fmt;

/// Maximum receipt wire size the validator will parse (1 MiB). The current
/// root receipt is ~224 kB; the cap leaves headroom for larger blocks.
pub const MAX_PROOF_BYTES: usize = 1 << 20;

/// Which receipt chain the node enforces. The fused chain folds credential
/// knowledge into the leaf guest; the credential-split chain runs a separate
/// `auth_credential` guest whose image is pinned in the root journal.
///
/// The host binary constructs both variants; the fused test binary includes
/// this module but only constructs `Fused`, hence the `allow`.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tier {
    /// Fused chain: root from `cutthrough` (v2 journal, no credential image).
    Fused,
    /// Credential-split chain: root from `cutthrough_v3` (v3 journal pins the
    /// credential guest image).
    Split,
}

/// Network context the statement is bound to.
#[derive(Clone, Copy, Debug)]
pub struct Context {
    pub chain_id: [u8; 32],
    pub guest_version: u64,
    pub tier: Tier,
}

/// Candidate block data published by the proposer: two finalized
/// transactions and the published aggregate (post cut-through) effect.
#[derive(Clone, Debug)]
pub struct FinalEffect {
    pub tx1: Vec<u8>,
    pub tx2: Vec<u8>,
    pub aggregate: Vec<u8>,
}

/// Stand-in for authenticated external state: protected output records
/// (`features(1) || C(33) || P(64)`), looked up by their leading 34 bytes.
/// In production this would be the node's authenticated UTXO/anchor state.
#[derive(Clone, Debug, Default)]
pub struct AuthenticatedUtxos {
    pub records: Vec<[u8; 98]>,
}

impl AuthenticatedUtxos {
    pub fn anchors(&self) -> Vec<Anchor> {
        self.records.iter().map(|r| Anchor { record: *r }).collect()
    }
}

/// Approved succinct STARK image IDs for this import. Only these exact
/// programs may produce an acceptable receipt.
#[derive(Clone, Copy, Debug)]
pub struct ApprovedImages {
    pub leaf: Digest,
    pub tx: Digest,
    pub root: Digest,
    /// Approved credential guest image. Split tier only; the fused tier sets
    /// `Digest::ZERO` and never reads it.
    pub credential: Digest,
}

/// Classification of protected inputs before cut-through. Each key is the
/// canonical record key `features(1) || C(33)`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reconstruction {
    /// Inputs whose `(features, C)` is not produced by any transaction in
    /// the block: genuine external spends entering the UTXO set.
    pub external: Vec<[u8; 34]>,
    /// Inputs whose `(features, C)` is produced by another transaction in
    /// the block: cut-through intermediates. They vanished from the wire but
    /// are proven authorized by the leaf receipts folded into the root.
    pub intermediate: Vec<[u8; 34]>,
}

/// Why a candidate import was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValidationError {
    /// Proof exceeds the size cap or is not a valid receipt encoding.
    ProofFormat,
    /// Proof is not a succinct STARK receipt (no fake / Groth16).
    ReceiptType,
    /// Receipt is not bound to an approved image ID.
    Image,
    /// Receipt does not attest to the approved statement: journal bytes,
    /// image-bound claim, or proof integrity.
    Journal,
    /// A candidate transaction effect is not canonically valid.
    Effect,
    /// The published aggregate does not match the cut-through of the
    /// candidate transactions (lost or altered transaction effect).
    Aggregate,
    /// Authenticated state does not cover every protected input (hidden
    /// intermediate spend, missing anchor, duplicate substitution).
    Coverage,
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::ProofFormat => "proof exceeds the size limit or is not a valid receipt encoding",
            Self::ReceiptType => "proof is not a succinct STARK receipt",
            Self::Image => "receipt is not bound to an approved image ID",
            Self::Journal => {
                "receipt does not attest to the approved statement (journal, claim, or integrity)"
            }
            Self::Effect => "candidate transaction effect is not canonically valid",
            Self::Aggregate => {
                "published aggregate does not match the cut-through of the candidate transactions"
            }
            Self::Coverage => "authenticated state does not cover every protected input",
        };
        f.write_str(msg)
    }
}

impl std::error::Error for ValidationError {}

/// Bounded receipt codec: fixed-width integers, hard size cap, and no
/// trailing bytes — the validator never trusts the caller's parse.
fn codec() -> impl Options {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(MAX_PROOF_BYTES as u64)
        .reject_trailing_bytes()
}

/// Canonical record key `features(1) || C(33)`.
fn key(features: u8, commitment: &[u8; 33]) -> [u8; 34] {
    let mut k = [0u8; 34];
    k[0] = features;
    k[1..].copy_from_slice(commitment);
    k
}

/// `Digest::as_bytes()` yields `&[u8]`; the journal builders want `&[u8; 32]`.
fn digest32(d: &Digest) -> &[u8; 32] {
    d.as_bytes().try_into().expect("digest is 32 bytes")
}

fn parse_error(e: EffectError) -> ValidationError {
    match e {
        // A record the node cannot authenticate is a coverage failure, not
        // a malformed-effect failure: the wire bytes may be perfectly valid.
        EffectError::MissingAnchor => ValidationError::Coverage,
        _ => ValidationError::Effect,
    }
}

/// Pure reconstruction (no receipts): re-derive the aggregate from the two
/// candidate transactions under cut-through, require byte equality with the
/// published aggregate, and classify every pre-cut protected input as
/// external or cut-through intermediate.
pub fn reconstruct(
    final_effect: &FinalEffect,
    authenticated_utxos: &AuthenticatedUtxos,
) -> Result<Reconstruction, ValidationError> {
    let limits = Limits::default();
    let anchors = authenticated_utxos.anchors();
    let t1 = parse_v2(&final_effect.tx1, &anchors, &limits).map_err(parse_error)?;
    let t2 = parse_v2(&final_effect.tx2, &anchors, &limits).map_err(parse_error)?;

    // Output keys produced inside the block (union of both transactions).
    let produced: HashSet<(u8, [u8; 33])> = t1
        .outputs
        .iter()
        .chain(t2.outputs.iter())
        .map(|o| (o.features, o.commitment))
        .collect();

    // Classify every pre-cut input before the effects are consumed.
    let mut external: Vec<[u8; 34]> = Vec::new();
    let mut intermediate: Vec<[u8; 34]> = Vec::new();
    for i in t1.inputs.iter().chain(t2.inputs.iter()) {
        let k = key(i.features, &i.commitment);
        if produced.contains(&(i.features, i.commitment)) {
            intermediate.push(k);
        } else {
            external.push(k);
        }
    }

    // Re-derive the aggregate the way the aggregator does, then require the
    // published bytes to match exactly: a lost or altered kernel/fee/offset
    // or a forged cut pair fails here.
    let agg = aggregate(&[t1, t2], &limits).map_err(|_| ValidationError::Aggregate)?;
    if agg.to_bytes() != final_effect.aggregate {
        return Err(ValidationError::Aggregate);
    }

    // Belt-and-suspenders cross-checks (the aggregator already guarantees
    // these; a mismatch would mean classifier and aggregator disagree).
    let mut kept: Vec<[u8; 34]> = agg
        .inputs
        .iter()
        .map(|i| key(i.features, &i.commitment))
        .collect();
    let mut ext = external.clone();
    kept.sort();
    ext.sort();
    if kept != ext {
        return Err(ValidationError::Aggregate);
    }
    if kept.iter().any(|k| {
        produced
            .contains(&(k[0], k[1..].try_into().expect("commitment is 33 bytes")))
    }) {
        return Err(ValidationError::Aggregate);
    }

    external.sort();
    intermediate.sort();
    Ok(Reconstruction {
        external,
        intermediate,
    })
}

/// Simulated consensus direct block import.
///
/// Validates a candidate block against the approved statement without any
/// mempool state or leaf receipts: the single root receipt must attest to the
/// exact finalized transactions and the exact published aggregate, and the
/// pure reconstruction must confirm that cut-through only removed inputs
/// that are proven authorized inside the block.
pub fn validate_candidate(
    context: &Context,
    final_effect: &FinalEffect,
    receipt_wire: &[u8],
    authenticated_utxos: &AuthenticatedUtxos,
    approved_images: &ApprovedImages,
) -> Result<(), ValidationError> {
    // (1) Bounded parse: size cap, strict codec, succinct STARK only.
    if receipt_wire.len() > MAX_PROOF_BYTES {
        return Err(ValidationError::ProofFormat);
    }
    let receipt: Receipt = codec()
        .deserialize(receipt_wire)
        .map_err(|_| ValidationError::ProofFormat)?;
    if !matches!(receipt.inner, InnerReceipt::Succinct(_)) {
        return Err(ValidationError::ReceiptType);
    }

    // (2) Reconstruct the approved statement from public data only: the
    // journal pins chain, guest version, the approved leaf/tx images,
    // SHA-256 of the candidate aggregate bytes, and the digest of the
    // node's own authenticated anchor set. The last field is what binds the
    // receipt to *these* anchors: a receipt proven under an extended or
    // substituted anchor set computes a different digest here and is
    // rejected, even though every P-blind field still matches. The split
    // tier additionally pins the approved credential guest image, so a chain
    // forged under an unapproved credential program computes a different
    // journal and is rejected here.
    let agg_digest = Impl::hash_bytes(&final_effect.aggregate);
    let anchor_digest = anchor_set_digest(&authenticated_utxos.records);
    let expected = match context.tier {
        Tier::Fused => cutthrough_journal(
            &context.chain_id,
            context.guest_version,
            digest32(&approved_images.leaf),
            digest32(&approved_images.tx),
            digest32(&agg_digest),
            &anchor_digest,
        ),
        Tier::Split => cutthrough_v3_journal(
            &context.chain_id,
            context.guest_version,
            digest32(&approved_images.leaf),
            digest32(&approved_images.tx),
            digest32(&approved_images.credential),
            digest32(&agg_digest),
            &anchor_digest,
        )
        .to_vec(),
    };

    // (3) The receipt must attest to exactly that statement. Journal equality
    // first (so a tampered journal is reported as Journal, not as an image
    // substitution), then the full proof verification. The claim binds image
    // ID plus journal digest, so a ClaimDigestMismatch at this point can only
    // mean the receipt was proven under a different program.
    if receipt.journal.bytes != expected {
        return Err(ValidationError::Journal);
    }
    receipt.verify(approved_images.root).map_err(|e| match e {
        VerificationError::ClaimDigestMismatch { .. } => ValidationError::Image,
        _ => ValidationError::Journal,
    })?;

    // (4) Pure effect reconstruction: cut-through correctness and coverage.
    reconstruct(final_effect, authenticated_utxos)?;
    Ok(())
}
