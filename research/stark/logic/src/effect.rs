//! Strict research parser, aggregator and canonicalizer for Epic protocol-v2
//! transactions.
//!
//! This module does **not** implement consensus. It reproduces the exact wire
//! format and ordering semantics of the pinned Epic core (`aggregate`,
//! `cut_through`, `verify_sorted_and_unique`) so that a STARK proof can bind
//! a published aggregated block to the individual transactions that formed
//! it, even after cut-through removed intermediate outputs.
//!
//! Public anchor `P` is not on the wire; it is authenticated external state.
//! `parse_v2` therefore takes an anchor list keyed by `(features, commitment)`
//! (the first 34 bytes of each 98-byte protected record).

use alloc::vec::Vec;
use core::cmp::Ordering;
use hex_literal::hex;
use sha2::{Digest, Sha256};

use crate::blake2b;

/// Epic's maximum range proof payload size (`ser::MAX_PROOF_SIZE`).
pub const MAX_PROOF_SIZE: usize = 5134;

/// secp256k1 group order, big-endian. Offsets must be canonical (< n).
const GROUP_ORDER_N: [u8; 32] =
    hex!("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");

/// Offset canonicality: the 256-bit big-endian value must be < n.
fn is_canonical_offset(offset: &[u8; 32]) -> bool {
    for i in 0..32 {
        match offset[i].cmp(&GROUP_ORDER_N[i]) {
            Ordering::Less => return true,
            Ordering::Greater => return false,
            Ordering::Equal => continue,
        }
    }
    false // equal to n -> not canonical
}

/// BLAKE2B-256 over `features(1) || commitment(33)`, Epic's canonical record hash.
fn record_hash(preimage: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    blake2b::digest(32, preimage, &mut out);
    out
}

/// Epic's `KernelFeatures::write` in hash mode (always v1): tag, fee, lock,
/// excess, signature. A v2 Plain wire kernel is 106 bytes; its hash preimage
/// is 114 bytes with the v1 layout (unused lock field = 0).
pub fn kernel_hash(wire: &[u8]) -> [u8; 32] {
    assert_eq!(wire.len(), 106, "v2 Plain kernel wire must be 106 bytes");
    assert_eq!(wire[0], 0, "only Plain kernels are supported");
    let mut preimage = [0u8; 114];
    preimage[0] = wire[0];
    preimage[1..9].copy_from_slice(&wire[1..9]); // fee
    // preimage[9..17] stays zero: unused v1 lock field.
    preimage[17..].copy_from_slice(&wire[9..]); // excess + signature
    record_hash(&preimage)
}

/// Authenticated immutable output anchor: `features(1) || C(33) || P(64)`,
/// where `P = SHA512(domain || sk || i)` is 64 bytes.
/// The public `P` is not on the wire; nodes keep it in authenticated external
/// state and look records up by the leading `features || C` bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Anchor {
    pub record: [u8; 98],
}

impl Anchor {
    fn key(&self) -> &[u8] {
        &self.record[..34]
    }
    fn anchor(&self) -> &[u8; 64] {
        self.record[34..].try_into().unwrap()
    }
}

/// Bounds for parsed record counts (research limits; see spec section 6).
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_inputs: u64,
    pub max_outputs: u64,
    pub max_kernels: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_inputs: 64,
            max_outputs: 64,
            max_kernels: 64,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EffectError {
    Truncated,
    TrailingBytes,
    CountTooLarge,
    UnsupportedOutputFeature,
    UnsupportedKernelFeature,
    ProofTooLong,
    NonCanonicalOffset,
    NotSorted,
    MissingAnchor,
    /// Equal adjacent canonical hashes (Epic's `DuplicateError`).
    Duplicate,
    AnchorMismatch,
}

fn lookup_anchor<'a>(anchors: &'a [Anchor], key: &[u8]) -> Option<&'a [u8; 64]> {
    anchors
        .iter()
        .find(|a| a.key() == key)
        .map(|a| a.anchor())
}

/// A wire input record plus its resolved anchor `P`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputRecord {
    pub features: u8,
    pub commitment: [u8; 33],
    pub anchor: [u8; 64],
}

impl InputRecord {
    fn key(&self) -> (u8, [u8; 33]) {
        (self.features, self.commitment)
    }
    pub fn hash(&self) -> [u8; 32] {
        let mut preimage = [0u8; 34];
        preimage[0] = self.features;
        preimage[1..].copy_from_slice(&self.commitment);
        record_hash(&preimage)
    }
}

/// A wire output record (proof payload only; the u64 length prefix is added by
/// `to_bytes`) plus its resolved anchor `P`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutputRecord {
    pub features: u8,
    pub commitment: [u8; 33],
    pub proof: Vec<u8>,
    pub anchor: [u8; 64],
}

impl OutputRecord {
    fn key(&self) -> (u8, [u8; 33]) {
        (self.features, self.commitment)
    }
    /// Epic hashes outputs without the range proof (Hash serialization mode).
    pub fn hash(&self) -> [u8; 32] {
        let mut preimage = [0u8; 34];
        preimage[0] = self.features;
        preimage[1..].copy_from_slice(&self.commitment);
        record_hash(&preimage)
    }
}

/// One transaction effect: offset, inputs, outputs, kernel wire bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxEffect {
    pub offset: [u8; 32],
    pub inputs: Vec<InputRecord>,
    pub outputs: Vec<OutputRecord>,
    pub kernels: Vec<Vec<u8>>,
}

impl TxEffect {
    /// Canonical v2 wire serialization (identical layout to the parser input).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.offset);
        out.extend_from_slice(&(self.inputs.len() as u64).to_be_bytes());
        out.extend_from_slice(&(self.outputs.len() as u64).to_be_bytes());
        out.extend_from_slice(&(self.kernels.len() as u64).to_be_bytes());
        for i in &self.inputs {
            out.push(i.features);
            out.extend_from_slice(&i.commitment);
        }
        for o in &self.outputs {
            out.push(o.features);
            out.extend_from_slice(&o.commitment);
            out.extend_from_slice(&(o.proof.len() as u64).to_be_bytes());
            out.extend_from_slice(&o.proof);
        }
        for k in &self.kernels {
            out.extend_from_slice(k);
        }
        out
    }

    /// SHA-256 over the canonical wire bytes (binding digest for receipts).
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(&self.to_bytes()).into()
    }
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], EffectError> {
        let end = self.pos.checked_add(n).ok_or(EffectError::Truncated)?;
        if end > self.data.len() {
            return Err(EffectError::Truncated);
        }
        let s = &self.data[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn u64(&mut self) -> Result<u64, EffectError> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
}

/// Strict parser for canonical Epic protocol-v2 transaction bytes.
///
/// Enforces: canonical offset, counts within `limits`, Plain-only features,
/// proof size <= `MAX_PROOF_SIZE`, every record resolvable to an anchor,
/// non-decreasing BLAKE2B-256 order with no duplicates (Epic's
/// `verify_sorted_and_unique`), and no trailing bytes.
pub fn parse_v2(bytes: &[u8], anchors: &[Anchor], limits: &Limits) -> Result<TxEffect, EffectError> {
    let mut r = Reader { data: bytes, pos: 0 };
    let offset: [u8; 32] = r.take(32)?.try_into().unwrap();
    if !is_canonical_offset(&offset) {
        return Err(EffectError::NonCanonicalOffset);
    }
    let n_in = r.u64()?;
    let n_out = r.u64()?;
    let n_k = r.u64()?;
    if n_in > limits.max_inputs || n_out > limits.max_outputs || n_k > limits.max_kernels {
        return Err(EffectError::CountTooLarge);
    }
    let n_in = usize::try_from(n_in).map_err(|_| EffectError::CountTooLarge)?;
    let n_out = usize::try_from(n_out).map_err(|_| EffectError::CountTooLarge)?;
    let n_k = usize::try_from(n_k).map_err(|_| EffectError::CountTooLarge)?;

    let mut inputs = Vec::with_capacity(n_in);
    for _ in 0..n_in {
        let rec = r.take(34)?;
        let features = rec[0];
        if features != 0 {
            return Err(EffectError::UnsupportedOutputFeature);
        }
        let commitment: [u8; 33] = rec[1..].try_into().unwrap();
        let anchor = *lookup_anchor(anchors, rec).ok_or(EffectError::MissingAnchor)?;
        inputs.push(InputRecord { features, commitment, anchor });
    }

    let mut outputs = Vec::with_capacity(n_out);
    for _ in 0..n_out {
        let rec = r.take(34)?;
        let features = rec[0];
        if features != 0 {
            return Err(EffectError::UnsupportedOutputFeature);
        }
        let commitment: [u8; 33] = rec[1..].try_into().unwrap();
        let plen = r.u64()?;
        if plen > MAX_PROOF_SIZE as u64 {
            return Err(EffectError::ProofTooLong);
        }
        let proof = r.take(plen as usize)?.to_vec();
        let anchor = *lookup_anchor(anchors, rec).ok_or(EffectError::MissingAnchor)?;
        outputs.push(OutputRecord { features, commitment, proof, anchor });
    }

    let mut kernels = Vec::with_capacity(n_k);
    for _ in 0..n_k {
        let tag = r.take(1)?[0];
        if tag != 0 {
            // Coinbase (1) and HeightLocked (2) are deferred; Plain (0) only.
            return Err(EffectError::UnsupportedKernelFeature);
        }
        let mut wire = Vec::with_capacity(106);
        wire.push(0u8);
        let fee = r.u64()?;
        wire.extend_from_slice(&fee.to_be_bytes());
        wire.extend_from_slice(r.take(33 + 64)?);
        kernels.push(wire);
    }

    if r.pos != bytes.len() {
        return Err(EffectError::TrailingBytes);
    }

    check_sorted(&inputs, |i| i.hash())?;
    check_sorted(&outputs, |o| o.hash())?;
    check_sorted(&kernels, |k| kernel_hash(k))?;

    Ok(TxEffect { offset, inputs, outputs, kernels })
}

/// Non-decreasing BLAKE2B-256 order; equal adjacent hashes are duplicates
/// (exactly Epic's `verify_sorted_and_unique` semantics).
fn check_sorted<T>(items: &[T], hash: impl Fn(&T) -> [u8; 32]) -> Result<(), EffectError> {
    let mut prev: Option<[u8; 32]> = None;
    for it in items {
        let h = hash(it);
        if let Some(p) = prev {
            match h.cmp(&p) {
                Ordering::Less => return Err(EffectError::NotSorted),
                Ordering::Equal => return Err(EffectError::Duplicate),
                Ordering::Greater => {}
            }
        }
        prev = Some(h);
    }
    Ok(())
}

/// Aggregate tx effects the way Epic's `aggregate` + `cut_through` do:
/// merge records, enforce anchor consistency, sort into canonical
/// BLAKE2B-256 order, reject duplicates, and cut through matching
/// (features, C) input/output pairs (intermediate outputs vanish).
/// The offset becomes the group-order sum of the effect offsets.
pub fn aggregate(effects: &[TxEffect], limits: &Limits) -> Result<TxEffect, EffectError> {
    let mut inputs: Vec<InputRecord> = Vec::new();
    let mut outputs: Vec<OutputRecord> = Vec::new();
    let mut kernels: Vec<Vec<u8>> = Vec::new();
    let mut offsets: Vec<[u8; 32]> = Vec::new();
    for e in effects {
        inputs.extend(e.inputs.iter().cloned());
        outputs.extend(e.outputs.iter().cloned());
        kernels.extend(e.kernels.iter().cloned());
        offsets.push(e.offset);
    }
    if inputs.len() as u64 > limits.max_inputs
        || outputs.len() as u64 > limits.max_outputs
        || kernels.len() as u64 > limits.max_kernels
    {
        return Err(EffectError::CountTooLarge);
    }

    // Canonical order: BLAKE2B-256 ascending (Epic sorts with sort_unstable).
    inputs.sort_by(|a, b| a.hash().cmp(&b.hash()));
    outputs.sort_by(|a, b| a.hash().cmp(&b.hash()));
    kernels.sort_by(|a, b| kernel_hash(a).cmp(&kernel_hash(b)));

    // Equal adjacent canonical hashes are duplicates. Within each list,
    // equal hash <=> equal (features, C) unless a hash collision occurred,
    // which we also treat as duplicates (strict research posture).
    check_sorted(&inputs, |i| i.hash())?;
    check_sorted(&outputs, |o| o.hash())?;
    check_sorted(&kernels, |k| kernel_hash(k))?;

    // Cut-through: matching (features, C) pairs cancel; their anchors must
    // agree everywhere (same protected output, same public P).
    let mut kept_inputs = Vec::with_capacity(inputs.len());
    let mut kept_outputs = Vec::with_capacity(outputs.len());
    let (mut i, mut o) = (0usize, 0usize);
    while i < inputs.len() && o < outputs.len() {
        match inputs[i].key().cmp(&outputs[o].key()) {
            Ordering::Less => {
                kept_inputs.push(inputs[i].clone());
                i += 1;
            }
            Ordering::Greater => {
                kept_outputs.push(outputs[o].clone());
                o += 1;
            }
            Ordering::Equal => {
                if inputs[i].anchor != outputs[o].anchor {
                    return Err(EffectError::AnchorMismatch);
                }
                i += 1;
                o += 1;
            }
        }
    }
    kept_inputs.extend_from_slice(&inputs[i..]);
    kept_outputs.extend_from_slice(&outputs[o..]);

    Ok(TxEffect {
        offset: sum_offsets(&offsets),
        inputs: kept_inputs,
        outputs: kept_outputs,
        kernels,
    })
}

/// Sum 256-bit big-endian offsets modulo the secp256k1 group order.
pub fn sum_offsets(offsets: &[[u8; 32]]) -> [u8; 32] {
    let mut acc = [0u8; 32];
    for o in offsets {
        acc = add_mod_order(&acc, o);
    }
    acc
}

/// 256-bit addition with one modular reduction. Inputs and result are < n,
/// so the true sum is < 2n and at most one subtraction of n is needed
/// (after normalizing a 2^256 carry via 2^256 mod n).
fn add_mod_order(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    // 2^256 mod n, big-endian.
    const TWO256_MOD_N: [u8; 32] =
        hex!("000000000000000000000000000000014551231950B75FC4402DA1732FC9BEBF");
    let mut sum = [0u64; 4];
    let mut carry = 0u64;
    for i in (0..4).rev() {
        let av = u64::from_be_bytes(a[i * 8..i * 8 + 8].try_into().unwrap());
        let bv = u64::from_be_bytes(b[i * 8..i * 8 + 8].try_into().unwrap());
        let s = av as u128 + bv as u128 + carry as u128;
        sum[i] = s as u64;
        carry = (s >> 64) as u64;
    }
    if carry == 1 {
        // true_sum = 2^256 + low with low < n (since true_sum < 2n), so
        // residue = true_sum - n = (2^256 mod n) + low, which cannot wrap.
        let mut carry2 = 0u64;
        for i in (0..4).rev() {
            let kv = u64::from_be_bytes(TWO256_MOD_N[i * 8..i * 8 + 8].try_into().unwrap());
            let s = sum[i] as u128 + kv as u128 + carry2 as u128;
            sum[i] = s as u64;
            carry2 = (s >> 64) as u64;
        }
        debug_assert_eq!(carry2, 0, "low < n guarantees no second carry");
    }
    // Now sum < 2n: subtract n once if needed.
    if !less_than_n(&sum) {
        subtract_n(&mut sum);
    }
    limb_bytes(&sum)
}

fn limb_bytes(sum: &[u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..i * 8 + 8].copy_from_slice(&sum[i].to_be_bytes());
    }
    out
}

fn less_than_n(sum: &[u64; 4]) -> bool {
    let bytes = limb_bytes(sum);
    is_canonical_offset(&bytes)
}

fn subtract_n(sum: &mut [u64; 4]) {
    // sum - n, with n's limbs; sum >= n guaranteed by the caller.
    let n_limbs = [
        u64::from_be_bytes(GROUP_ORDER_N[0..8].try_into().unwrap()),
        u64::from_be_bytes(GROUP_ORDER_N[8..16].try_into().unwrap()),
        u64::from_be_bytes(GROUP_ORDER_N[16..24].try_into().unwrap()),
        u64::from_be_bytes(GROUP_ORDER_N[24..32].try_into().unwrap()),
    ];
    let mut borrow = 0u64;
    for i in (0..4).rev() {
        let (d, b1) = sum[i].overflowing_sub(n_limbs[i]);
        let (d, b2) = d.overflowing_sub(borrow);
        sum[i] = d;
        borrow = u64::from(b1) + u64::from(b2);
    }
    debug_assert_eq!(borrow, 0, "subtraction underflowed");
}
