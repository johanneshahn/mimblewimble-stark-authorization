//! BLAKE2b (RFC 7693) without key or personalization, variable digest length.
//!
//! Matches the exact configuration Epic uses for canonical transaction
//! hashing (`blake2-rfc` 0.2.18, `Blake2b::new(len)`), so this module can
//! reproduce Epic's ordering hashes inside the STARK logic. Single-shot,
//! output-parameter style, no allocation, `no_std`-safe.

/// BLAKE2b initialization vector (SHA-512 IV).
const IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

/// Round constants: word permutation schedule (RFC 7693, section 2.7).
/// Rounds 10 and 11 reuse SIGMA[0] and SIGMA[1].
const SIGMA: [[u8; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

/// The BLAKE2b mixing function G on quarter positions (a, b, c, d).
fn g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

/// One 128-byte block compression over the chaining state `h`.
fn compress(h: &mut [u64; 8], t: u128, block: &[u8; 128], last: bool) {
    let mut m = [0u64; 16];
    for (i, word) in m.iter_mut().enumerate() {
        *word = u64::from_le_bytes(block[i * 8..i * 8 + 8].try_into().unwrap());
    }
    let mut v = [0u64; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&IV);
    v[12] ^= t as u64;
    v[13] ^= (t >> 64) as u64;
    if last {
        v[14] = !v[14];
    }
    for round in 0..12 {
        let s = &SIGMA[round];
        g(&mut v, 0, 4, 8, 12, m[s[0] as usize], m[s[1] as usize]);
        g(&mut v, 1, 5, 9, 13, m[s[2] as usize], m[s[3] as usize]);
        g(&mut v, 2, 6, 10, 14, m[s[4] as usize], m[s[5] as usize]);
        g(&mut v, 3, 7, 11, 15, m[s[6] as usize], m[s[7] as usize]);
        g(&mut v, 0, 5, 10, 15, m[s[8] as usize], m[s[9] as usize]);
        g(&mut v, 1, 6, 11, 12, m[s[10] as usize], m[s[11] as usize]);
        g(&mut v, 2, 7, 8, 13, m[s[12] as usize], m[s[13] as usize]);
        g(&mut v, 3, 4, 9, 14, m[s[14] as usize], m[s[15] as usize]);
    }
    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

/// Streaming state for one-shot digests. Kept internal; `digest` is the API.
struct State {
    h: [u64; 8],
    t: u128,
    buf: [u8; 128],
    buflen: usize,
}

impl State {
    fn new(out_len: usize) -> Self {
        let mut h = IV;
        // Parameter block: no key (0), digest length out_len.
        h[0] ^= 0x0101_0000 ^ (out_len as u64);
        State { h, t: 0, buf: [0; 128], buflen: 0 }
    }

    fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.buflen == 128 {
                self.t += 128;
                compress(&mut self.h, self.t, &self.buf, false);
                self.buflen = 0;
            }
            let take = (128 - self.buflen).min(data.len());
            self.buf[self.buflen..self.buflen + take].copy_from_slice(&data[..take]);
            self.buflen += take;
            data = &data[take..];
        }
    }

    fn finish(mut self, out: &mut [u8]) {
        self.t += self.buflen as u128;
        for byte in &mut self.buf[self.buflen..] {
            *byte = 0;
        }
        compress(&mut self.h, self.t, &self.buf, true);
        let mut stream = [0u8; 64];
        for (i, word) in self.h.iter().enumerate() {
            stream[i * 8..i * 8 + 8].copy_from_slice(&word.to_le_bytes());
        }
        out.copy_from_slice(&stream[..out.len()]);
    }
}

/// One-shot BLAKE2b digest: `out_len` bytes (1..=64) of `data` into `out`.
/// Panics if `out_len` is out of range or `out` is not exactly `out_len` long.
pub fn digest(out_len: usize, data: &[u8], out: &mut [u8]) {
    assert!((1..=64).contains(&out_len), "blake2b digest length must be 1..=64");
    assert_eq!(out.len(), out_len, "output buffer length mismatch");
    let mut state = State::new(out_len);
    state.update(data);
    state.finish(out);
}
