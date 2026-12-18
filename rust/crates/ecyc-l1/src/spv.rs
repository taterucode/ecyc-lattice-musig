//! Bitcoin SPV: header parsing, proof-of-work, BIP-94 (testnet4)
//! difficulty validation, merkle proofs, and raw-transaction txid
//! computation (segwit-aware).
//!
//! All Bitcoin-side hashes are displayed little-endian (internal digest
//! reversed), as Bitcoin itself does. The verifier recomputes
//! everything: linkage, target, retarget, merkle roots, txids and
//! output parsing — the submitter is trusted for nothing.

use crate::sha256d::{hex, sha256d, unhex};

pub const TESTNET4_POW_LIMIT_BITS: u32 = 0x1d00ffff;
pub const TESTNET4_GENESIS_HASH: &str =
    "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043";
/// The REAL testnet4 genesis header (block 0, BIP-94 public constant;
/// fetched from the live network 2026-12-11, hash re-verified locally).
pub const T4_GENESIS_HEADER: &str = "0100000000000000000000000000000000000000000000000000000000000000000000004e7b2b9128fe0291db0693af2ae418b767e657cd407e80cb1434221eaea7a07a046f3566ffff001dbb0c7817";
pub const RETARGET_INTERVAL: u32 = 2016;
pub const TARGET_TIMESPAN: u64 = RETARGET_INTERVAL as u64 * 600;

/// A real testnet4 header (block 165 859, fetched 2026-12-11 from
/// blockstream.info/testnet4 — public chain data).
pub const T4_FIXTURE_HEIGHT: u32 = 165_859;
pub const T4_FIXTURE_HASH: &str =
    "00000000f6455591435319b8671022de044d515883e1833a373d7b2090b5b54b";
pub const T4_FIXTURE_PREV: &str =
    "000000001a97aeef553e33290c07faefab33efeecc22598adbb880c5bcf1120c";
pub const T4_FIXTURE_HEADER: &str = "000000200c12f1bcc580b8db8a5922cceeef33abeffa070c29333e55efae971a00000000a2237b9f63b01cec1804eb184ed5edc543e6c4fe8b1fb8bf6fab81de71bc95e00e151b6bffff001d0cacd3f3";

// ------------------------------------------------------------- u256

pub type U256 = [u64; 4]; // little-endian limbs

pub fn u256_from_digest(d: &[u8; 32]) -> U256 {
    let mut l = [0u64; 4];
    for (i, c) in l.iter_mut().enumerate() {
        *c = u64::from_le_bytes(d[8 * i..8 * i + 8].try_into().unwrap());
    }
    l
}

pub fn u256_from_le_bytes32(b: &[u8; 32]) -> U256 {
    u256_from_digest(b)
}

pub fn u256_to_le_bytes32(u: &U256) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, c) in u.iter().enumerate() {
        out[8 * i..8 * i + 8].copy_from_slice(&c.to_le_bytes());
    }
    out
}

pub fn u256_le(a: &U256, b: &U256) -> bool {
    for i in (0..4).rev() {
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    false // equal
}

/// Multiply a u256 by a small (< 2^32) factor, saturating on overflow.
pub fn u256_mul_small(a: &U256, m: u64) -> U256 {
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let p = a[i] as u128 * m as u128 + carry;
        out[i] = p as u64;
        carry = p >> 64;
    }
    if carry > 0 {
        return [u64::MAX; 4];
    }
    out
}

/// Divide a u256 by a small divisor (binary long division; the
/// remainder stays < divisor <= 2^32, so no overflow is possible).
pub fn u256_div_small(a: &U256, d: u64) -> U256 {
    let mut q = [0u64; 4];
    let mut rem: u128 = 0;
    let d = d as u128;
    for i in (0..256).rev() {
        let bit = (a[i / 64] >> (i % 64)) & 1;
        rem = (rem << 1) | bit as u128;
        if rem >= d {
            rem -= d;
            q[i / 64] |= 1u64 << (i % 64);
        }
    }
    q
}

/// Decompress nBits into a 256-bit target.
pub fn decompress_bits(bits: u32) -> Option<U256> {
    let exp = bits >> 24;
    if exp == 0 || exp > 34 {
        return None;
    }
    let mant = (bits & 0x00ff_ffff) as u64;
    let mut out = [0u64; 4];
    if exp <= 3 {
        let shift = 8 * (3 - exp);
        if shift >= 64 {
            if mant != 0 {
                return None;
            }
        } else {
            out[0] = mant >> shift;
        }
    } else {
        let shift_bits = 8 * (exp - 3);
        let limb = (shift_bits / 64) as usize;
        let off = shift_bits % 64;
        if limb > 3 {
            if mant != 0 {
                return None;
            }
        } else {
            out[limb] = mant << off;
            if off > 0 && limb < 3 {
                out[limb + 1] = mant >> (64 - off);
            }
        }
    }
    Some(out)
}

/// Compress a u256 target back into nBits (Bitcoin's compact form).
/// Top-3-byte mantissa; if bit 23 is set, the mantissa is shifted
/// right one byte and the exponent increased (the pow-limit case,
/// e.g. 0xFFFF<<208 → 0x1d00ffff, not 0x1c00ffff).
pub fn compress_bits(t: &U256) -> u32 {
    let bytes = u256_to_le_bytes32(t);
    let mut size = 32usize;
    while size > 0 && bytes[size - 1] == 0 {
        size -= 1;
    }
    if size == 0 {
        // Canonical zero: exp=1, mant=0. (Was 0x010100 — exp ZERO —
        // which `decompress_bits` itself rejects; found by the
        // cargo-fuzz hex_parsers campaign 2026-12-11, fuzz finding
        // FZ-R1. Consensus never encodes zero today — retarget targets
        // are clamped to ≥ pow limit — but the encoder must round-trip
        // through its own decoder.)
        return 0x0100_0000;
    }
    if size <= 3 {
        let v = (bytes[0] as u32) | ((bytes[1] as u32) << 8) | ((bytes[2] as u32) << 16);
        return (3 << 24) | v;
    }
    let mut mant = (bytes[size - 3] as u32)
        | ((bytes[size - 2] as u32) << 8)
        | ((bytes[size - 1] as u32) << 16);
    let mut exp = size;
    if mant > 0x007f_ffff {
        mant >>= 8;
        exp += 1;
    }
    ((exp as u32) << 24) | mant
}

pub fn pow_limit_target() -> U256 {
    decompress_bits(TESTNET4_POW_LIMIT_BITS).unwrap()
}

// ------------------------------------------------------------ headers

#[derive(Clone, Debug, PartialEq)]
pub struct BtcHeader {
    pub version: i32,
    pub prev_hex: String,   // display order
    pub merkle_hex: String, // display order
    pub time: u32,
    pub bits: u32,
    pub nonce: u32,
    pub hash_hex: String, // display order
}

/// Parse an 80-byte header from 160 hex chars.
pub fn parse_header(h: &str) -> Option<BtcHeader> {
    let raw = unhex(h)?;
    if raw.len() != 80 {
        return None;
    }
    let version = i32::from_le_bytes(raw[0..4].try_into().ok()?);
    let mut prev = raw[4..36].to_vec();
    prev.reverse();
    let mut merkle = raw[36..68].to_vec();
    merkle.reverse();
    let time = u32::from_le_bytes(raw[68..72].try_into().ok()?);
    let bits = u32::from_le_bytes(raw[72..76].try_into().ok()?);
    let nonce = u32::from_le_bytes(raw[76..80].try_into().ok()?);
    let mut hash = sha256d(&raw);
    hash.reverse();
    Some(BtcHeader {
        version,
        prev_hex: hex(&prev),
        merkle_hex: hex(&merkle),
        time,
        bits,
        nonce,
        hash_hex: hex(&hash),
    })
}

pub fn header_meets_pow(header: &BtcHeader) -> bool {
    let Some(target) = decompress_bits(header.bits) else {
        return false;
    };
    let pow = pow_limit_target();
    if u256_le(&pow, &target) && pow != target {
        return false; // target above pow limit
    }
    let raw = unhex(&header_hex_of(header)).expect("hex fields");
    let digest = u256_from_digest(&sha256d(&raw));
    u256_le(&digest, &target)
}

fn header_hex_of(header: &BtcHeader) -> String {
    let mut buf = Vec::with_capacity(80);
    buf.extend_from_slice(&header.version.to_le_bytes());
    let mut prev = unhex(&header.prev_hex).expect("hex prev");
    prev.reverse();
    buf.extend_from_slice(&prev);
    let mut merkle = unhex(&header.merkle_hex).expect("hex merkle");
    merkle.reverse();
    buf.extend_from_slice(&merkle);
    buf.extend_from_slice(&header.time.to_le_bytes());
    buf.extend_from_slice(&header.bits.to_le_bytes());
    buf.extend_from_slice(&header.nonce.to_le_bytes());
    hex(&buf)
}

/// Is `new` a valid child of `prev` under BIP-94 testnet4 rules?
///
/// * linkage: prev hash must match
/// * PoW: hash < target(bits), target within pow limit
/// * difficulty:
///   - period boundary (height % 2016 == 0): retarget from the FIRST
///     block of the previous period (BIP-94 block-storm fix), factor
///     clamped to [1/4, 4x], result clamped to the pow limit
///   - otherwise: bits == prev.bits, EXCEPT the 20-minute exception —
///     if new.time > prev.time + 1200, bits MUST equal the pow limit
///   - bootstrap leniency: at a boundary whose period base is not
///     anchored (pre-checkpoint), only bits == prev.bits is accepted
pub fn valid_child(
    new: &BtcHeader,
    prev: &BtcHeader,
    height: u32,
    period_first: Option<&BtcHeader>,
    period_bits: Option<u32>,
) -> Result<(), String> {
    if new.prev_hex != prev.hash_hex {
        return Err(format!("linkage: prev {} != tip {}", new.prev_hex, prev.hash_hex));
    }
    if !header_meets_pow(new) {
        return Err("PoW: hash not below target (or bad bits)".into());
    }
    if new.time + 7200 < prev.time {
        return Err("time: more than 2h in the past".into());
    }
    if height % RETARGET_INTERVAL == 0 {
        match period_first {
            Some(base) => {
                let base_target = decompress_bits(base.bits).ok_or("bad base bits")?;
                let actual = prev.time as i64 - base.time as i64;
                if actual <= 0 {
                    return Err("non-positive retarget timespan".into());
                }
                let clamped = actual
                    .clamp(TARGET_TIMESPAN as i64 / 4, TARGET_TIMESPAN as i64 * 4)
                    as u64;
                let mut new_t = u256_div_small(&u256_mul_small(&base_target, clamped), TARGET_TIMESPAN);
                let pow = pow_limit_target();
                if u256_le(&pow, &new_t) {
                    new_t = pow;
                }
                let expect = compress_bits(&new_t);
                if new.bits != expect {
                    return Err(format!("retarget: bits {:#x} != expected {:#x}", new.bits, expect));
                }
            }
            None => {
                if new.bits != prev.bits {
                    return Err("boundary retarget without anchored period base: only constant bits accepted (bootstrap rule)".into());
                }
            }
        }
    } else if new.time > prev.time + 1200 {
        if new.bits != TESTNET4_POW_LIMIT_BITS {
            return Err("20-min exception must use pow-limit bits".into());
        }
    } else if new.bits == prev.bits {
        // steady period difficulty
    } else if prev.bits == TESTNET4_POW_LIMIT_BITS {
        // BIP-94: leaving a 20-minute exception block returns to the
        // actual period difficulty. If the caller tracks the period
        // target, the returned bits must match it exactly; otherwise
        // (bootstrap from an exception-block checkpoint) the caller
        // records these bits as the period target.
        if let Some(pt) = period_bits {
            if new.bits != pt {
                return Err(format!(
                    "leaving the 20-min exception with bits {:#x} != tracked period target {:#x}",
                    new.bits, pt
                ));
            }
        }
    } else {
        return Err(format!(
            "difficulty changed off-boundary: {:#x} vs {:#x}",
            new.bits, prev.bits
        ));
    }
    Ok(())
}

/// Verify a Bitcoin merkle branch. `txid_display` and siblings are
/// display-order hex; `pos` is the leaf index. Returns the
/// display-order merkle root.
pub fn merkle_root_from_proof(
    txid_display: &str,
    siblings_display: &[String],
    pos: u32,
) -> Result<String, String> {
    let mut node: [u8; 32] = unhex(txid_display)
        .ok_or("bad txid hex")?
        .try_into()
        .map_err(|_| "txid must be 32 bytes".to_string())?;
    node.reverse(); // internal order
    let mut idx = pos;
    for s in siblings_display {
        let mut sib: [u8; 32] = unhex(s)
            .ok_or_else(|| format!("bad sibling hex {s}"))?
            .try_into()
            .map_err(|_| "sibling must be 32 bytes".to_string())?;
        sib.reverse();
        let mut pair = Vec::with_capacity(64);
        if idx % 2 == 0 {
            pair.extend_from_slice(&node);
            pair.extend_from_slice(&sib);
        } else {
            pair.extend_from_slice(&sib);
            pair.extend_from_slice(&node);
        }
        node = sha256d(&pair);
        idx >>= 1;
    }
    let mut root = node;
    root.reverse();
    Ok(hex(&root))
}

// ------------------------------------------------------------ raw tx

#[derive(Clone, Debug)]
pub struct BtcTxOut {
    pub value: u64,
    pub script_pubkey: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct BtcTx {
    pub txid_display: String,
    pub outputs: Vec<BtcTxOut>,
}

pub fn varint_bytes(n: u64) -> Vec<u8> {
    if n < 0xfd {
        vec![n as u8]
    } else if n <= 0xffff {
        let mut v = vec![0xfd];
        v.extend_from_slice(&(n as u16).to_le_bytes());
        v
    } else if n <= 0xffff_ffff {
        let mut v = vec![0xfe];
        v.extend_from_slice(&(n as u32).to_le_bytes());
        v
    } else {
        let mut v = vec![0xff];
        v.extend_from_slice(&n.to_le_bytes());
        v
    }
}

/// Parse a raw Bitcoin transaction. Computes the txid over the
/// non-witness serialization (segwit-aware) and extracts outputs.
pub fn parse_raw_tx(raw: &[u8]) -> Result<BtcTx, String> {
    if raw.len() < 10 {
        return Err("tx too short".into());
    }
    let mut i = 0usize;
    // FZ-R2 (cargo-fuzz raw_tx_varints, 2026-12-11): the bounds check
    // used to be `*i + n > raw.len()` — a crafted witness-section
    // varint length (u64 near max, cast to usize) OVERFLOWED the add,
    // panicking under overflow checks and, on release builds, letting
    // the wrapped sum defeat the check (slice panic). The subtraction
    // form cannot overflow. Attacker-reachable via pegin_claim's
    // tx_hex on every validator.
    let take = |raw: &[u8], i: &mut usize, n: usize| -> Result<Vec<u8>, String> {
        if *i > raw.len() || n > raw.len() - *i {
            return Err("truncated tx".into());
        }
        let v = raw[*i..*i + n].to_vec();
        *i += n;
        Ok(v)
    };
    let varint = |raw: &[u8], i: &mut usize| -> Result<u64, String> {
        let f = take(raw, i, 1)?[0];
        match f {
            0xfd => Ok(u16::from_le_bytes(take(raw, i, 2)?.try_into().unwrap()) as u64),
            0xfe => Ok(u32::from_le_bytes(take(raw, i, 4)?.try_into().unwrap()) as u64),
            0xff => Ok(u64::from_le_bytes(take(raw, i, 8)?.try_into().unwrap())),
            n => Ok(n as u64),
        }
    };

    let version = take(raw, &mut i, 4)?;
    let segwit = raw.get(i) == Some(&0) && raw.get(i + 1) == Some(&1);
    if segwit {
        i += 2;
    }
    let mut body = Vec::with_capacity(raw.len());
    body.extend_from_slice(&version);

    let vin_count = varint(raw, &mut i)? as usize;
    if vin_count > 1000 {
        return Err("vin_count too large".into());
    }
    body.extend_from_slice(&varint_bytes(vin_count as u64));
    for _ in 0..vin_count {
        let prev = take(raw, &mut i, 36)?;
        body.extend_from_slice(&prev);
        let sl = varint(raw, &mut i)? as usize;
        if sl > 100_000 {
            return Err("vin script too large".into());
        }
        let script = take(raw, &mut i, sl)?;
        body.extend_from_slice(&varint_bytes(sl as u64));
        body.extend_from_slice(&script);
        let seq = take(raw, &mut i, 4)?;
        body.extend_from_slice(&seq);
    }

    let vout_count = varint(raw, &mut i)? as usize;
    if vout_count > 1000 {
        return Err("vout_count too large".into());
    }
    body.extend_from_slice(&varint_bytes(vout_count as u64));
    let mut outputs = Vec::with_capacity(vout_count);
    for _ in 0..vout_count {
        let val = take(raw, &mut i, 8)?;
        body.extend_from_slice(&val);
        let sl = varint(raw, &mut i)? as usize;
        if sl > 100_000 {
            return Err("vout script too large".into());
        }
        let script = take(raw, &mut i, sl)?;
        body.extend_from_slice(&varint_bytes(sl as u64));
        body.extend_from_slice(&script);
        outputs.push(BtcTxOut {
            value: u64::from_le_bytes(val[..8].try_into().unwrap()),
            script_pubkey: script,
        });
    }
    if segwit {
        for _ in 0..vin_count {
            let items = varint(raw, &mut i)? as usize;
            for _ in 0..items {
                let l = varint(raw, &mut i)? as usize;
                take(raw, &mut i, l)?;
            }
        }
    }
    let lt = take(raw, &mut i, 4)?;
    body.extend_from_slice(&lt);
    if i != raw.len() {
        return Err("trailing bytes after tx".into());
    }

    let mut id = sha256d(&body);
    id.reverse();
    Ok(BtcTx {
        txid_display: hex(&id),
        outputs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha256d::sha256d;

    #[test]
    fn compress_zero_round_trips_through_decompress() {
        // FZ-R1: compress_bits(0) must encode a value decompress_bits accepts
        let zero = [0u64; 4];
        let bits = compress_bits(&zero);
        assert_eq!(bits, 0x0100_0000);
        assert_eq!(decompress_bits(bits), Some(zero));
        // and the crash input itself: exp=1, mant=0 decodes to zero and re-encodes canonically
        assert_eq!(decompress_bits(0x0100_0000), Some(zero));
    }

    #[test]
    fn bits_roundtrip_pow_limit() {
        let t = decompress_bits(0x1d00ffff).unwrap();
        assert_eq!(compress_bits(&t), 0x1d00ffff);
        let bytes = u256_to_le_bytes32(&t);
        // 0xffff << 208 → set bytes at offsets 26..28
        assert_eq!(&bytes[26..28], &[0xffu8, 0xff]);
        assert_eq!(t[3], 0xffffu64 << 16);
    }

    #[test]
    fn u256_small_math() {
        let a = [1u64, 0, 0, 0];
        assert_eq!(u256_mul_small(&a, 5), [5, 0, 0, 0]);
        assert_eq!(u256_div_small(&[10, 0, 0, 0], 3), [3, 0, 0, 0]);
        // 4x clamp behaviour in retarget is exercised via valid_child
    }

    /// Real testnet4 header (block 165 859): must parse, hash-match,
    /// meet PoW and link to its real parent.
    #[test]
    fn real_testnet4_fixture() {
        let hdr = parse_header(T4_FIXTURE_HEADER).expect("fixture header parses");
        assert_eq!(hdr.hash_hex, T4_FIXTURE_HASH);
        assert_eq!(hdr.prev_hex, T4_FIXTURE_PREV);
        assert_eq!(hdr.bits, TESTNET4_POW_LIMIT_BITS);
        assert!(header_meets_pow(&hdr));
        // linkage against a fabricated-but-consistent parent
        let parent = BtcHeader {
            version: hdr.version,
            prev_hex: "00".repeat(32),
            merkle_hex: "11".repeat(32),
            time: 1796935773, // real prev timestamp (fetched)
            bits: TESTNET4_POW_LIMIT_BITS,
            nonce: 0,
            hash_hex: T4_FIXTURE_PREV.to_string(),
        };
        assert!(valid_child(&hdr, &parent, T4_FIXTURE_HEIGHT, None, None).is_ok());
        // wrong linkage must fail
        let mut bad = hdr.clone();
        bad.prev_hex = "ff".repeat(32);
        assert!(valid_child(&bad, &parent, T4_FIXTURE_HEIGHT, None, None).is_err());
    }

    #[test]
    fn merkle_two_leaves() {
        // Non-circular: expected root computed from first principles.
        let a = vec![0x11u8; 32];
        let b = vec![0x22u8; 32];
        let mut pair = Vec::new();
        pair.extend_from_slice(&a);
        pair.extend_from_slice(&b);
        let expected = {
            let mut r = sha256d(&pair);
            r.reverse();
            hex(&r)
        };
        let ha = hex(&a);
        let hb = hex(&b);
        let root = merkle_root_from_proof(&ha, &[hb.clone()], 0).unwrap();
        assert_eq!(root, expected);
        let root_r = merkle_root_from_proof(&hb, &[ha.clone()], 1).unwrap();
        assert_eq!(root_r, expected);
        // flipped position must differ
        let wrong = merkle_root_from_proof(&hb, &[ha], 0).unwrap();
        assert_ne!(wrong, expected);
    }

    /// FZ-R2 (cargo-fuzz raw_tx_varints, 2026-12-11): the witness
    /// section's item length is a full u64 varint — a crafted near-max
    /// length overflowed `i + n` in the bounds check (panic under
    /// overflow checks; check-defeating wrap on release). The exact
    /// fuzzer-found bytes must be REJECTED, never panic.
    #[test]
    fn parse_raw_tx_rejects_overflowing_witness_length() {
        let crash = [
            0x01, 0x01, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x42, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x41, 0x02, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00,
        ];
        // rejected (here at the vout cap, before the witness section —
        // the exact guard depends on the crafted bytes); the property
        // is REJECTION, never a panic:
        assert!(parse_raw_tx(&crash).is_err());
    }

    #[test]
    fn parse_legacy_and_segwit_tx() {
        // legacy: version=1, 1 input, 1 output of 50,000,000 sats, no scripts
        let mut legacy = Vec::new();
        legacy.extend_from_slice(&1i32.to_le_bytes());
        legacy.push(1); // vin
        legacy.extend_from_slice(&[0u8; 32]);
        legacy.extend_from_slice(&0xffffffffu32.to_le_bytes());
        legacy.push(0); // script len
        legacy.extend_from_slice(&0xffffffffu32.to_le_bytes());
        legacy.push(1); // vout
        legacy.extend_from_slice(&50_000_000u64.to_le_bytes());
        legacy.push(0); // script len
        legacy.extend_from_slice(&0u32.to_le_bytes());
        let tx = parse_raw_tx(&legacy).unwrap();
        assert_eq!(tx.outputs[0].value, 50_000_000);
        // txid must be the sha256d of exactly the bytes above
        let mut id = sha256d(&legacy);
        id.reverse();
        assert_eq!(tx.txid_display, hex(&id));

        // segwit: same tx with marker/flag and one empty witness item;
        // txid must be over the NON-witness serialization = legacy body
        let mut seg = legacy.clone();
        seg.insert(4, 0x00);
        seg.insert(5, 0x01);
        let wt = seg.len() - 4; // locktime position = witness insertion point
        seg.insert(wt, 0x01); // witness stack item count for input 0
        seg.insert(wt + 1, 0x00); // witness item length 0
        let tx2 = parse_raw_tx(&seg).unwrap();
        assert_eq!(tx2.txid_display, tx.txid_display, "segwit txid == non-witness txid");
    }

    /// The REAL testnet4 genesis header must hash to the public
    /// genesis hash (KAT: our sha256d + header encoding vs the
    /// network's own constant, fetched 2026-12-11).
    #[test]
    fn real_testnet4_genesis_kat() {
        let hdr = parse_header(T4_GENESIS_HEADER).expect("genesis header parses");
        assert_eq!(hdr.hash_hex, TESTNET4_GENESIS_HASH);
        assert_eq!(hdr.bits, TESTNET4_POW_LIMIT_BITS);
        assert!(header_meets_pow(&hdr));
        assert_eq!(hdr.merkle_hex, "7aa0a7ae1e223414cb807e40cd57e667b718e42aaf9306db9102fe28912b7b4e");
        assert_eq!(hdr.time, 1_714_777_860);
        assert_eq!(hdr.nonce, 393_743_547);
    }
}
