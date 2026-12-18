#![no_main]

/// Hex decoding and header parsing: `sha256d::unhex`, `spv::parse_header`
/// (the btc_checkpoint entry parser), `spv::merkle_root_from_proof`
/// (the pegin_claim entry parser), and the nBits (de)compressors behind
/// BIP-94 DAA.
///
/// The nBits property asserted is CANONICALIZATION IDEMPOTENCE: Bitcoin's
/// compact form is intentionally lossy (Core's GetCompact drops the low
/// mantissa byte when bit 23 is set — `compress_bits` matches Core
/// exactly), so `decompress (compress t) = t` is FALSE in general. What
/// consensus needs is that the encoding is deterministic: canonicalizing
/// once equals canonicalizing twice.
use ecyc_l1::sha256d::unhex;
use ecyc_l1::spv::{compress_bits, decompress_bits, merkle_root_from_proof, parse_header};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // The wire format for all of these is ASCII hex text; feed the
    // bytes through lossy UTF-8 so the fuzzer also explores invalid
    // UTF-8 (the RPC layer hands us serde Strings, but the parsers
    // must survive anything).
    let s = String::from_utf8_lossy(data);

    // hex decode (txids, scripts, headers, roots — everything).
    // Property: unhex is the inverse of hex — decoding a valid hex
    // string then re-encoding must reproduce it (lowercased).
    if let Some(bytes) = unhex(&s) {
        assert_eq!(bytes.len() * 2, s.len());
        assert_eq!(ecyc_l1::sha256d::hex(&bytes), s.to_lowercase());
    }

    // the btc_checkpoint header parser (160-hex-char 80-byte headers)
    if let Some(h) = parse_header(&s) {
        // a parsed header must have hashed itself consistently
        assert_eq!(h.hash_hex.len(), 64);
        assert_eq!(h.prev_hex.len(), 64);
        assert_eq!(h.merkle_hex.len(), 64);
    }

    // merkle proof folding with the same string as txid + sibling
    let _ = merkle_root_from_proof(&s, &[s.to_string(), s.clone().to_string()], 0);

    // nBits (BIP-94 DAA): canonicalization idempotence + totality.
    if data.len() >= 4 {
        let bits = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        if let Some(t) = decompress_bits(bits) {
            // canonicalize once, canonicalize again: same encoding
            // (determinism is what consensus compares)
            let c1 = compress_bits(&t);
            if let Some(t2) = decompress_bits(c1) {
                let c2 = compress_bits(&t2);
                assert_eq!(c1, c2, "compress/decompress canonicalization is idempotent");
            } else {
                panic!("compress_bits emitted {c1:#x}, which decompress_bits rejects");
            }
        }
    }
});
