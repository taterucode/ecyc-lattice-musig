#![no_main]

/// HTTP framing: the REAL `rpc::read_request` over arbitrary bytes.
///
/// This is the parser every RPC connection hits first — request line,
/// header loop, Content-Length framing, body read. Extracted verbatim
/// from the socket path on 2026-12-11 so it can run fuzzer-driven with
/// no socket and no thread. Any panic, unwrap or overflow here is a
/// remote DoS on every node's RPC port.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut cur = std::io::Cursor::new(data);
    let _ = ecyc_l1::rpc::read_request(&mut cur);
});
