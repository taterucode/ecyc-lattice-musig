//! `ecyc-wallet` — the ECyc-L1 key tool and transaction signer.
//!
//!   ecyc-wallet gen  --out <file> [--seed-hex <64hex>] [--tag <str>] [--genesis g]
//!   ecyc-wallet addr --seed-hex <64hex> | --seed-file <f> --genesis <g>
//!   ecyc-wallet pk   --seed-file <f> --genesis <g>
//!   ecyc-wallet sign --seed-file <f> --genesis <g> (--body <body.json> | --stdin)
//!
//! `sign` produces a fully signed ECyc-SIS transaction (JSON, stdout).
//! With `--stdin` it reads one body JSON per line and writes one signed
//! transaction per line — used by the gateway/sequencer for batching.

use ecyc_l1::sha256d::unhex;
use ecyc_l1::tx::{addr_of_pk, sign_body};
use ecyc_ring::PARAMS_Q1;
use ecyc_sig::Signer;
use std::io::{BufRead, BufWriter, Write};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().cloned().unwrap_or_else(|| "help".into());
    let value = |name: &str| -> Option<String> {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };

    match cmd.as_str() {
        "gen" => {
            let seed: [u8; 32] = if let Some(h) = value("--seed-hex") {
                seed_from_hex(&h)
            } else if let Some(tag) = value("--tag") {
                let mut h = blake3::Hasher::new();
                h.update(b"ECyc-L1/wallet/seed/v1");
                h.update(tag.as_bytes());
                let d = h.finalize();
                let mut s = [0u8; 32];
                s.copy_from_slice(&d.as_bytes()[..32]);
                s
            } else {
                let mut s = [0u8; 32];
                let mut f = std::fs::File::open("/dev/urandom").expect("/dev/urandom");
                use std::io::Read;
                f.read_exact(&mut s).expect("read urandom");
                s
            };
            if let Some(out) = value("--out") {
                std::fs::write(&out, ecyc_l1::sha256d::hex(&seed)).expect("write seed file");
            }
            let gpath = value("--genesis");
            let addr = addr_of_genesis(&gpath, seed);
            println!("{{\"seed\": \"{}\", \"addr\": \"{}\"}}", ecyc_l1::sha256d::hex(&seed), addr);
        }
        "addr" | "pk" => {
            let seed = seed_from_args(&value);
            let gpath = value("--genesis");
            let a_seed = a_seed_of_genesis(&gpath);
            let s = Signer::new(&PARAMS_Q1, a_seed, seed);
            let addr = addr_of_pk(&a_seed, &s.pk);
            if cmd == "addr" {
                println!("{addr}");
            } else {
                println!(
                    "{}",
                    serde_json::to_string(&s.pk.iter().map(|r| r.to_vec()).collect::<Vec<_>>()).unwrap()
                );
            }
        }
        "sign" => {
            let seed = seed_from_args(&value);
            let gpath = value("--genesis");
            let a_seed = a_seed_of_genesis(&gpath);
            let signer = Signer::new(&PARAMS_Q1, a_seed, seed);
            if args.iter().any(|a| a == "--stdin") {
                let stdin = std::io::stdin();
                let mut out = BufWriter::new(std::io::stdout());
                for line in stdin.lock().lines() {
                    let line = line.expect("stdin");
                    if line.trim().is_empty() {
                        continue;
                    }
                    sign_one(&signer, &line, &mut out);
                }
                out.flush().unwrap();
            } else {
                let body_path = value("--body").expect("--body <file> or --stdin");
                let body = std::fs::read_to_string(&body_path).expect("read body");
                let mut out = std::io::stdout();
                sign_one(&signer, body.trim(), &mut out);
                out.flush().unwrap();
            }
        }
        "sign-context" => {
            // sign an arbitrary context (hex) — used by the duel oracle
            // and other protocol roles that sign statements, not txs
            let seed = seed_from_args(&value);
            let gpath = value("--genesis");
            let a_seed = a_seed_of_genesis(&gpath);
            let ctx_hex = value("--context-hex").expect("--context-hex <hex>");
            let ctx = ecyc_l1::sha256d::unhex(&ctx_hex).expect("context hex");
            let signer = Signer::new(&PARAMS_Q1, a_seed, seed);
            let sig = ecyc_l1::tx::SigJson::sign(&signer, &ctx).expect("sign context");
            println!("{}", serde_json::to_string(&sig.to_value()).unwrap());
        }
        "verify-context" => {
            // verify a signature file over a raw context (hex) using
            // the SAME certified path L1 consensus uses — the Rust
            // half of the differential parity check against the C++
            // btc-port verifier
            let gpath = value("--genesis");
            let a_seed = a_seed_of_genesis(&gpath);
            let ctx_hex = value("--context-hex").expect("--context-hex <hex>");
            let ctx = ecyc_l1::sha256d::unhex(&ctx_hex).expect("context hex");
            let sig_path = value("--sig").expect("--sig <file>");
            let sig_txt = std::fs::read_to_string(&sig_path).expect("read sig");
            let sig: ecyc_l1::tx::SigJson =
                serde_json::from_str(&sig_txt).expect("parse sig");
            let v = ecyc_l1::tx::Verifier::new(a_seed_of_genesis(&gpath));
            let ok = v.verify_sig(&sig, &ctx);
            println!("{}", if ok { "ACCEPT" } else { "REJECT" });
        }
        other => {
            eprintln!(
                "ecyc-wallet — ECyc-L1 key tool\n\n\
                 commands:\n  gen  --out <file> [--seed-hex 64hex | --tag str] [--genesis g]\n  addr --seed-file <f> --genesis <g>\n  pk   --seed-file <f> --genesis <g>\n  sign --seed-file <f> --genesis <g> (--body <file> | --stdin)\n  sign-context --seed-file <f> --genesis <g> --context-hex <hex>\n\n\
                 unknown: {other}"
            );
            std::process::exit(2);
        }
    }
}

fn sign_one(signer: &Signer, body: &str, out: &mut dyn Write) {
    let v: serde_json::Value = serde_json::from_str(body).expect("body json");
    let tx = sign_body(signer, v);
    writeln!(out, "{}", tx.to_value().to_string()).unwrap();
}

fn seed_from_hex(h: &str) -> [u8; 32] {
    let v = unhex(h).expect("seed must be 64 hex chars");
    let mut s = [0u8; 32];
    s.copy_from_slice(&v);
    s
}

fn seed_from_args(value: &impl Fn(&str) -> Option<String>) -> [u8; 32] {
    if let Some(h) = value("--seed-hex") {
        return seed_from_hex(&h);
    }
    let f = value("--seed-file").expect("--seed-hex or --seed-file required");
    let txt = std::fs::read_to_string(&f).expect("read seed file");
    seed_from_hex(txt.trim())
}

fn a_seed_of_genesis(path: &Option<String>) -> [u8; 32] {
    let gpath = path.clone().expect("--genesis <file> required (chain A matrix seed)");
    let gtxt = std::fs::read_to_string(&gpath).expect("read genesis");
    let g: serde_json::Value = serde_json::from_str(&gtxt).expect("parse genesis");
    let a = g.get("a_seed").and_then(|v| v.as_str()).expect("genesis a_seed");
    seed_from_hex(a)
}

fn addr_of_genesis(path: &Option<String>, seed: [u8; 32]) -> String {
    let a_seed = a_seed_of_genesis(path);
    let s = Signer::new(&PARAMS_Q1, a_seed, seed);
    addr_of_pk(&a_seed, &s.pk)
}
