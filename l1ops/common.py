#!/usr/bin/env python3
"""ECyc-L1/L2 ops common library: esplora client, L1 RPC, wallet
signing subprocess, bech32 addresses, raw Bitcoin tx + BIP-143
sighash (KAT-pinned against the BIP-143 P2WPKH test vector)."""

import hashlib
import json
import os
import subprocess
import sys
import time

import requests

L1OPS = os.path.dirname(os.path.abspath(__file__))
WALLET_BIN = os.path.join(L1OPS, "..", "rust", "target", "release", "ecyc-wallet")

ESPLORA = "https://blockstream.info/testnet4/api"
DUST = 10000

# --------------------------------------------------------------------------
# hashing / canonical json



def genesis_file_hash(path):
    """Digest of the genesis file (used by the R4-audit stale-data guard:
    each node dir caches the genesis digest it was built under; a new
    genesis archives the old blocks.jsonl before boot)."""
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()

def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def sha256d(b: bytes) -> bytes:
    return sha256(sha256(b))


def hash160(b: bytes) -> bytes:
    from Crypto.Hash import RIPEMD160

    return RIPEMD160.new(sha256(b)).digest()


def canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def hx(b: bytes) -> str:
    return b.hex()


def unhex(s: str) -> bytes:
    return bytes.fromhex(s)


# --------------------------------------------------------------------------
# esplora


class Esplora:
    def __init__(self, base=ESPLORA, timeout=20):
        self.base = base.rstrip("/")
        self.timeout = timeout

    def _get(self, path, raw=False):
        r = requests.get(f"{self.base}{path}", timeout=self.timeout)
        r.raise_for_status()
        return r.content if raw else r.text

    def tip(self):
        return json.loads(self._get("/blocks/tip/height"))

    def tip_hash(self):
        return self._get("/blocks/tip/hash").strip()

    def block(self, h):
        """block height -> block hash (esplora returns text)"""
        return self._get(f"/block-height/{h}").strip()

    def block_by_hash(self, blockhash):
        return json.loads(self._get(f"/block/{blockhash}"))

    def block_raw(self, blockhash):
        return self._get(f"/block/{blockhash}/raw", raw=True)

    def block_header_hex(self, blockhash):
        return self.block_raw(blockhash)[:80].hex()

    def address_utxos(self, addr):
        return json.loads(self._get(f"/address/{addr}/utxo"))

    def address_txs(self, addr):
        return json.loads(self._get(f"/address/{addr}/txs"))

    def tx_raw(self, txid):
        return self._get(f"/tx/{txid}/raw", raw=True)

    def tx_status(self, txid):
        return json.loads(self._get(f"/tx/{txid}/status"))

    def block_txid(self, blockhash, index):
        return self._get(f"/block/{blockhash}/txid/{index}").strip()

    def block_txs(self, blockhash):
        """ALL txids of a block. The Esplora /txs endpoint returns only
        the first 25 entries; walk the pagination to the end (a merkle
        fold over a truncated list silently produces a wrong root —
        caught live on 2026-12-16 when the chosen testnet4 block had
        more than 25 txs)."""
        out = []
        start = 0
        while True:
            page = json.loads(self._get(f"/block/{blockhash}/txs/{start}"))
            if not page:
                break
            out.extend(page)
            if len(page) < 25:
                break
            start += 25
        return out


    def merkle_proof(self, txid):
        return json.loads(self._get(f"/tx/{txid}/merkleproof"))

    def broadcast(self, tx_hex):
        r = requests.post(f"{self.base}/tx", data=tx_hex, timeout=self.timeout)
        if r.status_code != 200:
            raise RuntimeError(f"broadcast failed: {r.status_code} {r.text[:200]}")
        return r.text.strip()


# --------------------------------------------------------------------------
# L1 RPC


class L1:
    def __init__(self, url="http://127.0.0.1:19701", timeout=15):
        self.url = url.rstrip("/")
        self.timeout = timeout

    def call(self, method, **params):
        body = json.dumps({"method": method, "params": params})
        r = requests.post(f"{self.url}/rpc", data=body, timeout=self.timeout)
        r.raise_for_status()
        v = r.json()
        if not v.get("ok"):
            raise RuntimeError(f"l1 rpc {method}: {v.get('error')}")
        return v["result"]

    def try_call(self, method, **params):
        try:
            return True, self.call(method, **params)
        except Exception as e:
            return False, str(e)

    def status(self):
        return self.call("status")

    def balance(self, addr):
        return self.call("balance", addr=addr)["balance"]

    def submit_tx(self, tx, relayed=False):
        return self.call("submit_tx", tx=tx, relayed=relayed)


# --------------------------------------------------------------------------
# wallet (delegates ECyc-SIS signing to the shipped rust key tool)


class Wallet:
    def __init__(self, seed_file, genesis):
        self.seed_file = seed_file
        self.genesis = genesis
        self._addr = None

    def addr(self):
        if self._addr is None:
            out = subprocess.run(
                [WALLET_BIN, "addr", "--seed-file", self.seed_file, "--genesis", self.genesis],
                capture_output=True, text=True, check=True,
            )
            self._addr = out.stdout.strip().split()[-1]
        return self._addr

    def sign_bodies(self, bodies):
        """Sign a list of tx bodies; returns the signed tx objects."""
        if not bodies:
            return []
        payload = "\n".join(json.dumps(b) for b in bodies)
        out = subprocess.run(
            [WALLET_BIN, "sign", "--stdin", "--seed-file", self.seed_file, "--genesis", self.genesis],
            input=payload, capture_output=True, text=True, check=True,
        )
        return [json.loads(line) for line in out.stdout.strip().splitlines() if line.strip()]

    def sign_body(self, body):
        return self.sign_bodies([body])[0]

    def sign_context_bytes(self, ctx: bytes):
        """Sign an arbitrary protocol context (e.g. a duel statement)
        with this wallet's key; returns the SigJson dict."""
        out = subprocess.run(
            [WALLET_BIN, "sign-context", "--seed-file", self.seed_file,
             "--genesis", self.genesis, "--context-hex", hx(ctx)],
            capture_output=True, text=True, check=True,
        )
        return json.loads(out.stdout.strip().splitlines()[-1])


def gen_wallet(seed_file, genesis, seed_hex=None, tag=None):
    os.makedirs(os.path.dirname(seed_file), exist_ok=True)
    args = [WALLET_BIN, "gen", "--out", seed_file, "--genesis", genesis]
    if seed_hex:
        args += ["--seed-hex", seed_hex]
    if tag:
        args += ["--tag", tag]
    out = subprocess.run(args, capture_output=True, text=True, check=True)
    return json.loads(out.stdout.strip())


# --------------------------------------------------------------------------
# bech32 (BIP-173) — deposit addresses on testnet4 (HRP "tb")

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _bech32_polymod(values):
    GEN = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= GEN[i] if ((b >> i) & 1) else 0
    return chk


def _bech32_hrp_expand(hrp):
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _convertbits(data, frombits, tobits, pad=True):
    acc = 0
    bits = 0
    ret = []
    maxv = (1 << tobits) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            return None
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return ret


def bech32_encode(hrp, data):
    values = _bech32_hrp_expand(hrp) + data
    polymod = _bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ 1
    addr = hrp + "1" + "".join(CHARSET[d] for d in data)
    addr += "".join(CHARSET[(polymod >> 5 * (5 - i)) & 31] for i in range(6))
    return addr


def encode_segwit_addr(hrp, witver, witprog):
    return bech32_encode(hrp, [witver] + _convertbits(witprog, 8, 5))


def p2wpkh_address(pubkey_compressed, hrp="tb"):
    return encode_segwit_addr(hrp, 0, hash160(pubkey_compressed))


def p2wpkh_scriptpubkey(pubkey_compressed):
    return bytes([0x00, 0x14]) + hash160(pubkey_compressed)


# --------------------------------------------------------------------------
# secp256k1 (deposits, curve continuation attest, peg-out signing)


class Secp:
    def __init__(self, priv_bytes: bytes):
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives import serialization

        assert len(priv_bytes) == 32 and priv_bytes[0] != 0
        self.priv = ec.derive_private_key(int.from_bytes(priv_bytes, "big"), ec.SECP256K1())
        self.pub = self.priv.public_key()
        raw = self.pub.public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )
        x = raw[1:33]
        y = raw[33:65]
        prefix = b"\x03" if y[-1] & 1 else b"\x02"
        self.compressed = prefix + x

    def sign_der(self, message: bytes) -> bytes:
        """ECDSA over sha256(message) via OpenSSL (DER)."""
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec

        return self.priv.sign(message, ec.ECDSA(hashes.SHA256()))

    def verify_der(self, message: bytes, der: bytes, pub_hex: str) -> bool:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec

        raw = unhex(pub_hex)
        pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), raw)
        try:
            pub.verify(der, message, ec.ECDSA(hashes.SHA256()))
            return True
        except Exception:
            return False

    def address(self, hrp="tb"):
        return p2wpkh_address(self.compressed, hrp)

    def scriptpubkey(self):
        return p2wpkh_scriptpubkey(self.compressed)


# --------------------------------------------------------------------------
# raw bitcoin tx (segwit v0, P2WPKH inputs only) + BIP-143 sighash


def varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def ser_tx(vin, vout, locktime=0, witness=None):
    """vin: [(txid_hex, vout, scriptsig_hex, seq)] ; vout: [(value, spk)]"""
    out = b""
    out += (1).to_bytes(4, "little")
    if witness is not None:
        out += b"\x00\x01"
    out += varint(len(vin))
    for txid, vout_i, scriptsig, seq in vin:
        out += unhex(txid)[::-1]
        out += vout_i.to_bytes(4, "little")
        sc = unhex(scriptsig)
        out += varint(len(sc)) + sc
        out += seq.to_bytes(4, "little")
    out += varint(len(vout))
    for value, spk in vout:
        out += value.to_bytes(8, "little")
        out += varint(len(spk)) + spk
    if witness is not None:
        for wit in witness:
            out += varint(len(wit))
            for item in wit:
                out += varint(len(item)) + item
    out += locktime.to_bytes(4, "little")
    return out


class _TxReader:
    def __init__(self, raw):
        self.raw = raw
        self.i = 0

    def take(self, n):
        b = self.raw[self.i : self.i + n]
        self.i += n
        return b

    def varint(self):
        f = self.take(1)[0]
        if f < 0xFD:
            return f
        if f == 0xFD:
            return int.from_bytes(self.take(2), "little")
        if f == 0xFE:
            return int.from_bytes(self.take(4), "little")
        return int.from_bytes(self.take(8), "little")

    def parse(self):
        self.version = self.take(4)
        segwit = self.raw[self.i] == 0 and self.raw[self.i + 1] == 1
        if segwit:
            self.take(2)
        self.vin = []
        n = self.varint()
        for _ in range(n):
            prev = self.take(32)
            vout = self.take(4)
            sl = self.varint()
            sc = self.take(sl)
            seq = self.take(4)
            self.vin.append((prev, vout, sc, seq))
        self.vout = []
        n = self.varint()
        for _ in range(n):
            val = int.from_bytes(self.take(8), "little")
            sl = self.varint()
            spk = self.take(sl)
            self.vout.append((val, spk))
        self.witness = []
        if segwit:
            for _ in range(len(self.vin)):
                items = self.varint()
                wit = []
                for _ in range(items):
                    ln = self.varint()
                    wit.append(self.take(ln))
                self.witness.append(wit)
        self.locktime = self.take(4)
        return self

    def non_witness_bytes(self):
        out = bytearray()
        out += self.version
        out += varint(len(self.vin))
        for prev, vout, sc, seq in self.vin:
            out += prev + vout + varint(len(sc)) + sc + seq
        out += varint(len(self.vout))
        for val, spk in self.vout:
            out += val.to_bytes(8, "little") + varint(len(spk)) + spk
        out += self.locktime
        return bytes(out)


def merkle_root_from_proof(txid_display, siblings_display, pos):
    """Bitcoin merkle fold (display-order hex in and out)."""
    node = unhex(txid_display)[::-1]
    idx = pos
    for s in siblings_display:
        sib = unhex(s)[::-1]
        if idx % 2 == 0:
            node = sha256d(node + sib)
        else:
            node = sha256d(sib + node)
        idx >>= 1
    return hx(node[::-1])


def txid_of(raw: bytes) -> str:
    """txid of a raw transaction (witness-stripped, display order)."""
    r = _TxReader(raw).parse()
    return hx(sha256d(r.non_witness_bytes())[::-1])


def bip143_sighash(vin, vout, in_index, script_code, amount, locktime=0, hashtype=1):
    prevouts = b"".join(unhex(t)[::-1] + vi.to_bytes(4, "little") for t, vi, _, _ in vin)
    sequences = b"".join(seq.to_bytes(4, "little") for _, _, _, seq in vin)
    outputs = b"".join(v.to_bytes(8, "little") + varint(len(s)) + s for v, s in vout)
    h_prevouts = sha256d(prevouts) if not (hashtype & 0x80) else b"\x00" * 32
    h_seq = (
        sha256d(sequences)
        if not (hashtype & 0x80) and (hashtype & 0x1F) not in (2, 3)
        else b"\x00" * 32
    )
    if (hashtype & 0x1F) not in (2, 3):
        h_out = sha256d(outputs)
    elif (hashtype & 0x1F) == 2 and in_index < len(vout):
        v, s = vout[in_index]
        h_out = sha256d(v.to_bytes(8, "little") + varint(len(s)) + s)
    else:
        h_out = b"\x00" * 32
    t, vi, _, seq = vin[in_index]
    pre = b"".join(
        [
            (1).to_bytes(4, "little"),
            h_prevouts,
            h_seq,
            unhex(t)[::-1],
            vi.to_bytes(4, "little"),
            varint(len(script_code)),
            script_code,
            amount.to_bytes(8, "little"),
            seq.to_bytes(4, "little"),
            h_out,
            locktime.to_bytes(4, "little"),
            hashtype.to_bytes(4, "little"),
        ]
    )
    return sha256d(pre)


def sign_p2wpkh_tx(key, vin, vout, amounts, in_index, locktime=0, hashtype=1):
    """Sign input in_index (P2WPKH) of the described tx with `key`."""
    script_code = b"\x76\xa9\x14" + hash160(key.compressed) + b"\x88\xac"
    sighash = bip143_sighash(vin, vout, in_index, script_code, amounts[in_index], locktime, hashtype)
    der = key.sign_der(sighash)
    sig = der + bytes([hashtype])
    return sig, sighash


def build_signed_p2wpkh_tx(key, utxos, destinations, locktime=0):
    """utxos: [(txid, vout, amount)] all P2WPKH of `key`.
    destinations: [(value, scriptpubkey)] (fees = in - out)."""
    vin = [(txid, vout, "", 0xFFFFFFFE) for txid, vout, _ in utxos]
    witness = []
    for i in range(len(utxos)):
        sig, _ = sign_p2wpkh_tx(key, vin, destinations, [a for _, _, a in utxos], i, locktime)
        witness.append([sig, key.compressed])
    total_in = sum(a for _, _, a in utxos)
    total_out = sum(v for v, _ in destinations)
    if total_in - total_out < 0:
        raise ValueError("outputs exceed inputs")
    raw = ser_tx(vin, destinations, locktime, witness)
    return raw, hx(sha256d(raw)[::-1]), txid_of(raw)


# --------------------------------------------------------------------------
# peg-out authority (2-of-3 ECyc-SIS approvals) + P2WSH 2-of-3 hot wallet
# Mirrors: chain.rs::pegout_approval_context (49 bytes) and the bridge
# payout spend. The control plane (L1 authority approvals) selects which
# two secp hot keys sign the funds plane — one quorum, both planes.

PEGOUT_DOMAIN = b"ECyc-L1/pegout/v1"


def pegout_context_bytes(intent_id, to_script, amount, l1_height, btc_txid):
    """Mirror of chain.rs::pegout_approval_context (17+32 = 49 bytes)."""
    commit = json.dumps(
        {"amount": int(amount), "btc_txid": btc_txid, "id": intent_id,
         "l1_height": int(l1_height), "to_script": to_script},
        sort_keys=True, separators=(",", ":"),
    )
    return PEGOUT_DOMAIN + sha256d(commit.encode())


def multisig_witness_script(pubkeys):
    """OP_2 <pk0> <pk1> <pk2> OP_3 CHECKMULTISIG (2-of-3 P2WSH)."""
    assert len(pubkeys) == 3 and all(len(p) == 33 for p in pubkeys), "3 compressed secp keys required"
    out = b"\x52"
    for p in pubkeys:
        out += bytes([len(p)]) + p
    out += b"\x53\xae"
    return out


def p2wsh_scriptpubkey(witness_script):
    return b"\x00\x20" + sha256(witness_script)


def p2wsh_address(witness_script, hrp="tb"):
    return encode_segwit_addr(hrp, 0, sha256(witness_script))


def bip143_p2wsh_script_code(witness_script):
    return b"\x00\x20" + sha256(witness_script)


def build_pegout_multisig(keys, spend, amount, to_script, sign_indices=(0, 1), fee=400, locktime=0):
    """Build the 2-of-3 P2WSH payout. `keys` = [Secp x 3]; the two
    indices in `sign_indices` supply the signatures (mirroring the
    authority approvals that selected them). Returns
    (raw, wtxid_hex, txid_hex, witness_script). The TXID is
    witness-independent, so the approval (which binds to txid) stays
    valid regardless of WHICH pair of members signs the witness."""
    wscript = multisig_witness_script([k.compressed for k in keys])
    total_in = sum(a for _, _, a in spend)
    change = total_in - amount - fee
    if change < 0:
        raise ValueError("insufficient hot wallet funds")
    destinations = [(amount, to_script)]
    if change > 546:
        destinations.append((change, p2wsh_scriptpubkey(wscript)))
    vin = [(txid, vout, "", 0xFFFFFFFE) for txid, vout, _ in spend]
    amounts = [a for _, _, a in spend]
    script_code = bip143_p2wsh_script_code(wscript)
    i, j = sign_indices
    witness = []
    for idx in range(len(spend)):
        sighash = bip143_sighash(vin, destinations, idx, script_code, amounts[idx], locktime, 1)
        sig_i = keys[i].sign_der(sighash) + b"\x01"
        sig_j = keys[j].sign_der(sighash) + b"\x01"
        witness.append([b"", sig_i, sig_j, keys[i].compressed, keys[j].compressed, wscript])
    raw = ser_tx(vin, destinations, locktime, witness)
    return raw, hx(sha256d(raw)[::-1]), txid_of(raw), wscript


# --------------------------------------------------------------------------
# self tests


def self_test():
    assert hx(sha256d(b"")) == hx(hashlib.sha256(hashlib.sha256(b"").digest()).digest())
    # bech32: BIP-173 P2WPKH vector
    assert (
        encode_segwit_addr("bc", 0, unhex("751e76e8199196d454941c45d1b3a323f1433bd6"))
        == "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
    )
    # BIP-143 native P2WPKH example (public doc vector)
    unsigned = unhex(
        "0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffff"
        "ef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff"
        "02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac"
        "9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000"
    )
    r = _TxReader(unsigned).parse()
    assert len(r.vin) == 2 and len(r.vout) == 2
    # txid must equal double-sha256 of the non-witness serialization
    assert txid_of(unsigned) == hx(sha256d(r.non_witness_bytes())[::-1])
    script_code = unhex("76a9141d0f172a0ecb48aee1be1f2687d2963ae33f71a188ac")
    vin = [
        (hx(p[::-1]), int.from_bytes(v, "little"), "", int.from_bytes(s, "little"))
        for p, v, sc, s in r.vin
    ]
    sh = bip143_sighash(
        vin,
        list(r.vout),
        1,
        script_code,
        600000000,
        locktime=17,
    )
    assert hx(sh) == "c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670", (
        "BIP-143 KAT failed: got " + hx(sh)
    )
    # 2-of-3 P2WSH payout build: witness shape + txid independence
    from cryptography.hazmat.primitives.asymmetric import ec as _ec
    import os as _os

    tkeys = []
    for i in range(3):
        k = Secp(int.from_bytes(sha256(f"hot test key {i}".encode()), "big").to_bytes(32, "big"))
        tkeys.append(k)
    wscript = multisig_witness_script([k.compressed for k in tkeys])
    assert wscript[:1] == b"\x52" and wscript[-1] == 0xAE and len(wscript) == 3 + 3 * 34
    fake_spend = [(hx(sha256d(b"utxo-a"))[::-1], 0, 50_000)]
    dest_spk = p2wpkh_scriptpubkey(tkeys[0].compressed)
    rawA, _, txidA, _ = build_pegout_multisig(tkeys, fake_spend, 30_000, dest_spk, sign_indices=(0, 1))
    rawB, _, txidB, _ = build_pegout_multisig(tkeys, fake_spend, 30_000, dest_spk, sign_indices=(1, 2))
    assert txidA == txidB, "payout txid must be witness-independent (approvals bind to txid)"
    r = _TxReader(rawA).parse()
    assert len(r.witness[0]) == 6, "witness = [dummy, sig, sig, pk, pk, wscript]"
    assert r.witness[0][0] == b"" and r.witness[0][-1] == wscript
    assert p2wsh_address(wscript).startswith("tb1q") and len(p2wsh_address(wscript)) == 62
    return True


if __name__ == "__main__":
    print("common self-test:", "PASS" if self_test() else "FAIL")
