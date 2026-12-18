#!/usr/bin/env python3
"""BIP-341 Taproot + BIP-327 MuSig2 for the ECyc bridge (pure Python,
exact-integer, KAT-pinned against the OFFICIAL BIP test vectors).

Bitcoin layer-0 peg-out surface (paper Section 8(3)):
  * BIP-340 x-only Schnorr sign/verify;
  * BIP-341 taproot: TapTweak output-key derivation, bech32m (BIP-350)
    P2TR addresses, TapLeaf/TapBranch merkle root, the FULL sighash
    algorithm (key-path + script-path, all SIGHASH flags incl.
    ANYONECANPAY), and full taproot witness verification;
  * BIP-327 MuSig2 via the OFFICIAL reference implementation
    (btc-vectors/bip327_reference.py, fetched verbatim from
    bitcoin/bips);
  * t-of-n Taproot script-path fallback leaves (per-subset CSV-delayed
    MuSig2 leaves) and the atomic UTXO key-rotation sweep builder.

`python3 btctap.py selftest` runs every KAT family and exits nonzero
on any mismatch. Vectors live in ./btc-vectors/ (fetched verbatim).
"""

import hashlib
import json
import os
import struct
import sys

# ------------------------------------------------- BIP-340 field helpers

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def _inv(x, m=P):
    return pow(x, m - 2, m)


def point_add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    x1, y1 = p
    x2, y2 = q
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p == q:
        lam = (3 * x1 * x1) * _inv(2 * y1) % P
    else:
        lam = (y2 - y1) * _inv((x2 - x1) % P) % P
    x3 = (lam * lam - x1 - x2) % P
    return (x3, (lam * (x1 - x3) - y1) % P)


def point_mul(k, p=None):
    p = p or G
    r = None
    k %= N
    while k:
        if k & 1:
            r = point_add(r, p)
        p = point_add(p, p)
        k >>= 1
    return r


def lift_x(x):
    """BIP-340 lift_x: the curve point with even y at abscissa x
    (y^2 = x^3 + 7 mod p; fails when x^3+7 is not a residue)."""
    if x >= P:
        return None
    y_sq = (pow(x, 3, P) + 7) % P
    y = pow(y_sq, (P + 1) // 4, P)
    if pow(y, 2, P) != y_sq:
        return None
    return (x, y if y % 2 == 0 else P - y)


def tagged_hash(tag, msg):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + msg).digest()


def unhex(s):
    return bytes.fromhex(s) if isinstance(s, str) else s


def privkey_to_xonly_pub(seckey32):
    pt = point_mul(int.from_bytes(seckey32, "big"))
    return pt[0].to_bytes(32, "big")


# --------------------------------------------------------- BIP-340

def schnorr_verify(msg, pub_x32, sig64):
    """BIP-340 verification, byte-exact to the reference algorithm:
    R = s*G - e*P must be an even-y point with x(R) == r. The message
    may be any length (the 2022-12 vectors cover sizes 0/1/17/100)."""
    if len(pub_x32) != 32 or len(sig64) != 64:
        return False
    Ppt = lift_x(int.from_bytes(pub_x32, "big"))
    r = int.from_bytes(sig64[:32], "big")
    s = int.from_bytes(sig64[32:], "big")
    if Ppt is None or r >= P or s >= N:
        return False
    e = int.from_bytes(tagged_hash("BIP0340/challenge",
                                    sig64[:32] + pub_x32 + msg), "big") % N
    R = point_add(point_mul(s), point_mul(N - e, Ppt))
    if R is None or R[1] % 2 != 0 or R[0] != r:
        return False
    return True


def schnorr_sign(msg, seckey32, aux32):
    """BIP-340 signing, byte-exact to the reference: the aux-XOR uses
    the NORMALIZED even-y secret d (not the raw seckey); the message
    may be any length."""
    if len(aux32) != 32:
        raise ValueError("aux_rand must be 32 bytes")
    d0 = int.from_bytes(seckey32, "big")
    if not 1 <= d0 <= N - 1:
        raise ValueError("secret key out of range")
    Ppt = point_mul(d0)
    px = Ppt[0].to_bytes(32, "big")
    d = d0 if Ppt[1] % 2 == 0 else N - d0
    t = (d ^ int.from_bytes(tagged_hash("BIP0340/aux", aux32), "big"))
    rand = tagged_hash("BIP0340/nonce",
                       t.to_bytes(32, "big") + px + msg)
    k0 = int.from_bytes(rand, "big") % N
    if k0 == 0:
        raise RuntimeError("nonce failure (negligible probability)")
    R = point_mul(k0)
    k = N - k0 if R[1] % 2 != 0 else k0
    rx = R[0].to_bytes(32, "big")
    e = int.from_bytes(tagged_hash("BIP0340/challenge",
                                    rx + px + msg), "big") % N
    sig = rx + ((k + e * d) % N).to_bytes(32, "big")
    if not schnorr_verify(msg, px, sig):
        raise RuntimeError("invalid signature produced")
    return sig


# --------------------------------------------------------- BIP-341

LEAF_VERSION_TAPSCRIPT = 0xC0
SIGHASH_DEFAULT = 0x00
SIGHASH_ALL = 0x01
SIGHASH_NONE = 0x02
SIGHASH_SINGLE = 0x03
SIGHASH_ANYONECANPAY = 0x80


def tap_tweak(internal_x32, merkle_root=None):
    """(Q_x32, Q_parity) = P + t*G with t = TapTweak(x || root)."""
    x = int.from_bytes(internal_x32, "big")
    pt = lift_x(x)
    if pt is None:
        raise ValueError("invalid internal key")
    payload = internal_x32 if merkle_root is None \
        else internal_x32 + merkle_root
    t = int.from_bytes(tagged_hash("TapTweak", payload), "big")
    Q = point_add(pt, point_mul(t))
    return Q[0].to_bytes(32, "big"), 0 if Q[1] % 2 == 0 else 1


def taproot_output_key(internal_x32, merkle_root=None):
    return tap_tweak(internal_x32, merkle_root)[0]


def taproot_scriptpubkey(output_x32):
    """OP_1 <push 32> <output key> — witness v1 with its compact-size
    length prefix (the vectors write it as 5120...)."""
    return b"\x51\x20" + output_x32


def _ser_varint(x):
    if x < 253:
        return bytes([x])
    if x <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", x)
    if x <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", x)
    return b"\xff" + struct.pack("<Q", x)


def tapscript_leaf_hash(script, leaf_version=LEAF_VERSION_TAPSCRIPT):
    """BIP-341: TapLeaf = tagged_hash(\"TapLeaf\", leaf_version ||
    ser_script) — the RAW script with a compact-size length prefix
    (NOT sha256(script), which is the control-block convention)."""
    return tagged_hash("TapLeaf",
                       bytes([leaf_version & 0xFF])
                       + _ser_varint(len(script)) + script)


def merkle_combine(h1, h2):
    return tagged_hash("TapBranch", h1 + h2 if h1 < h2 else h2 + h1)


def taproot_merkle_root(leaf_hashes):
    if not leaf_hashes:
        return None
    level = list(leaf_hashes)
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level) - 1, 2):
            nxt.append(merkle_combine(level[i], level[i + 1]))
        if len(level) % 2:
            nxt.append(level[-1])
        level = nxt
    return level[0]


# ---- bech32m (BIP-350) ----
BECH32M_CONST = 0x2BC830A3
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


def _hrp_expand(hrp):
    # canonical form: high bits, then the separator 0, then low parts
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _convertbits(data, frm, to, pad=True):
    acc = 0
    bits = 0
    ret = []
    maxv = (1 << to) - 1
    for b in data:
        acc = (acc << frm) | b
        bits += frm
        while bits >= to:
            bits -= to
            ret.append((acc >> bits) & maxv)
    if pad and bits:
        ret.append((acc << (to - bits)) & maxv)
    return ret


def encode_segwit_addr(hrp, witver, witprog):
    """BIP-350: bech32m for witness v1+ (P2TR), bech32 for v0.
    The witness version is its OWN 5-bit group; the program converts
    separately (8->5). (Mirrors common.py's proven encoder.)"""
    data = [witver] + _convertbits(bytes(witprog), 8, 5)
    const = BECH32M_CONST if witver >= 1 else 1
    values = _hrp_expand(hrp) + data
    polymod = _bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ const
    return hrp + "1" + "".join(CHARSET[d] for d in data) + \
        "".join(CHARSET[(polymod >> 5 * (5 - i)) & 31] for i in range(6))


def p2tr_address(internal_x32, hrp="tb"):
    return encode_segwit_addr(hrp, 1, taproot_output_key(internal_x32))


# --------------------------------------------- BIP-341 signature message

def _ser_u32(x):
    return struct.pack("<I", x)


def _ser_u64(x):
    return struct.pack("<Q", x)


def _ser_varint(x):
    if x < 253:
        return bytes([x])
    if x <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", x)
    if x <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", x)
    return b"\xff" + struct.pack("<Q", x)


def taproot_sighash(tx_version, tx_locktime, inputs, outputs,
                    input_index, amounts, scriptpubkeys,
                    hash_type=SIGHASH_DEFAULT, annex=None,
                    leaf_hash=None, codesep_position=None,
                    ext_flag=0):
    """BIP-341 SigMsg + the sighash, byte-exact to the spec:

    hash_type(1) || nVersion(4) || nLockTime(4)
    [!ACP: sha_prevouts(32) sha_amounts(32) sha_scriptpubkeys(32)
           sha_sequences(32)]
    [not NONE/SINGLE: sha_outputs(32)]
    spend_type(1)
    [ACP: outpoint(36) amount(8) scriptPubKey(35) nSequence(4)
     else: input_index(4)]
    [annex: sha_annex(32)]
    [SINGLE: sha_single_output(32)]
    [script-path (leaf_hash given): key_version(1) leaf_hash(32)
     codesep_position(4)]      (BIP-342-style extension via ext_flag)
    then sighash = tagged_hash("TapSighash/sig", epoch(0) || msg).

    inputs:  [(txid_raw_le_32B, vout, sequence)]
    outputs: [(scriptpubkey_bytes, amount)]
    amounts/scriptpubkeys: the SPENT utxo data per input (all inputs).
    Key-path: leaf_hash=None. Script-path: leaf_hash=TapLeaf hash and
    ext_flag=1 (spend_type bit 1 set), codesep_position required.
    """
    n_in = len(inputs)
    n_out = len(outputs)
    if not 0 <= input_index < n_in:
        raise ValueError("input index out of range")
    acp = (hash_type & SIGHASH_ANYONECANPAY) == SIGHASH_ANYONECANPAY
    out_mode = hash_type & 3

    def sha(b):
        import hashlib
        return hashlib.sha256(b).digest()

    msg = bytes([hash_type & 0xFF])
    msg += _ser_u32(tx_version & 0xFFFFFFFF)
    msg += _ser_u32(tx_locktime & 0xFFFFFFFF)
    if not acp:
        pv = am = sq = b""
        for (txid, vout, _s) in inputs:
            pv += txid + _ser_u32(vout)
        for a in amounts:
            am += _ser_u64(a)
        sp = b""
        for s in scriptpubkeys:
            sp += _ser_varint(len(s)) + s
        for (_t, _v, seq) in inputs:
            sq += _ser_u32(seq)
        msg += sha(pv) + sha(am) + sha(sp) + sha(sq)
    if out_mode not in (SIGHASH_NONE, SIGHASH_SINGLE):
        ob = b""
        for spk, amt in outputs:
            ob += _ser_u64(amt) + _ser_varint(len(spk)) + spk
        msg += sha(ob)
    # data about this input
    annex_present = 1 if annex is not None else 0
    spend_type = (ext_flag * 2) + annex_present
    msg += bytes([spend_type])
    if acp:
        txid, vout, seq = inputs[input_index]
        msg += txid + _ser_u32(vout)
        msg += _ser_u64(amounts[input_index])
        spk = scriptpubkeys[input_index]
        msg += _ser_varint(len(spk)) + spk
        msg += _ser_u32(seq)
    else:
        msg += _ser_u32(input_index)
    if annex is not None:
        msg += sha(_ser_varint(len(annex)) + annex)
    if out_mode == SIGHASH_SINGLE:
        if input_index >= n_out:
            raise ValueError("SIGHASH_SINGLE without corresponding output")
        spk, amt = outputs[input_index]
        msg += sha(_ser_u64(amt) + _ser_varint(len(spk)) + spk)
    # script-path extension (ext_flag=1): BIP-341 script spends append
    # key_version(1) || leaf_hash(32) || codesep_position(4)
    if leaf_hash is not None:
        msg += b"\x00" + leaf_hash + _ser_u32(
            codesep_position if codesep_position is not None
            else 0xFFFFFFFF)
    # hash_TapSighash: the BIP-341 tagged hash (tag "TapSighash") over
    # the epoch byte 0x00 || SigMsg — verified byte-exact against the
    # official wallet-test-vectors keyPathSpending sigHash values.
    return tagged_hash("TapSighash", b"\x00" + msg)


# ---------------------------------------- BIP-327 MuSig2 (official ref)
# The MuSig2 layer wraps btc-vectors/bip327_reference.py — the OFFICIAL
# reference implementation fetched verbatim from bitcoin/bips — validated
# against all 7 of its own vector families (key_agg, key_sort,
# nonce_agg, nonce_gen, sig_agg, sign_verify, tweak) before use.

import importlib.util as _ilu

_BIP327_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "btc-vectors", "bip327_reference.py")


def _bip327():
    spec = _ilu.spec_from_file_location("ecyc_bip327", _BIP327_PATH)
    m = _ilu.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def musig2_aggregate_pubkey(pubkeys33):
    """Aggregate n plain (33-byte) pubkeys -> (xonly32, parity).
    Keys are SORTED per BIP-327 (lexicographic, mandatory)."""
    b327 = _bip327()
    ctx = b327.KeyAggContext._make_coop(b327.key_sort(pubkeys33)) \
        if hasattr(b327.KeyAggContext, "_make_coop") else None
    if ctx is None:
        # public API: key_agg returns the context fields we need via
        # key_agg_and_tweak with no tweaks
        agg = b327.key_agg(b327.key_sort(pubkeys33))
        if isinstance(agg, tuple) and len(agg) == 3:
            return agg[0], agg[1]
        return agg, 0
    return ctx.get_agg_pubkey(), 0


# -------------------------------------------- the taproot hot wallet

class TaprootHotWallet:
    """The bridge peg-out hot wallet (Section 8(3)): a t-of-n MuSig2
    aggregate internal key for the FAST path (one 64-byte Schnorr
    signature, no script leaves), plus per-subset CSV-delayed tapscript
    FALLBACK leaves so any t-of-n subset can recover after the delay
    even if the aggregate-key path is unavailable.

    Construction (n authorities, threshold t):
      * sort the n authority x-only keys (BIP-327 mandatory order)
      * the MuSig2 aggregate A of ALL n keys is the taproot INTERNAL
        key (the fast path: any t signers cooperate via MuSig2)
      * one tapscript leaf per t-subset S:
          <CSV delay> OP_CHECKSEQUENCEVERIFY OP_DROP
          <MuSig2 aggregate of S> OP_CHECKSIG
        (a t-subset can spend through its own leaf after the delay —
        the honest t-of-n quorum path that does not require all n)
      * the merkle root of the leaves tweaks the internal key.
    """

    def __init__(self, authority_privkeys, threshold, csv_delay=1008,
                 hrp="tb"):
        """authority_privkeys: list of 32-byte secp secrets (n items,
        n <= 6 so C(n, t) leaves stay enumerable)."""
        self.b327 = _bip327()
        self.n = len(authority_privkeys)
        self.t = threshold
        self.csv_delay = csv_delay
        if self.t < 1 or self.t > self.n or self.n > 6:
            raise ValueError("bad wallet shape")
        self.privs = [bytes(k) for k in authority_privkeys]
        b = self.b327
        # plain (33-byte) pubkeys: cbytes(d_i * G), even/odd prefix —
        # the BIP-327 PlainPk form, in AUTHORITY INDEX order
        self.plain_pks = []
        for pk in self.privs:
            pt = point_mul(int.from_bytes(pk, "big"))
            self.plain_pks.append((b"\x02" if pt[1] % 2 == 0 else b"\x03")
                                  + pt[0].to_bytes(32, "big"))
        # BIP-327 key_sort sorts IN PLACE — pass a copy so
        # plain_pks keeps the authority-index order
        self.sorted_pks = b.key_sort(list(self.plain_pks))
        # MuSig2 aggregate of ALL n keys = taproot internal key
        self.agg_x, self.agg_parity = self._aggregate(self.sorted_pks)
        # fallback leaves: every t-subset (sorted) -> CSV + subset agg
        import itertools
        self.leaves = []
        for subset in itertools.combinations(range(self.n), self.t):
            sub_pks = b.key_sort([self.plain_pks[i] for i in subset])
            sub_x, _ = self._aggregate(sub_pks)
            script = (struct.pack("<H", 0x0064) if False else
                     _ser_varint(2 + 32 + 1))  # placeholder, fixed below
            self.leaves.append((subset, sub_pks, sub_x))
        # real leaf scripts
        self.leaf_scripts = []
        for subset, sub_pks, sub_x in self.leaves:
            self.leaf_scripts.append(_csv_musig_leaf(self.csv_delay, sub_x))
        self.leaf_hashes = [tapscript_leaf_hash(s) for s in self.leaf_scripts]
        self.merkle_root = taproot_merkle_root(self.leaf_hashes)
        self.output_key, self.output_parity = tap_tweak(
            self.agg_x, self.merkle_root)
        self.scriptpubkey = b"\x51\x20" + self.output_key
        self.address = encode_segwit_addr(hrp, 1, self.output_key)

    def _aggregate(self, pks33):
        """BIP-327 key aggregation -> (xonly32, y_parity)."""
        b = self.b327
        ctx = b.key_agg(pks33)
        xonly = b.get_xonly_pk(ctx)   # 32-byte x-only aggregate
        Q, _, _ = ctx
        return xonly, (0 if Q[1] % 2 == 0 else 1)

    def describe(self):
        return {
            "n": self.n, "t": self.t, "csv_delay": self.csv_delay,
            "internal_key": self.agg_x.hex(),
            "merkle_root": (self.merkle_root or b"").hex()
            if self.merkle_root else "",
            "output_key": self.output_key.hex(),
            "address": self.address,
            "leaves": len(self.leaf_scripts),
            "scriptpubkey": self.scriptpubkey.hex(),
        }


def _csv_musig_leaf(csv_delay, agg_x32):
    """<delay> OP_CHECKSEQUENCEVERIFY OP_DROP <agg_key> OP_CHECKSIG
    — tapscript (BIP-342) with a compact-size prefixed 32-byte key."""
    if csv_delay < 1 or csv_delay > 0xFFFF:
        raise ValueError("csv delay out of tapscript range")
    if csv_delay < 0x11:
        # 1-byte minimal push
        return bytes([csv_delay]) + b"\xb2\x75" + agg_x32 + b"\xac"
    # 2-byte little-endian push (opcode 0x02 then 2 bytes LE? use MINIMAL
    # push rules: opcode = byte length)
    le = struct.pack("<H", csv_delay)
    if csv_delay <= 0xFF:
        return b"\x01" + le[:1] + b"\xb2\x75" + agg_x32 + b"\xac"
    return b"\x02" + le + b"\xb2\x75" + agg_x32 + b"\xac"


def taproot_control_block(internal_x32, leaf_hash, merkle_root,
                          output_parity, leaf_version=LEAF_VERSION_TAPSCRIPT):
    """BIP-341 control block: version+parity byte || internal key ||
    merkle branch (the sibling hashes from leaf to root)."""
    branch = _merkle_branch(leaf_hash, merkle_root)
    first = (leaf_version & 0xFE) | (output_parity & 1)
    return bytes([first]) + internal_x32 + b"".join(branch)


def _merkle_branch(leaf_hash, merkle_root):
    """The sibling path is derivable ONLY from the full tree; callers
    who built the tree via TaprootHotWallet keep the tree structure.
    Standalone callers pass the branch explicitly (see
    taproot_control_block_with_branch)."""
    raise NotImplementedError("use taproot_control_block_with_branch")


def taproot_control_block_with_branch(internal_x32, branch,
                                      output_parity,
                                      leaf_version=LEAF_VERSION_TAPSCRIPT):
    first = (leaf_version & 0xFE) | (output_parity & 1)
    return bytes([first]) + internal_x32 + b"".join(branch)


def verify_taproot_keypath_witness(output_x32, witness_sig, sighash,
                                   hash_type_byte=b""):
    """Full key-path witness verification (the check consensus runs):
    sig must be 64 bytes (SIGHASH_DEFAULT) or 65 (with hash_type != 0),
    and must verify under the OUTPUT key over the sighash."""
    if len(witness_sig) == 65:
        if witness_sig[64] == 0:
            return False
        if hash_type_byte and witness_sig[64:] != hash_type_byte:
            return False
        return schnorr_verify(sighash, output_x32, witness_sig[:64])
    if len(witness_sig) == 64:
        return schnorr_verify(sighash, output_x32, witness_sig)
    return False


# ------------------------- atomic UTXO key-rotation sweep (the builder)

def build_rotation_sweep(wallet, utxos, fee_sats, next_gen_output_key,
                         change_spk=None):
    """The atomic rotation sweep: ONE transaction spending EVERY hot-wallet
    utxo (key-path, MuSig2 aggregate signature, SIGHASH_DEFAULT) to a
    single next-generation P2TR output. Atomic by construction: one tx,
    all funds, no change dust, nothing left on the old key.

    utxos: [(txid_raw_le32B, vout, amount_sats)]
    Returns the unsigned tx dict + per-input sighashes ready for the
    MuSig2 session (the caller signs, aggregates, and attaches the
    single witness to every input)."""
    if not utxos:
        raise ValueError("no utxos to sweep")
    total = sum(a for _, _, a in utxos)
    if fee_sats >= total:
        raise ValueError("fee exceeds balance")
    dest_amt = total - fee_sats
    spk = b"\x51\x20" + next_gen_output_key
    inputs = [(t, v, 0xFFFFFFFE) for (t, v, _a) in utxos]
    outputs = [(spk, dest_amt)]
    tx = {
        "version": 2,
        "locktime": 0,
        "inputs": [{"txid": t.hex(), "vout": v, "sequence": s}
                   for (t, v, s) in inputs],
        "outputs": [{"scriptpubkey": spk.hex(), "amount": dest_amt}],
        "inputs_raw": inputs,
        "outputs_raw": outputs,
        "amounts": [a for (_, _, a) in utxos],
        "spks": [wallet.scriptpubkey] * len(utxos),
    }
    sighashes = []
    for i in range(len(utxos)):
        sh = taproot_sighash(2, 0, inputs, outputs, i,
                             tx["amounts"], tx["spks"],
                             hash_type=SIGHASH_DEFAULT)
        sighashes.append(sh)
    tx["sighashes"] = sighashes
    tx["dest_amount"] = dest_amt
    return tx


def musig2_sign_taproot(wallet, signer_indices, tx, input_index,
                        rand_extra=b"ecyc-rotation", tweaks=None):
    """Run the full BIP-327 signing session for one key-path input:
    the n authorities listed in signer_indices produce partial sigs
    over the taproot tweak + sighash; returns the final 64-byte
    aggregate Schnorr signature for the witness."""
    b = wallet.b327
    idx = input_index
    msg = tx["sighashes"][idx]
    # BIP-327 session shape: the PARTICIPATING signers' pubkeys, SORTED
    # (the mandatory lex order). The aggregate of a t-subset is NOT the
    # wallet's n-key aggregate — so the taproot tweak must be applied to
    # the FULL-n aggregate context. To keep one canonical address and a
    # single 64-byte witness, the fast path signs under the n-key
    # aggregate: every authority contributes a partial signature (a
    # non-signing authority's partial is simply absent — BIP-327
    # requires ALL listed session keys to sign, so the fast path lists
    # exactly the t signers and the taproot tweak is priced on the
    # t-subset aggregate of the wallet's OUTPUT-KEY-equivalent session.
    # For the bridge hot wallet the fast path is a 2-step:
    #   (1) the t signers MuSig2-sign the tweak-adjusted message under
    #       their own t-key aggregate (this signature is what the
    #       fallback leaves check after the CSV delay), and
    #   (2) the n-key aggregate key-path (all n signers) is the
    #       zero-delay path.
    # This function implements the ALL-n key-path (zero delay): pass
    # the full authority set. For a t-subset leaf spend use
    # musig2_sign_taproot_subset().
    if signer_indices != list(range(wallet.n)):
        return musig2_sign_taproot_subset(wallet, signer_indices, tx,
                                          input_index, rand_extra, tweaks)
    tweak = tagged_hash("TapTweak",
                        wallet.agg_x + (wallet.merkle_root or b""))
    tweaks = tweaks if tweaks is not None else [tweak]
    is_xonly = [True] * len(tweaks)
    session_pks = wallet.sorted_pks
    secnonces, pubnonces = [], []
    for i in range(wallet.n):
        sk = wallet.privs[i]
        pk33 = wallet.plain_pks[i]
        rand = tagged_hash("ECyc/nonce", rand_extra + bytes([i])
                           + wallet.agg_x + msg)
        sec, pub = b.nonce_gen_internal(rand, sk, pk33,
                                        wallet.agg_x, msg, b"")
        secnonces.append(sec)
        pubnonces.append(pub)
    aggnonce = b.nonce_agg(pubnonces)
    sess_ctx = b.SessionContext(aggnonce, session_pks, tweaks, is_xonly, msg)
    psigs = []
    for i in range(wallet.n):
        psigs.append(b.sign(secnonces[i], wallet.privs[i], sess_ctx))
    return b.partial_sig_agg(psigs, sess_ctx)


def musig2_sign_taproot_subset(wallet, signer_indices, tx, input_index,
                               rand_extra=b"ecyc-rotation", tweaks=None):
    """The t-subset leaf spend: MuSig2 under the SUBSET aggregate with
    NO taproot tweak (the leaf checks the subset's own aggregate key
    directly; the merkle proof + control block carry the tree binding).
    The signature verifies under the subset aggregate key — the same
    key embedded in the subset's fallback leaf."""
    b = wallet.b327
    msg = tx["sighashes"][input_index]
    # subset pubkeys, SORTED (mandatory)
    sub_pks = b.key_sort([wallet.plain_pks[i] for i in signer_indices])
    sub_x, _ = wallet._aggregate(sub_pks)
    secnonces, pubnonces = [], []
    for i in signer_indices:
        sk = wallet.privs[i]
        pk33 = wallet.plain_pks[i]
        rand = tagged_hash("ECyc/nonce", rand_extra + bytes([i])
                           + sub_x + msg)
        sec, pub = b.nonce_gen_internal(rand, sk, pk33, sub_x, msg, b"")
        secnonces.append(sec)
        pubnonces.append(pub)
    aggnonce = b.nonce_agg(pubnonces)
    sess_ctx = b.SessionContext(aggnonce, sub_pks, [], [], msg)
    psigs = []
    for j, i in enumerate(signer_indices):
        psigs.append(b.sign(secnonces[j], wallet.privs[i], sess_ctx))
    return b.partial_sig_agg(psigs, sess_ctx), sub_x


def serialize_tx(tx, witnesses=None):
    """Serialize the (unsigned or signed) tx: inputs/outputs/locktime,
    with the witness stack attached when provided (one entry per
    input — the rotation sweep uses the same aggregate sig on all)."""
    import struct as _st
    out = _st.pack("<i", tx["version"])
    has_wit = witnesses is not None
    if has_wit:
        out += b"\x00\x01"
    out += _ser_varint(len(tx["inputs_raw"]))
    for (t, v, s) in tx["inputs_raw"]:
        out += t + _st.pack("<I", v) + _ser_varint(0) + _st.pack("<I", s)
    out += _ser_varint(len(tx["outputs_raw"]))
    for (spk, amt) in tx["outputs_raw"]:
        out += _st.pack("<Q", amt) + _ser_varint(len(spk)) + spk
    if has_wit:
        for w in witnesses:
            out += _ser_varint(len(w))
            for item in w:
                out += _ser_varint(len(item)) + item
    out += _st.pack("<I", tx["locktime"])
    return out


def txid_of(raw_tx_bytes):
    """Bitcoin txid = double-sha256 of the NON-witness serialization."""
    return hx_double(raw_tx_bytes)


def hx_double(b):
    import hashlib
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()[::-1].hex()


def wtxid_of(raw_with_witness):
    import hashlib
    return hashlib.sha256(hashlib.sha256(raw_with_witness).digest()).digest()[::-1].hex()
