# P2QRH-ECyc signer state management (docs/state.md)

The deliberate design point of ECyc-SIS versus stateful hash-based
schemes (XMSS/FXMSS lineage, e.g. SHRINCS): **there is no signer state
to manage**. This page documents why, and the two stateful things
that DO exist.

## 1. The nonce stream (stateless)

Signing is rejection-sampled:

```
attempt:
  y  ← PRNG(key_seed ⊕ context ‖ attempt)   -- splitmix64 over BLAKE3 seed
  R  = A·y
  r_hi = HighBits_α(R)
  c  = derive_challenge(DOMAIN, a_seed, pk, r_hi, context)   -- BLAKE3 FS
  z  = y + c·x
  if ‖z‖∞ ≤ B − w: emit (r_hi, z, attempt)
  else: attempt += 1
```

The mask `y` is a pure function of `(key_seed, context, attempt)`.
There is NO global counter, NO used-once index, NO possibility of
the stateful-scheme failure mode (reusing an OTP index exposes the
key). Signing the same context twice yields the same signature
(scheme-level determinism); signing different contexts is trivially
safe. Wallets can fork, clone, roll back and re-derive without
bricking funds.

## 2. Telemetry (the visible rejection count)

`tries` is emitted in every transcript BY DESIGN. The v3
side-channel audit (`ecyc-sig` tests) shows per-attempt acceptance is
key-independent (binomial prediction 3.00 out-of-box mean; heavy vs
light secret keys indistinguishable at 5σ). Reviewers should treat
the count as public data; if a future profile wants to hide it,
fixed-iteration signing (pad to a constant attempt count) costs
~14× p_acc at v3 — measurable, not assumed.

## 3. Key lifecycle

* `key_seed` (32 bytes) → ternary secret `x` (deterministic
  derivation, `sample_ternary_key`); `pk = A·x`.
* Key rotation = generate a new seed; the L1 curve-continuation
  record (`attest`) lets an EXISTING secp256k1 key publicly bind
  itself to the new PQ account — continuity is attestable, not
  assumed.
* No HSM recovery semantics beyond the seed; the seed is the key.
