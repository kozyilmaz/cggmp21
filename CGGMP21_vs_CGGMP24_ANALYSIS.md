# Comprehensive Comparison: cggmp21 vs cggmp24

This document is a side-by-side analysis of `origin/m` (cggmp21) and `cggmp24/m`
(cggmp24) covering keygen, aux-info / refresh, signing, ZK proofs, security
parameters, key-share schema, and the public API. All file references resolve
to the working tree (`cggmp24/...`) or to `git show origin/m:cggmp21/...` for
the old branch.

---

## 0. High-level summary

cggmp24 is a structurally compatible but cryptographically rebuilt rev of the
protocol. Three forces drove the changes:

1. **The CGGMP24 paper revision** introduces *El-Gamal–bound* ZK proofs
   (Πenc-elg and Πelog) that simultaneously prove Paillier ciphertext range
   *and* equality with an elliptic-curve commitment. cggmp24's signing
   protocol is rewritten around these.
2. **Two security incidents** (raw-signing forgery against presignatures and
   HD-derivation reuse) — disclosed at
   dfns.co/article/cggmp21-vulnerabilities-patched-and-explained — drove an
   API/type-system rebuild on the signing path.
3. **A cleaner security model**: decouple ECDSA security (κ) from RSA size,
   decouple Paillier moduli from Ring-Pedersen moduli, decouple refresh from
   aux-only protocols.

Round structure and on-the-wire shape stay roughly the same: keygen is still
3 rounds, signing is still 4 rounds. Inside the rounds, the cryptography is
different.

---

## 1. Security parameters

### Type renaming

| cggmp21 | cggmp24 |
|---|---|
| `SECURITY_BITS` / `SECURITY_BYTES` | `KAPPA_BITS` / `KAPPA_BYTES` |
| `L::Rid` (random-id byte array) | `L::KappaBytes` |

### New explicit RSA parameters

cggmp21 derived RSA sizes by multiplying κ (`4·SECURITY_BITS` for primes,
`8·SECURITY_BITS` for the modulus). cggmp24 promotes them to first-class
constants on the trait:

```rust
// cggmp24/src/security_level.rs
const RSA_PRIME_BITLEN: u32;
const RSA_PUBKEY_BITLEN: u32;
```

### Concrete values

| Constant | cggmp21 `SecurityLevel128` | cggmp24 `SecurityLevel128` | cggmp24 `SecurityLevel192` (new) |
|---|---|---|---|
| κ (security bits) | 384 | 256 | 384 |
| `RSA_PRIME_BITLEN` | (implicit 1536) | 1536 | 3840 |
| `RSA_PUBKEY_BITLEN` | (implicit 3072) | **3071** | 7679 |
| `EPSILON` | 230 | 512 (= 2κ) | 768 |
| `ELL` | 256 | 256 | 384 (= κ) |
| `ELL_PRIME` | 848 | 1280 (= 5κ) | 1920 |
| `M` | 128 | 128 | 128 |

`SecurityLevel192` is new in cggmp24.

### Exponent range formula

```rust
// cggmp21/src/security_level.rs
x_bits = max(ELL + EPSILON + 4·SECURITY_BITS, ELL_PRIME + EPSILON)
y_bits = ELL + EPSILON + 8·SECURITY_BITS

// cggmp24/src/security_level.rs
x_bits = max(ELL + EPSILON + RSA_PRIME_BITLEN, ELL_PRIME + EPSILON)
y_bits = ELL + EPSILON + (RSA_PUBKEY_BITLEN + 4)
```

Why this matters: the cggmp21 bound was *implicitly* tied to the RSA size via
the κ multiplier; cggmp24 makes the tie *explicit*. If a user instantiates
`RSA_PRIME_BITLEN` independently, range proofs scale correctly without an
indirect κ tweak.

---

## 2. Keygen (non-threshold and threshold)

Round count is the same (3 rounds: commit → decommit → Schnorr PoK). Two
algorithmic differences and one structural rename.

### 2.1 Schnorr PoK challenge is now bound to the statement

In cggmp21 the Fiat-Shamir challenge for the Schnorr proof-of-knowledge of
`x_i` digests only the context:

```rust
// cggmp21-keygen/src/non_threshold.rs (unambiguous mod)
pub struct SchnorrPok<'a> {
    pub sid: ExecutionId<'a>,
    pub prover: u16,
    #[udigest(as_bytes)] pub rid: &'a [u8],
}
```

cggmp24 also folds the public key share `X` and the Schnorr commitment into
the hash:

```rust
// cggmp24-keygen/src/non_threshold.rs
pub struct SchnorrPok<'a, E: Curve> {
    pub sid: ExecutionId<'a>,
    pub prover: u16,
    #[udigest(as_bytes)] pub rid: &'a [u8],
    pub X: &'a generic_ec::NonZero<generic_ec::Point<E>>,
    pub sch_commit: &'a generic_ec_zkp::schnorr_pok::Commit<E>,
}
```

This is the standard "strong Fiat-Shamir" tightening — without `X` and
`sch_commit` in the challenge, an adversary has more freedom to mix-and-match
commitments across malicious sessions. (The threshold variant already
digested `y, h` in cggmp21, so it's unchanged there.)

### 2.2 Rid type rename

`MsgRound2`'s `rid` and `decommit` fields change type:

```rust
// cggmp21:  pub rid: L::Rid,         pub decommit: L::Rid,
// cggmp24:  pub rid: L::KappaBytes,  pub decommit: L::KappaBytes,
```

Semantically identical (random κ-byte array), but it brings keygen in line
with the new security-level vocabulary.

### 2.3 Hash domain tags bump

`#[udigest(tag = prefixed!(...))]` now expands to `dfns.cggmp24.keygen....`
instead of `dfns.cggmp21.keygen....`. This is intentional protocol-version
separation — cross-version replay is impossible by construction.

### 2.4 Threshold keygen (VSS / Feldman)

No algorithmic change. `MsgRound2Broad` carries the same wire layout (`rid`,
`F: Polynomial<Point<E>>`, `sch_commit`, optional `chain_code`, `decommit`)
— the only diff is the `rid`/`decommit` type rename from `L::Rid` to
`L::KappaBytes` (still a κ-byte array). `MsgRound2Uni { sigma: Scalar<E> }`
is identical. The Feldman check at line 334 of both threshold files
(`d.F.value(Scalar::from(i + 1)) != Point::generator() * s.sigma`) is
unchanged.

---

## 3. Aux-info / key refresh

This is the most invasive structural rework.

### 3.1 The "two protocols" → "one protocol" collapse

cggmp21 ships two distinct flows:

- `KeyRefreshBuilder::new(eid, key_share, primes)` →
  `non_threshold::run_refresh()` → returns a *new* `KeyShare<E,L>`
  (rerandomized core + fresh aux).
- `AuxInfoGenerationBuilder::new_aux_gen(eid, i, n, primes)` →
  `aux_only::run_aux_gen()` → returns `AuxInfo<L>` alone.

cggmp24 has no equivalent of cggmp21's `cggmp21/src/key_refresh/non_threshold.rs`
— only `aux_only.rs` remains under `cggmp24/src/key_refresh/`. Only one entry
point remains:

- `AuxInfoBuilder::new_aux_gen(eid, i, n, primes)` →
  `aux_only::run_aux_gen()` → `AuxInfo<L>`.

To refresh, callers now do it explicitly: take an existing `key_share.core`,
generate fresh aux, then recombine with `DirtyKeyShare::from_parts(...)`.
This forces intent (you don't accidentally re-share `x_i`) and matches the
CGGMP24 paper's observation that the same aux can back many key shares.

### 3.2 Pregenerated primes: 2 → 4

```rust
// cggmp21
pub struct PregeneratedPrimes<L> { p: Integer, q: Integer, ... }
// generate: 2 safe primes of size 4·SECURITY_BITS

// cggmp24
pub struct PregeneratedPrimes<L> { primes: [Integer; 4], ... }
// generate: 4 safe primes of size RSA_PRIME_BITLEN
```

The four primes split into `[p, q, hat_p, hat_q]` and feed two distinct
moduli:

```rust
// cggmp24/src/key_refresh/aux_only.rs
let [p, q, hat_p, hat_q] = pregenerated.into_primes();
let N = &p * &q;                                                       // Paillier modulus
let (pedersen_params, phi_hat_N, lambda) =
    utils::generate_pedersen_params(rng, hat_p, hat_q)?;               // separate hat_N for Pedersen
```

### 3.3 Per-party split moduli: Paillier `N` and Pedersen `hat_N`

`MsgRound2` in aux-only now carries two moduli per party:

```rust
// cggmp21/src/key_refresh/aux_only.rs
pub struct MsgRound2<L> { pub N: Integer, pub s: Integer, pub t: Integer, ... }

// cggmp24/src/key_refresh/aux_only.rs
pub struct MsgRound2<L> {
    pub N: Integer,
    pub hat_N: Integer,   // separate Ring-Pedersen modulus
    pub s: Integer,
    pub t: Integer,
    pub params_proof: π_prm::Proof<{ crate::security_level::M }>,
    ...
}
```

The Πprm proof now certifies `(hat_N, s, t)` instead of `(N, s, t)`. Πmod
still certifies that the Paillier `N` is a Blum integer (Paillier-Blum); Πfac
still proves no-small-factors. Πmod's wire shape goes from
`(Commitment, Proof)` to a unified `NiProof`, matching paillier-zk's new
non-interactive interface.

The cryptographic upshot: ZK proofs operate over `hat_N` while signing
operates over `N`. The two RSA assumptions are now independent — a weakness
in one party's Pedersen factorization doesn't immediately compromise their
Paillier ciphertexts, and vice-versa.

---

## 4. Signing — round by round

The same 4-round skeleton, but the rounds carry new El-Gamal commitments,
the proof suite is replaced, presignature is split into secret/public halves,
and Round 3 gains a second consistency check.

### 4.1 Round 1a (broadcast): commits to ephemeral material

```rust
// cggmp21
struct MsgRound1a { K, G }                              // 2 Paillier ciphertexts

// cggmp24
struct MsgRound1a { K, G, Y, A1, A2, B1, B2 }           // + 5 curve points
```

The new points are an El-Gamal "key + commitments" bundle:
- `Y_i = y_i · G`           — per-round El-Gamal public key
- `A_i,1 = a_i · G`, `A_i,2 = a_i · Y_i + k_i · G`     — El-Gamal commitment to `k_i`
- `B_i,1 = b_i · G`, `B_i,2 = b_i · Y_i + γ_i · G`     — El-Gamal commitment to `γ_i`

`a_i`, `b_i`, `y_i` are fresh per-session secrets; they live in the prover's
state and feed the proofs in Round 1b.

### 4.2 Round 1b (P2P): Πenc → Πenc-elg, doubled

```rust
// cggmp21
struct MsgRound1b { psi0: (pi_enc::Commitment, pi_enc::Proof) }    // K only

// cggmp24
struct MsgRound1b { psi0: pi_enc_elg::NiProof<E>,                  // proves K  ↔ A_i
                    psi1: pi_enc_elg::NiProof<E> }                 // proves G  ↔ B_i
```

Πenc-elg simultaneously proves (a) the Paillier plaintext lies in `±2^(ℓ+ε)`
and (b) it matches the value committed by `A_i,1, A_i,2` under base `Y_i`.
The old Πenc proved only (a). Doubling to `{psi0, psi1}` lets the protocol
bind both `K_i = Enc(k_i)` and `G_i = Enc(γ_i)` to their respective curve
commitments — cggmp21 only proved range on `K`, leaving `G`'s correctness to
be argued later via Πlog.

### 4.3 Round 2 (P2P): Πlog → Πelog, plus a broadcast Πelog

```rust
// cggmp21
struct MsgRound2 { Gamma, D, F, hat_D, hat_F,
                   psi:       (pi_aff::Commitment<E>, pi_aff::Proof),
                   hat_psi:   (pi_aff::Commitment<E>, pi_aff::Proof),
                   psi_prime: (pi_log::Commitment<E>, pi_log::Proof) }

// cggmp24
struct MsgRound2 { Gamma, D, F, hat_D, hat_F,
                   tilde_psi: pi_elog::NiProof<E>,    // NEW: ties B_i,* to Γ_i
                   psi_j:     pi_aff::NiProof<E>,
                   hat_psi_j: pi_aff::NiProof<E> }
```

Πelog (`paillier-zk::dlog_with_el_gamal_commitment`) proves the El-Gamal
commitment `M = λX + yG` encodes the same discrete log `y` as a public point
`Y = yH`. Here it certifies that `(B_i,1, B_i,2)` from Round 1 encodes the
same `γ_i` whose ECDSA-side image is `Γ_i = γ_i · G`. That subsumes
cggmp21's Πlog on `psi_prime`.

Πaff-g is structurally unchanged but the wire layout collapses from
`(Commitment, Proof)` to `NiProof` (paillier-zk now publishes non-interactive
variants directly).

### 4.4 Round 3 (broadcast): adds `S` and a second consistency check

```rust
// cggmp21
struct MsgRound3 { delta, Delta,
                   psi_prime_prime: (pi_log::Commitment<E>, pi_log::Proof) }

// cggmp24
struct MsgRound3 { delta, S, Delta,            // S is new
                   psi_prime: pi_elog::NiProof<E> }
```

`S_i = χ_i · Γ` is a new public commitment that lets every party verify
`pk · δ = S` *in addition to* the classic `G · δ = Δ`:

```rust
// cggmp24/src/signing.rs ~line 1406
if Point::generator() * delta != Delta || pk * delta != S {
    return Err(SigningAborted::MismatchedDelta.into());
}
```

cggmp21 only checked `G·δ = Δ`. The new check ties the aggregated `δ` to the
long-term public key, closing a class of malleability/forgery paths against
the threshold sum.

`psi_prime` is again Πelog, now with the `prime: true` discriminator in the
unambiguous transcript, certifying that `(A_i,1, A_i,2)` from Round 1 encodes
the same `k_i` whose ephemeral image is `Δ_i = k_i · Γ`.

### 4.5 Round 4 (broadcast): `r` is no longer transmitted

```rust
// cggmp21
struct PartialSignature<E> { r: Scalar<E>, sigma: Scalar<E> }
fn issue_partial_signature(...) -> PartialSignature {
    let r = self.R.x().to_scalar();
    let m = msg.to_scalar();
    let sigma_i = self.k * m + r * self.chi;
    ...
}
fn combine(parts: &[PartialSignature<E>]) -> Option<Signature<E>> {
    let r = NonZero::from_scalar(parts[0].r)?;           // trust first party's r
    let s = NonZero::from_scalar(parts.iter().map(|p| p.sigma).sum())?;
    Some(Signature { r, s }.normalize_s())
}

// cggmp24
struct PartialSignature<E> { sigma: Scalar<E> }          // just one scalar
fn combine(parts: &[PartialSignature<E>],
           public: &PresignaturePublicData<E>,
           m: DataToSign<E>) -> Option<Signature<E>> {
    let r = public.Gamma.x().to_scalar();                // derived from shared Γ
    for (p, c) in parts.iter().zip(&public.commitments) {
        if p.sigma * public.Gamma                        // VERIFY each partial
           != m.to_scalar() * c.tilde_Delta + r * c.tilde_S {
            return None;
        }
    }
    let sigma: Scalar<E> = parts.iter().map(|p| &p.sigma).sum();
    Some(Signature { r: NonZero::from_scalar(r)?, s: NonZero::from_scalar(sigma)? }.normalize_s())
}
```

Two consequences: (a) `r` is canonically derived from the agreed `Γ`,
eliminating a "byzantine `r`" failure mode where a malicious party transmits
a stale `r`; (b) each partial is individually verifiable against its public
commitment, the foundation for proper identifiable abort.

### 4.6 Presignature schema split

```rust
// cggmp21
struct Presignature<E> { R: NonZero<Point<E>>, k: SecretScalar<E>, chi: SecretScalar<E> }

// cggmp24
struct Presignature<E> { Gamma: NonZero<Point<E>>, tilde_k: SecretScalar<E>, tilde_chi: SecretScalar<E> }
struct PresignaturePublicData<E> { Gamma, commitments: Vec<PresignatureCommitment<E>> }
struct PresignatureCommitment<E>  { tilde_Delta: Point<E>, tilde_S: Point<E> }
```

The `tilde_*` scalars are the cggmp21 `k`/`χ` rescaled by `δ⁻¹` so that the
final sum collapses without a separate inverse. The `PresignaturePublicData`
half can be archived or sent to a non-signer (auditor, smart contract) to
verify partials independently. Presigning now returns the tuple
`(Presignature, PresignaturePublicData)`.

### 4.7 Identifiable abort

Both versions still fall short of *full* identifiable abort (the
proof-of-innocence broadcasts aren't implemented). But cggmp24 expands the
*detectable* failures:

| Detection point | cggmp21 | cggmp24 |
|---|---|---|
| Round 1b Πenc on K | yes (1 proof) | yes (Πenc-elg ψ₀) |
| Round 1b Πenc on G | — | yes (Πenc-elg ψ₁) |
| Round 2 Πaff-g (ψ, ψ̂) | yes | yes |
| Round 2 Πlog / Πelog | yes (Πlog ψ′) | yes (Πelog ψ̃) |
| Round 3 Πlog / Πelog | yes (Πlog ψ″) | yes (Πelog ψ′) |
| Round 3 consistency | `G·δ = Δ` | `G·δ = Δ` **and** `pk·δ = S` |
| Round 4 partial sig | no check | per-party verification in `combine` |
| Round 1a reliability | optional broadcast echo | optional broadcast echo |

The `SigningAborted` enum gains a richer `AbortBlame` payload that already
includes the structured information needed to point at a specific cheater.

### 4.8 DataToSign API + presignature-reuse hardening

cggmp21:

```rust
pub struct DataToSign<E>(Scalar<E>);
impl<E> DataToSign<E> {
    pub fn digest<D: Digest>(data: &[u8]) -> Self { ... }
    pub fn from_scalar(scalar: Scalar<E>) -> Self { Self(scalar) }   // unguarded
}
```

cggmp24 splits this into two types and a trait:

```rust
pub struct DataToSign<E>(Scalar<E>);                                  // preimage known
pub struct PrehashedDataToSign<E>(Scalar<E>);                         // preimage may be unknown
pub trait AnyDataToSign<E> { fn to_scalar(&self) -> Scalar<E>; }      // either is fine

#[cfg(feature = "insecure-assume-preimage-known")]
impl<E> PrehashedDataToSign<E> {
    pub fn insecure_assume_preimage_known(self) -> DataToSign<E> { ... }
}
```

The presignature path is type-fenced: `Presignature::issue_partial_signature`
only accepts `DataToSign`, never `PrehashedDataToSign`. Full live signing
accepts `&dyn AnyDataToSign`. This is the type-level patch for the
"raw-signing-with-presignature" forgery disclosed by dfns.

HD derivation moved off `Presignature` (cggmp21 had
`Presignature::set_derivation_path*`) and onto `SigningBuilder` (cggmp24,
`cggmp24/src/signing.rs:482–536`). Derivation is now baked into the
protocol's per-session state, so all parties derive consistently before
generating a presignature — closing the second attack where stale presigs
were reused across different derivation paths.

---

## 5. Zero-knowledge proof library (`paillier-zk`)

### 5.1 The crate moved in-tree

cggmp21 used the external crate `paillier-zk = "0.4.3"`. cggmp24 vendors it
as a workspace member at `paillier-zk/` and uses
`version = "0.7.0-alpha.4"`. The crate root files `cggmp{21,24}/src/zk.rs`
are unchanged — both contain only `pub mod ring_pedersen_parameters;`. The
Πprm proof lives inside the cggmp crate itself
(`cggmp{21,24}/src/zk/ring_pedersen_parameters.rs`) in both versions, not
in paillier-zk. Everything else is in `paillier-zk/src/`.

### 5.2 Proof inventory

Top-level proof modules in cggmp24's `paillier-zk/src/`:

| Module | Paper symbol | Used by cggmp21 signing/aux? | Used by cggmp24 signing/aux? |
|---|---|---|---|
| `paillier_encryption_in_range` | Πenc | yes (signing Round 1b) | not as a proof in signing; its `Aux` type is reused as `π_enc::Aux` in `cggmp24/src/key_share.rs` |
| `paillier_encryption_in_range_with_el_gamal` | **Πenc-elg** | — (new) | yes (signing Round 1b ×2) |
| `dlog_with_el_gamal_commitment` | **Πelog** | — (new) | yes (signing Rounds 2 & 3) |
| `paillier_affine_operation_in_range` | Πaff-g | yes | yes |
| `paillier_blum_modulus` | Πmod | yes (aux gen) | yes (aux gen) |
| `no_small_factor` | Πfac | yes (aux gen) | yes (aux gen) |

Two more proof types are referenced by name in this analysis but live
outside cggmp24's paillier-zk crate:

- **Πlog**
  (`group_element_vs_paillier_encryption_in_range`) — was present in the
  external paillier-zk 0.4.3 that cggmp21 depended on, and cggmp21's signing
  imports it as `pi_log`. It is **not** present in cggmp24's vendored
  paillier-zk; its role in signing is taken over by Πelog.
- **Πprm** (`ring_pedersen_parameters`) — lives in
  `cggmp{21,24}/src/zk/ring_pedersen_parameters.rs` in both versions, not
  in paillier-zk.

The two new modules (Πenc-elg, Πelog) are the core CGGMP24 contribution.

### 5.3 What the new proofs prove

**Πenc-elg** (`paillier-zk/src/paillier_encryption_in_range_with_el_gamal.rs`):
> Common inputs: aux, security params (ℓ, ε), curve E, Paillier pk, ciphertext, points A, B, X.
> Witness: plaintext, nonce, scalars a, b such that plaintext ∈ ±2^ℓ, `ciphertext = Enc(plaintext; nonce)`, `A = a·G`, `B = b·G`, `X = (ab + plaintext)·G`.
> Guarantee: plaintext ∈ ±2^(ℓ+ε).

**Πelog** (`paillier-zk/src/dlog_with_el_gamal_commitment.rs`):
> Common inputs: points L, M, X, Y, H on E.
> Witness: scalars y, λ such that `L = λG`, `M = λX + yG`, `Y = yH`.

Both proofs operate jointly in the elliptic-curve group and the Paillier
integers, which is what lets cggmp24 replace the "Πenc + Πlog" pair from
cggmp21 with a single per-relation proof.

### 5.4 Non-interactive wrappers

cggmp21 returns `(Commitment, Proof)` tuples (a hold-over from the
interactive form). cggmp24's paillier-zk exports `NiProof<E>` types for each
proof, derived deterministically via Fiat-Shamir using the new `rand_hash`
dependency and unambiguous tagged transcripts. The protocol consumers
shorten from a manually-built `(Commitment, Proof)` to a single
`NiProof::prove(...)` call.

---

## 6. KeyShare schema and the cggmp21-compat shim

```rust
// cggmp21/src/key_share.rs
pub struct DirtyAuxInfo<L> {
    pub p: Integer,
    pub q: Integer,
    pub parties: Vec<PartyAux>,
}
pub struct PartyAux {
    pub N: Integer,
    pub s: Integer,
    pub t: Integer,
    pub multiexp: Option<Arc<MultiexpTable>>,
    pub crt:      Option<CrtExp>,
}

// cggmp24/src/key_share.rs
pub struct DirtyAuxInfo<L> {
    pub p: Integer,
    pub q: Integer,
    pub N:               Vec<Integer>,        // per-party Paillier moduli
    pub pedersen_params: Vec<PedersenParams>, // per-party Ring-Pedersen
}
pub struct PedersenParams {
    pub hat_N: Integer,                       // separate from N!
    pub s: Integer,
    pub t: Integer,
    pub multiexp: Option<Arc<MultiexpTable>>,
    pub crt:      Option<CrtExp>,
}
```

The validation code in cggmp24 separately enforces
`validate_secret_paillier_prime_size` for `(p, q)` and
`validate_public_paillier_key_size` for each `pedersen_params[i].hat_N`, and
the consistency check now indexes `aux.N[i]` instead of
`aux.parties[i].N`.

**Migration shim.** Per `CGGMP21_MIGRATION.md` §3, cggmp24 ships
`cggmp24::key_share::cggmp21_compat::ExtractCoreShare`, a
`serde::Deserialize`-only adapter that reads an old `cggmp21::KeyShare` and
pulls out just the "core" (the `IncompleteKeyShare`). You then regenerate
aux with `cggmp24::aux_info_gen()` and recombine via
`DirtyKeyShare::from_parts(...)`. The aux side is not forward-compatible —
there's no shim for it.

---

## 7. Packaging and dependencies

| Item | cggmp21 | cggmp24 |
|---|---|---|
| Top-level crate | `cggmp21`, `cggmp21-keygen` | `cggmp24`, `cggmp24-keygen` |
| paillier-zk | external 0.4.3 | in-tree workspace member 0.7.0-alpha.4 |
| Big-integer backend | `rug` (GMP/MPFR, LGPL-3.0+) — direct workspace dep | `fast_paillier::backend::Integer`, defaults to **`num-bigint`** (MIT/Apache), `backend-rug` opt-in |
| `no_std` / wasm | partial | full no_std + wasm CI gate |
| `fast-paillier` | not a direct workspace dep (transitive via paillier-zk 0.4.3) | direct workspace dep at 0.3.2 |
| `generic-ec` | 0.4.1 | 0.5 |
| `key-share` | 0.6 | 0.7 |
| Supported curves | secp256k1, secp256r1, stark | adds **secp384r1** |

The backend change is the most user-facing: code that previously did
`integer.to_digits::<u8>(rug::integer::Order::Msf)` now does
`integer.to_bytes_msf()`. cggmp24 re-exports `cggmp24::fast_paillier` and
`cggmp24::backend` so dependents don't need to add direct deps.

---

## 8. What didn't change

cggmp24 is a substantial rework, but several invariants were intentionally
preserved. Knowing what *stayed* the same helps gauge migration effort and
explains why the `cggmp21_compat::ExtractCoreShare` shim is even possible.

**Protocol structure (wire-level skeleton).**
- **Round counts**: keygen is still 3 rounds (`MsgRound1` commit →
  `MsgRound2` decommit → `MsgRound3` Schnorr PoK); signing is still 4 rounds
  + an optional `MsgReliabilityCheck` echo. No new round trips were added,
  so total latency on the network is unchanged.
- **Threshold keygen mechanics**: Feldman VSS over a polynomial `F` of
  degree `t-1` with shares `σ_{i,j} = F(j)`. The verification check at line
  334 of both `threshold.rs` files is identical:
  `F.value(Scalar::from(i + 1)) != Point::generator() * sigma`. Lagrange
  interpolation, subset selection, and core-share reconstruction are
  unchanged.
- **Schnorr PoK skeleton**: commit `A = αG`, reveal `X = xG`, prove with
  `z = α + c·x`. Only the challenge `c`'s Fiat-Shamir transcript was
  tightened (§2.1) — the proof shape and verifier check are the same.

**Cryptographic primitives (same paper, same statements).**
- **Πmod, Πfac, Πprm, Πaff-g**: same statements, same witnesses, same
  soundness/HVZK arguments as the CGGMP21 paper. The wire encoding moved
  from `(Commitment, Proof)` tuples to single `NiProof` objects (the
  underlying Fiat-Shamir transform is the same — just packaged differently
  by paillier-zk 0.7).
- **Πaff-g**'s paillier-zk docs explicitly retain the
  CGGMP21-paper-compatible statement: `D = C·x + Enc(y)` with range proofs
  on `x` and `y`, and a curve point `X = xG` revealed.

**Public output and verifier compatibility.**
- **Final ECDSA signature**: `Signature<E> { r, s }` with `normalize_s()`
  (returns the lexicographically smaller of `s` and `q - s`) is present and
  byte-compatible in both versions. A signature produced by cggmp24
  verifies against any standard ECDSA verifier just like one from cggmp21.
- **`Signature::verify`** API is unchanged in shape.

**Storable data.**
- **Core key share (`IncompleteKeyShare` / `CoreKeyShare`)**: the public
  key `X`, the threshold parameters, the per-party `X_i` shares, and the
  signer's `x_i` secret are all in the same serde layout. cggmp24's
  `key_share` module re-exports `CoreKeyShare as IncompleteKeyShare` from
  `cggmp24-keygen` — no schema change. That's what makes the
  `cggmp21_compat::ExtractCoreShare` deserializer adapter work: it reads
  the cggmp21 wire format, drops the now-incompatible aux, and surfaces
  the core unchanged.
- **Trusted dealer** (`cggmp24/src/trusted_dealer.rs`): same builder-style
  API — `builder(n).set_threshold(t).set_shared_secret_key(sk).generate_shares(rng)`.
  Output shape matches `KeyShare<E, L>` so it slots straight into signing.

---

## 9. Migration costs in practice

Synthesizing `CGGMP21_MIGRATION.md` (its 13 numbered steps walk through
four staged alpha releases) with the actual code diff, the user-visible
breakage groups into four work buckets. They're listed below from
highest-effort/most-disruptive to lowest.

### 9.1 Auxiliary data must be regenerated *(migration doc Step 3)*

The on-disk `AuxInfo` schema changed (per-party `N` + separate `hat_N`
Pedersen modulus; see §6). Old aux blobs **cannot** be deserialized by
cggmp24. Cost: one full `cggmp24::aux_info_gen` run per party, which is
computationally expensive (multiple safe-prime generations of
`RSA_PRIME_BITLEN` bits) but a one-time cost. Existing core key shares
(`IncompleteKeyShare`) survive intact and can be re-paired with the new
aux via `cggmp24::key_share::cggmp21_compat::ExtractCoreShare` +
`DirtyKeyShare::from_parts(...)`.

**Practical impact:** highest — requires an online ceremony with all
signers participating.

### 9.2 Big-integer backend switched *(migration doc Step 9)*

cggmp21 used `rug` (LGPL-3.0+ via GMP/MPFR) directly. cggmp24 routes all
big-int work through `paillier_zk::backend::Integer` (re-exported as
`cggmp24::backend::Integer`), which defaults to `num-bigint` (MIT/Apache).
The integer API differs from rug — for example,
`integer.to_digits::<u8>(rug::integer::Order::Msf)` becomes
`integer.to_bytes_msf()`. cggmp24 documents a *stable* subset of methods:
`to_bytes_msf`/`from_bytes_msf`/`to_bytes_lsf`/`to_str_radix`/`from_str_radix`
plus `to_rug`/`from_rug`/`to_num_bigint`/`from_num_bigint` for backend
interop. Anything beyond that is unstable.

**Practical impact:** medium — touches every call site that constructed
or serialized an `Integer`. Callers wanting to keep their existing rug
code intact can enable `backend-rug` and convert at the boundary via
`Integer::to_rug` / `Integer::from_rug`.

### 9.3 Signing message types tightened *(migration doc Step 6)*

`DataToSign::from_scalar` is gone. Replacement constructors are
`DataToSign::digest`/`from_digest` (both take a real message or a
`Digest` handle — proving preimage knowledge by construction) or
`PrehashedDataToSign::from_scalar` (which is *not* accepted by
`Presignature::issue_partial_signature`). Live signing (`signing(...).sign(...)`)
accepts either via `&dyn AnyDataToSign`. The escape hatch
`PrehashedDataToSign::insecure_assume_preimage_known()` is gated behind
the `insecure-assume-preimage-known` Cargo feature for legacy migration.

**Practical impact:** medium — every call site that built `DataToSign`
from a raw scalar must be rewritten. The type system will surface every
break at compile time.

### 9.4 Presignature API surface *(observable from code; not enumerated in the migration doc)*

`generate_presignature(...)` now returns
`(Presignature<E>, PresignaturePublicData<E>)` instead of just
`Presignature<E>`. `PartialSignature::combine` now requires three
arguments instead of one: `(parts, &public_data, message)`. The `r`
field on `PartialSignature` is gone — combine derives `r` from
`public_data.Gamma.x()`.

Also covered under Step 6: `Presignature::set_derivation_path*` methods
are gone. HD derivation must be set on `SigningBuilder` *before*
presignature generation (`signing(...).set_derivation_path(path)` at
`cggmp24/src/signing.rs:501`).

**Practical impact:** low — small, mechanical, type-checked. The
identifiable-abort properties (per-partial verification in `combine`) are
a strict gain.

---

## TL;DR

cggmp24 keeps the same round structure (3 keygen, 4 signing) and the same
ECDSA output, but rebuilds the cryptographic inside and tightens the API
to close two real-world attacks. The seven main themes:

**1. Keygen** — same 3 rounds, same threshold VSS. The non-threshold
Schnorr proof-of-knowledge of `x_i` now digests `(sid, prover, rid, X, sch_commit)`
instead of `(sid, prover, rid)` — strong Fiat-Shamir, binds the challenge
to the statement. Random-id type renamed `L::Rid` → `L::KappaBytes`.

**2. Security level** — κ (ECDSA security) is decoupled from RSA size.
`SecurityLevel128` becomes κ=256 with explicit `RSA_PRIME_BITLEN=1536`,
`RSA_PUBKEY_BITLEN=3071`, `EPSILON=512`, `ELL_PRIME=1280`. New
`SecurityLevel192` (κ=384). Exponent ranges are now tied to the RSA
constants directly, not to κ multiples.

**3. Aux / refresh** — two cggmp21 protocols
(`KeyRefreshBuilder` + `AuxInfoGenerationBuilder`) collapse into one
(`AuxInfoBuilder`); `cggmp21/src/key_refresh/non_threshold.rs` has no
counterpart in cggmp24. Pregenerated primes go from `{p, q}` to
`[p, q, hat_p, hat_q]` — one pair feeds the Paillier modulus `N = pq`,
the other feeds a *separate* Ring-Pedersen modulus `hat_N = hat_p·hat_q`.
`aux_only::MsgRound2` carries both `N` and `hat_N` per party. Πprm
certifies the Pedersen modulus; Πmod certifies the Paillier modulus
(now as a single `NiProof` instead of `(Commitment, Proof)`).

**4. Key share schema** — `DirtyAuxInfo` changes from
`{ p, q, parties: Vec<PartyAux{N,s,t}> }` to
`{ p, q, N: Vec<Integer>, pedersen_params: Vec<PedersenParams{hat_N,s,t}> }`.
Core key share (`IncompleteKeyShare`) is unchanged, so cggmp21 shares can
be partially recovered via the `cggmp21_compat::ExtractCoreShare`
deserializer adapter, then recombined with freshly-generated aux.

**5. Signing — same 4 rounds, El-Gamal-bound proofs throughout.**
  - *Round 1a*: adds `Y, A1, A2, B1, B2` curve points (per-round El-Gamal
    public key + commitments to `k_i` and `γ_i`).
  - *Round 1b*: replaces a single Πenc with two Πenc-elg proofs — each
    binds a Paillier ciphertext to its El-Gamal commitment.
  - *Round 2*: drops `pi_log` and adds a `tilde_psi` (Πelog) that ties the
    `B_i,*` commitment to `Γ_i`; Πaff-g `psi_j`/`hat_psi_j` retained.
  - *Round 3*: adds `S_i = χ_i · Γ` and a new consistency check
    `pk · δ = S` alongside the existing `G · δ = Δ`; `pi_log` replaced
    by Πelog.
  - *Round 4*: `PartialSignature` drops the `r` field (combine derives
    `r` from the shared `Γ`) and each partial is individually verifiable
    via `σ_i · Γ ?= m · tilde_Delta_i + r · tilde_S_i`.
  - *Presignature*: split into a secret `Presignature { Gamma, tilde_k, tilde_chi }`
    (with `tilde_k = k/δ`, `tilde_chi = χ/δ`) and a public
    `PresignaturePublicData` containing per-party `(tilde_Delta, tilde_S)`
    commitments. Generation now returns the tuple.

**6. API hardening** — `DataToSign` / `PrehashedDataToSign` /
`AnyDataToSign` triplet type-fences the raw-signing forgery against
presignatures (a `Presignature::issue_partial_signature` call won't
accept anything that wasn't constructed from a real message or digest
handle; the bypass is gated behind the `insecure-assume-preimage-known`
feature). HD derivation moves off `Presignature` (cggmp21:
`Presignature::set_derivation_path*`) onto `SigningBuilder`
(cggmp24: applied *before* presignature generation), closing the
derivation-path reuse attack.

**7. ZK library** — `paillier-zk` vendored in-tree at 0.7.0-alpha.4
(was external 0.4.3). Two new proofs power signing:
`paillier_encryption_in_range_with_el_gamal` (Πenc-elg) and
`dlog_with_el_gamal_commitment` (Πelog). Πlog is gone from cggmp24's
paillier-zk; Πprm still lives in `cggmp{21,24}/src/zk/`. All proofs now
ship as `NiProof<E>` (non-interactive via Fiat-Shamir) instead of
`(Commitment, Proof)` pairs.

**8. Packaging** — big-int backend defaults to `num-bigint` (MIT/Apache)
instead of `rug` (LGPL-3.0+); secp384r1 added to supported curves; full
`no_std` + wasm coverage in CI; `cggmp24::backend` and
`cggmp24::fast_paillier` re-exported so downstream code doesn't need to
take direct deps.

---

## 10. What version to use

### Quick answer

Two repo signals pull in opposite directions: the Kudelski audit at
`docs/audit_report.pdf` covers cggmp21 only, but `SECURITY.md` says only
the latest version (cggmp24) is supported.

- **New build, shipping soon** → cggmp24.
- **New build, shipping months out** → wait for cggmp24 stable.
- **Existing cggmp21 ≥ v0.6.3 in production** → stay; migrate at the next
  scheduled aux-regen.
- **Compliance demands a current third-party audit** → cggmp21 v0.6.3.

Details and the full situation table below.

### Why cggmp24 is the technically stronger pick

The two attacks documented in `CGGMP21_MIGRATION.md` (raw-signing forgery
against presignatures; HD-derivation reuse) are patched in cggmp21 v0.6.3
*at the API level*. cggmp24 closes them at the *type* level:

- `DataToSign` vs `PrehashedDataToSign` makes the dangerous call refuse
  to compile against `Presignature::issue_partial_signature`.
- HD derivation is applied to `SigningBuilder` *before* presignature
  generation; signers derive consistently by construction.
- Per-partial verification in `combine`, plus the `pk·δ = S` check,
  catches a cheating signer *before* an invalid signature ships.

The structural changes — separate per-party Paillier and Pedersen moduli,
El-Gamal-bound proofs (Πenc-elg, Πelog), strong-Fiat-Shamir Schnorr
challenge — independently shrink the adversary's surface (see §1–§7).

### The cggmp24 caveats are real

**Alpha versioning is not cosmetic.** `CGGMP21_MIGRATION.md` walks through
four alpha releases, each with named breaking changes:

| Release | What broke |
|---|---|
| alpha.1 | aux schema, crate rename |
| alpha.2 | presignature/signing API (DataToSign split, HD removal) |
| alpha.3 | big-integer backend (`rug` → `num-bigint`) |
| alpha.4 | `generic-ec` 0.5 / `key-share` 0.7 cascade |

The doc does not promise alpha.4 is the last. If your CI can't absorb
another breakage, wait for `0.7.0`.

**No published audit yet.** Kudelski's report covers cggmp21. If your
security review requires a third-party audit of the exact version you
ship, cggmp24 is not yet eligible.

**cggmp21 is in maintenance mode.** `git log origin/m` shows the recent
work is small fixes (sampling-range, missing check, docs, sqrt wrapper)
— no protocol development. Security fixes do still land on `m` (e.g.
PR #166 "security-fix"), but the active line is cggmp24.

### When cggmp21 v0.6.3 still wins

Three concrete cases:

1. **Audit-locked compliance.** "Alpha" or "unaudited" is a hard blocker
   for your review process.
2. **Established production deployment, no incident pressure.** v0.6.3
   has the known attacks patched. The aux-regen ceremony and code
   rewrites belong in a planned window, not a fire drill.
3. **Live signing only, no HD wallets.** The two type-fenced attacks
   don't apply to your code at all. cggmp24's remaining wins (two-moduli
   split, `pk·δ = S` check) are real but smaller — pick on operational
   fit.

### Special case: HD-heavy workloads sharpen the call

If HD derivation is on your hot path, the cggmp24 case strengthens beyond
the general analysis. The relevant patterns:

| Pattern | Why HD dominates |
|---|---|
| **Institutional MPC custody** (dfns, Fireblocks, BitGo, Anchorage, Copper) | One master key set, thousands of derivation paths per customer/vault/sub-account. This library was built for this market. |
| **Custodial exchange deposit addresses** | Fresh derived address per user or per deposit — millions of paths over a key's lifetime. |
| **Wallets-as-a-service** (Privy, Magic, Web3Auth, Turnkey) | Per-user wallet derived from shared MPC key material; path = user identity. |
| **Cross-chain MPC wallets** | One key set, different SLIP-44 paths per chain. |
| **DeFi automation / signer farms** | Bots derive sibling addresses from one MPC-controlled parent for parallelism. |
| **Per-transaction unique addresses** | UTXO chains where address reuse is a privacy antipattern — new path per tx. |

**Why HD changes the threat picture.** The HD-derivation-reuse attack
(disclosed at dfns.co/article/cggmp21-vulnerabilities-patched-and-explained)
lets an attacker recover `k_i`, and from there `x_i`, if the same
presignature is applied to two different derivation paths. cggmp21's
structure makes this possible: a `Presignature` lives outside any path,
and `set_derivation_path` is a post-hoc method. v0.6.3 patches the docs
and the dangerous code paths, but nothing in the type system prevents an
operator, retry loop, or compromised orchestrator from reusing a presig
across paths. cggmp24 removes `set_derivation_path` from `Presignature`
entirely; the path is bound at session start and the protocol carries it
through every round. The attack class becomes structurally impossible.

**Why HD raises the cost too.** Each cggmp24 presignature is usable for
exactly one path. The intended-but-broken cggmp21 pattern of "presig
pool, attach path at sign time" doesn't translate. HD-heavy workloads
shift to either:

- **Path-keyed presig pools** generated on demand by a scheduler that
  knows the upcoming paths.
- **Just-in-time presigning** — generate the presig only when a signing
  request arrives. Adds one full 4-round MPC of latency per sign; usually
  acceptable in custody contexts where signing latency is already in
  seconds.

The cggmp24 cost is paid in MPC-ceremony volume that scales linearly with
paths-touched. Both branches face this if used safely; cggmp24 just makes
the unsafe shortcut unavailable.

**Sharpened recommendation.** The HD-reuse attack is the one most directly
targeting these workloads. An API-level patch protects you only if every
caller obeys discipline; a type-level fix protects you against operator
error, retried jobs, and compromised orchestration. In a custody context
that distinction matters — and it's easier to defend "we use the version
where the vulnerability is structurally impossible" to a compliance
reviewer than "we use the version where the dangerous API still exists
but is documented as unsafe."

The one HD exception that pulls back toward cggmp21 v0.6.3: very
low-volume HD use (dozens of signs per day across a small set of paths)
with a single trusted orchestrator and code review on every caller. Here
v0.6.3's patch is genuinely sufficient and the cggmp24 ceremony-volume
cost may not pay for itself before the audit lands.

### Decision table

| Situation | Choice |
|---|---|
| New deployment, shipping soon | **cggmp24** |
| New deployment, shipping 3+ months out | **wait**; revisit closer to launch |
| Existing cggmp21 ≤ v0.6.2 in production | upgrade to **cggmp21 v0.6.3** now; plan **cggmp24** migration |
| Existing cggmp21 v0.6.3, no incidents | stay; migrate at next aux-regen window |
| Compliance requires audited code | **cggmp21 v0.6.3** until a cggmp24 audit publishes |
| **HD-heavy** (institutional custody, WaaS, exchange addresses, cross-chain) | **cggmp24** — structural fix for the HD-reuse attack class outweighs the alpha caveat |
| Low-volume HD with single trusted orchestrator | **cggmp21 v0.6.3** acceptable; cggmp24 preferred if ceremony volume is affordable |
| Live signing only, no presigning, no HD | either; **cggmp24** preferred on structural merit |
| Closed-source binary distribution sensitive to LGPL | **cggmp24** (default `num-bigint` avoids the `rug`/GMP LGPL transitive) |

If "wait" is your row, the signals to re-evaluate on are:
- cggmp24 reaches `0.7.0` (no `-alpha` suffix) — track GitHub releases.
- An audit report covering cggmp24 lands in `docs/`.
- A new disclosure on either branch via the `SECURITY.md` channel.
