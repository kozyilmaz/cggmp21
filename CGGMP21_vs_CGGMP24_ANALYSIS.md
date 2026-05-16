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
| Big-integer backend | `rug` (GMP/MPFR, GPL) — direct workspace dep | `fast_paillier::backend::Integer`, defaults to **`num-bigint`** (MIT/Apache), `backend-rug` opt-in |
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

To set expectations on the *scope* of the rework:

- The number of communication rounds (3 for keygen, 4 for signing) is identical.
- Threshold keygen's VSS / Feldman commitments and reconstruction.
- The keygen commit/decommit/Schnorr-PoK skeleton (only the challenge digest changed).
- The Πmod, Πfac, Πprm, Πaff-g proofs — same statements, same paper-level mechanics.
- The shape of the final ECDSA signature `(r, s)` and the public `normalize_s()`.
- Trusted-dealer and key-share serialization formats for the *core* (not aux) of the share.

---

## 9. Migration costs in practice

Synthesizing `CGGMP21_MIGRATION.md` with the actual code diff, the
user-visible breakage falls into four buckets:

1. **Aux is unreadable** (migration doc Step 3): must regenerate (slow but
   one-time-ish, computationally heavy).
2. **Presignature return type** (observable from code; not enumerated in the
   migration doc): presigning now returns
   `(Presignature, PresignaturePublicData)`; `combine` takes the public data
   and the message.
3. **Signing types** (migration doc Step 6): `DataToSign::from_scalar` is
   gone; use `DataToSign::digest`/`from_digest`, or `PrehashedDataToSign`
   (with an opt-in `insecure-assume-preimage-known` feature for legacy code).
4. **Big-int backend** (migration doc Step 9): rewrite any `rug::Integer`
   calls in surrounding code, or enable `backend-rug`.

HD callers also need to move `set_derivation_path` from `Presignature` to
`SigningBuilder` (migration doc Step 6).

---

## TL;DR

- **Keygen**: same 3 rounds. Schnorr-PoK challenge now binds `X` and the
  commitment (strong Fiat-Shamir). `Rid` → `KappaBytes`. Threshold path
  unchanged.
- **Security level**: κ decoupled from RSA size. `SecurityLevel128` becomes
  κ=256 with explicit `RSA_PRIME_BITLEN=1536`, `RSA_PUBKEY_BITLEN=3071`,
  EPSILON=512, ELL_PRIME=1280. New `SecurityLevel192`.
- **Aux / refresh**: two protocols collapse into one (`AuxInfoBuilder`);
  `non_threshold.rs` deleted from `key_refresh/`. Four pregenerated primes
  instead of two — one pair for Paillier `N`, one pair for Ring-Pedersen
  `hat_N`. `MsgRound2` carries both `N` and `hat_N`; Πprm certifies the
  Pedersen modulus, Πmod the Paillier one.
- **Key share**: `PartyAux { N, s, t }` → `N: Vec<Integer>` +
  `PedersenParams { hat_N, s, t }`. cggmp21-format shares readable only via
  the `ExtractCoreShare` shim; aux must be regenerated.
- **Signing**: same 4 rounds, El-Gamal-bound proofs throughout. Round 1a
  adds `Y, A1, A2, B1, B2`; Round 1b sends two Πenc-elg proofs; Round 2 uses
  Πelog + Πaff-g; Round 3 adds a `S_i = χ_i·Γ` commitment and the new check
  `pk·δ = S`; Round 4 omits `r` from partials and verifies each partial
  against published `tilde_Delta`/`tilde_S` commitments. `Presignature` is
  split into a secret half and a `PresignaturePublicData` half.
- **API**: `DataToSign` / `PrehashedDataToSign` / `AnyDataToSign` types
  fence raw-signing forgery; HD derivation moves from `Presignature` to
  `SigningBuilder` to prevent path-mismatch reuse.
- **ZK lib**: `paillier-zk` vendored in-tree at 0.7.0-alpha.4 with two new
  proofs (`paillier_encryption_in_range_with_el_gamal`,
  `dlog_with_el_gamal_commitment`). Proofs ship as `NiProof<E>` instead of
  `(Commitment, Proof)`.
- **Packaging**: big-int backend defaults to `num-bigint` (Apache/MIT)
  instead of `rug` (GPL); secp384r1 added; full `no_std` + wasm in CI.
