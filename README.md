<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/banner-dark.svg">
  <img alt="pqc-he-rust: SLH-DSA signatures and BFV homomorphic encryption" src=".github/assets/banner-light.svg" width="100%">
</picture>

pqc-he-rust is a Cargo workspace of pure-Rust research implementations of two schemes. `slh-dsa` implements SLH-DSA,
the stateless hash-based post-quantum signature scheme of FIPS 205, with all 12 parameter sets. `bfv` implements BFV,
lattice-based homomorphic encryption that computes on encrypted integers, in a single-prime and a multi-prime RNS
variant. It is meant for studying these schemes and for interop testing against liboqs and Microsoft SEAL.

> [!WARNING]
> Research code. It has been tested and fuzzed but has not had an independent audit. Do not use it to protect real data.
>
> These crates are post-quantum and advanced-cryptography R&D outside the scope of KCMVP validation. They are not
> KCMVP validation targets and are meant for learning and interop. The workspace has no path dependency on the KCMVP
> module repository ([crypto-module-kcmvp](https://github.com/jimbo111/crypto-module-kcmvp)).
>
> The crates are not on crates.io and there are no releases. Only the latest commit on the default branch is supported.

## Algorithms

| Algorithm | Crate | Standard | Parameters | Operations |
|---|---|---|---|---|
| SLH-DSA | `slh-dsa` | FIPS 205, pure variant only (HashSLH-DSA is not implemented) | SHA2 and SHAKE, each at 128, 192 and 256 bits, small (`s`) and fast (`f`): 12 sets | key generation, hedged signing (default), deterministic signing, verification |
| BFV, single-prime | `bfv` | No formal standard. `security_level()` uses the HE Standard tables | one 64-bit modulus `q` | encrypt, decrypt, add, multiply (HPS), relinearize (base 2^w), batching, noise budget |
| BFV, multi-prime RNS | `bfv::rns_bfv` | as above | several data primes plus a key-switching special prime | as above, with special-prime relinearization, rotations (Galois keys) and modulus switching |

SLH-DSA sizes in bytes (the same for SHA2 and SHAKE):

| Sets | n | Public key | Secret key | Signature (`s` / `f`) |
|---|---|---|---|---|
| `-128s`, `-128f` | 16 | 32 | 64 | 7856 / 17088 |
| `-192s`, `-192f` | 24 | 48 | 96 | 16224 / 35664 |
| `-256s`, `-256f` | 32 | 64 | 128 | 29792 / 49856 |

BFV secrets are uniform ternary by default; sparse ternary is opt-in. Errors come from a centered binomial
distribution CBD(η) by default, or from a CDT discrete Gaussian with σ = 3.19. `security_level()` returns a value only
for a uniform ternary secret and an error width of at least σ = 3.19 (CBD η ≥ 21, or the Gaussian). For the RNS
variant it counts the special prime as well (`Q·P`), because relinearization and Galois keys live over that modulus.
The `toy_*` presets return `None`.

`lattice-math` holds the arithmetic under `bfv`: modular arithmetic (Barrett and Shoup), negacyclic NTT, RNS with
exact base conversion, and samplers. `cross-test-harness` (dudect checks, ACVP vector loader) and `fuzz/` are test-only.

## Install

Depend on the crates by git, pinned to a commit. Rust 1.85 or newer is required (`rust-version = "1.85"`, edition 2021).

```toml
[dependencies]
slh-dsa = { git = "https://github.com/jimbo111/pqc-he-rust", rev = "<commit>" }
bfv = { git = "https://github.com/jimbo111/pqc-he-rust", rev = "<commit>" }
lattice-math = { git = "https://github.com/jimbo111/pqc-he-rust", rev = "<commit>" } # only for the prime list in the BFV example
rand_core = { version = "0.6", features = ["getrandom"] }
```

The RNG traits are those of `rand_core` 0.6 (the `rand` 0.8 family). An RNG from `rand` 0.9 or later does not
implement them.

## Usage

SLH-DSA with the typed `SigningKey` / `VerifyingKey` API:

```rust
use rand_core::OsRng; // any rand_core 0.6 RngCore + CryptoRng
use slh_dsa::{params::SlhDsaShake128f, SigningKey};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let sk = SigningKey::<SlhDsaShake128f>::try_generate(&mut OsRng)?;
    let vk = sk.verifying_key();

    // Hedged signing (fresh randomness per signature); the signature is verified before it is returned.
    let sig = sk.try_sign(&mut OsRng, b"message", b"context")?;
    vk.verify_strict(b"message", b"context", &sig)?;
    Ok(())
}
```

BFV with SEAL-shaped parameters, using the `try_*` functions:

```rust
use bfv::rns_bfv::{
    decrypt::try_decrypt,
    encrypt::try_encrypt,
    keygen::keygen,
    ops::{try_hom_add, try_hom_mul},
    params::RnsBfvParams,
    relin::{try_keygen_relin, try_relinearize},
};
use bfv::SecretDist;
use lattice_math::primes::SEAL_N4096_Q_PRIMES;
use rand_core::OsRng;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // n = 4096 with the SEAL BFVDefault(4096) primes; the last prime is the key-switching prime.
    let p = RnsBfvParams::try_from_coeff_modulus(
        4096,
        SEAL_N4096_Q_PRIMES.to_vec(),
        65537,
        SecretDist::UniformTernary,
        21,
    )?;
    // The constructors also accept insecure sets. Reject anything below the level you need.
    assert!(p.security_level().is_some_and(|bits| bits >= 128));

    let (sk, pk) = keygen(&mut OsRng, &p);
    let rk = try_keygen_relin(&mut OsRng, &p, &sk)?;

    // A plaintext is n coefficients, each below t. Here: the constants 3 and 5.
    let mut a = vec![0u64; p.n()];
    let mut b = vec![0u64; p.n()];
    a[0] = 3;
    b[0] = 5;
    let ca = try_encrypt(&mut OsRng, &p, &pk, &a)?;
    let cb = try_encrypt(&mut OsRng, &p, &pk, &b)?;

    let sum = try_hom_add(&p, &ca, &cb)?;
    let prod = try_relinearize(&p, &try_hom_mul(&p, &ca, &cb)?, &rk)?;
    assert_eq!(try_decrypt(&p, &sk, &sum)?[0], 8);
    assert_eq!(try_decrypt(&p, &sk, &prod)?[0], 15);
    Ok(())
}
```

The `bfv` functions without the `try_` prefix panic on invalid input and are deprecated since 0.2.0. For batching,
use `bfv::encoder::BatchEncoder`.

## Security

| Property | Status |
|---|---|
| Constant time | BFV: the default samplers (uniform ternary, CBD, CDT Gaussian) and `Modulus` arithmetic do not branch or divide on secret values. Exceptions: the opt-in `SecretDist::SparseTernary` sampler (Fisher-Yates, variable time) and `pow` / `inv`, which are for public values only. SLH-DSA: key and root comparisons use `subtle`; the 4-way Keccak path has no data-dependent branches or indices. None of this is a compiler-level guarantee. It is checked only with statistical dudect smoke tests and stack-residue tests on the development machines. |
| Zeroization | `slh_dsa::SigningKey` is wiped on drop, `to_bytes()` returns `Zeroizing`, seeds and per-signature randomness are held in `Zeroizing`, and a signature that fails self-verification is wiped before the error is returned. `bfv::SecretKey` and `RnsSecretKey` are wiped on drop. Ciphertexts implement `Zeroize` but are not wiped on drop. Public keys, relinearization and Galois keys, and decrypted plaintexts are not wiped. |
| Randomness | Caller-supplied. Every `slh-dsa` and `bfv` function that creates secrets, and the `lattice-math` ternary, CBD and Gaussian samplers, take `R: RngCore + CryptoRng` (`rand_core` 0.6), so a non-cryptographic RNG does not compile there. The uniform sampler, used for public polynomials, takes any `RngCore`. `SigningKey::try_generate` and `try_sign` return `Error::Rng` if the RNG fails and do not fall back to deterministic signing. |
| Authentication | SLH-DSA provides signatures. BFV is IND-CPA only: ciphertexts are malleable and carry no integrity protection. `validate()` and the `try_*` functions check that a ciphertext or key is well-formed; they do not authenticate it. |
| Unsafe code | `#![forbid(unsafe_code)]` in `slh-dsa`, `lattice-math`, `bfv` and `cross-test-harness`. The optional liboqs and SEAL cross-check tests call C code; they are behind feature flags and not part of the libraries. |
| no_std | No. The crates use `std`. |
| Audit | Not independently audited. |

Known limitations:

- Do not hand BFV decryption results to untrusted parties. Decryptions of evaluated ciphertexts can leak information
  about the secret key (the IND-CPA-D setting, Li and Micciancio 2021), and this library applies no noise flooding or
  other countermeasure. Decrypting attacker-chosen ciphertexts with a long-term key and returning the result, or
  whether it succeeded, allows key recovery (Chenal and Tang 2014).
- The BFV parameter constructors accept sets below 128-bit security, including toy sets for tests. Call
  `security_level()` and reject `None` or a level lower than you need.
- Apart from the SLH-DSA verify-before-release check, there is no protection against power, EM or fault attacks.
- `slh_dsa::hazmat` exposes the WOTS+, XMSS, FORS and hypertree building blocks and the positional
  `slh_sign_internal`-style functions. They are one-time or few-time primitives, do not verify before release, and
  take every key part as `&[u8]`. Use the typed `SigningKey` / `VerifyingKey` API unless you are running test vectors.
- `SigningKey::from_bytes` checks only the length. If `PK.root` does not match the seeds, signing returns
  `Error::FaultDetected`.
- The reviews recorded under [`dir/`](dir) were done by the project itself.

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Testing

```bash
cargo test --workspace --release
```

On 2026-12-12 this ran 450 tests (unit, integration and doc tests) with 0 failures; 16 more are `#[ignore]`d slow or
timing tests. Run the slow SLH-DSA `s` round trips with `cargo test -p slh-dsa --release --lib -- --ignored`.

SLH-DSA is checked against a curated subset of the NIST ACVP vectors in the repository:

| ACVP function | Parameter sets | Cases | Source | Runs in |
|---|---|---|---|---|
| keyGen | 6 fast (`f`) sets | 6 | inline in `slh-dsa/tests/acvp_keygen_curated.rs` | default `cargo test` |
| sigGen, internal interface, deterministic | 6 fast (`f`) sets | 6 | `slh-dsa/tests/vectors/sigGen_curated.json` | `--features nist-acvp` |
| sigGen, external interface, hedged, with context | all 12 sets | 12 | `slh-dsa/tests/vectors/sigGen_external_hedged_curated.json` | `--features nist-acvp` |
| sigVer (all 7 outcome types) | SHA2-128f, SHAKE-128f | 14 | `slh-dsa/tests/vectors/sigVer_curated.json` | `--features nist-acvp` |

```bash
cargo test -p slh-dsa --release --features nist-acvp
```

Cross-checks against external libraries need those libraries installed and are not part of the default run:

| Scheme | Checked against | Command |
|---|---|---|
| SLH-DSA | [liboqs](https://github.com/open-quantum-safe/liboqs) 0.15, both directions, all 12 sets, byte for byte | `cargo test -p slh-dsa --release --features liboqs-interop --test cross_check_liboqs` (macOS: `brew install liboqs`; Linux: set `LIBOQS_PREFIX`) |
| BFV | [Microsoft SEAL](https://github.com/microsoft/SEAL) 4.3.2: ciphertexts decrypt both ways, results bit-exact | `SEAL_PREFIX=<SEAL install prefix> cargo test -p bfv --release --features seal-interop --test cross_check_seal` |

Do not use `--all-features`: it enables `liboqs-interop`, which needs a system liboqs.

`fuzz/` holds 8 cargo-fuzz targets in a separate nightly workspace (see [fuzz/README.md](fuzz/README.md)). The
campaign reports under `dir/` record about 15 hours in total with no crashes. The dudect constant-time smoke tests
are `#[ignore]`d and run by hand; [CONTRIBUTING.md](CONTRIBUTING.md) lists the commands, the CI gates and the known
gaps. Most project documentation and code comments are written in Korean.

## Related crates

| Crate | What it is | Builds on |
|---|---|---|
| [sha2-kcmvp](https://github.com/jimbo111/sha2-kcmvp) | SHA-224, SHA-256, SHA-384 and SHA-512 | Standalone |
| [hight-kcmvp](https://github.com/jimbo111/hight-kcmvp) | HIGHT-128 lightweight block cipher | Standalone |
| [aes-kcmvp](https://github.com/jimbo111/aes-kcmvp) | AES with the SP 800-38A modes and GCM | Standalone |
| [kor-block-ciphers](https://github.com/jimbo111/kor-block-ciphers) | AES, ARIA, LEA, SEED and HIGHT block ciphers | Standalone |
| [ctr-drbg-kcmvp](https://github.com/jimbo111/ctr-drbg-kcmvp) | SP 800-90A CTR_DRBG over five block ciphers | kor-block-ciphers |
| [crypto-module-kcmvp](https://github.com/jimbo111/crypto-module-kcmvp) | Cryptographic module targeting KCMVP | Standalone (uses RustCrypto ml-kem, p224, crypto-bigint) |
| **pqc-he-rust** (this repository) | SLH-DSA signatures and BFV homomorphic encryption | Standalone |

## License

`MIT OR Apache-2.0`. Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
