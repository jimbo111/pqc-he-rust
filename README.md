# pqc-he-rust

Pure-Rust research implementations of two advanced cryptographic schemes:

- **SLH-DSA** (FIPS 205): stateless hash-based post-quantum signatures, all 12 parameter sets.
- **BFV**: lattice-based homomorphic encryption (compute on encrypted integers), RNS variant.

> ⚠️ Research code. It has been tested and fuzzed extensively but has not had an independent audit.
> Do not use it to protect real data.

## Crates

| Crate | What it is |
|---|---|
| [`slh-dsa`](./slh-dsa) | SLH-DSA signatures. Typed `SigningKey` / `VerifyingKey` API (hedged signing, verify-before-release, zeroize on drop). SHA-2 and SHAKE variants. |
| [`lattice-math`](./lattice-math) | Modular arithmetic, NTT, RNS (multi-prime) polynomials and constant-time samplers. The math under `bfv`. |
| [`bfv`](./bfv) | BFV encryption: encrypt / decrypt, add, multiply + relinearize, rotations, batching, modulus switching, noise budget. |
| [`cross-test-harness`](./cross-test-harness) | Test helpers: constant-time (dudect) checks and external-library comparisons. |
| [`fuzz`](./fuzz) | cargo-fuzz targets (separate nightly workspace). |

## Verification

| Scheme | Checked against |
|---|---|
| SLH-DSA | A curated subset of the NIST ACVP test vectors (coverage below) and [liboqs](https://github.com/open-quantum-safe/liboqs) 0.15 in both directions for all 12 parameter sets, byte for byte |
| BFV | [Microsoft SEAL](https://github.com/microsoft/SEAL) 4.3.2: ciphertexts decrypt both ways, results bit-exact |

ACVP coverage for SLH-DSA, by vector file:

| ACVP function | Parameter sets | Cases | Runs in |
|---|---|---|---|
| keyGen | 6 fast (`f`) sets | 6 | default `cargo test` |
| sigGen, internal interface, deterministic | 6 fast (`f`) sets | 6 | `--features nist-acvp` |
| sigGen, external interface, hedged, with context | all 12 sets | 12 | `--features nist-acvp` |
| sigVer (all 7 outcome types) | SHA2-128f, SHAKE-128f | 14 | `--features nist-acvp` |

The pre-hash variants (HashSLH-DSA) are not implemented. The liboqs and SEAL comparisons need those libraries installed and their feature flags; they are not part of the default test run.

Also: 450 tests in the default `cargo test --workspace --release` run (unit, integration and doc tests; 16 more are `#[ignore]`d slow or timing tests), 8 fuzz targets (15 h, no crashes), constant-time smoke tests.

## Quick start

Requires Rust 1.85 or newer.

```bash
cargo test --workspace --release
```

The crates are not published on crates.io; depend on them by git or path. The RNG traits are those of `rand_core` 0.6 (the `rand` 0.8 family). An RNG from `rand` 0.9 or later does not implement them.

```toml
[dependencies]
slh-dsa = { git = "https://github.com/jimbo111/pqc-he-rust" }
rand_core = { version = "0.6", features = ["getrandom"] }
```

```rust
use rand_core::OsRng; // any rand_core 0.6 RngCore + CryptoRng
use slh_dsa::{params::SlhDsaShake128f, SigningKey};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let sk = SigningKey::<SlhDsaShake128f>::try_generate(&mut OsRng)?;
    let sig = sk.try_sign(&mut OsRng, b"message", b"context")?;
    assert!(sk.verifying_key().verify(b"message", b"context", &sig));
    Ok(())
}
```

The WOTS+, XMSS, FORS and hypertree building blocks under `slh_dsa::hazmat` are one-time or few-time primitives. Use the typed `SigningKey` / `VerifyingKey` API unless you are running test vectors.

Optional cross-checks need the external libraries installed. See [CONTRIBUTING.md](./CONTRIBUTING.md#빌드--테스트).

## Security notes

- **No independent audit.** The reviews recorded under [`dir/`](./dir) were done by the project itself. To report a vulnerability, see [SECURITY.md](./SECURITY.md).
- **BFV is IND-CPA only.** Ciphertexts are malleable by design and carry no integrity protection. `validate()` and the `try_*` functions check that a ciphertext or key is well-formed; they do not authenticate it.
- **Do not hand decryption results to untrusted parties.** Decryptions of evaluated ciphertexts can leak information about the secret key (the IND-CPA-D setting, Li and Micciancio 2021). This library applies no noise flooding or other countermeasure.
- **Check the security level of your parameters.** The parameter constructors accept sets below 128-bit security, including toy sets for tests. Call `security_level()` and reject `None` or a level lower than you need.
- **Side channels.** Constant-time behaviour is checked only with statistical smoke tests (dudect) and stack-residue tests on the development machines. There is no protection against power, EM or fault attacks.

## Documentation

- [CONTRIBUTING.md](./CONTRIBUTING.md): principles, build and test commands, implementation pitfalls, known gaps
- [`dir/`](./dir): design plans, internal security review notes (self-conducted, not an independent audit), noise and performance notes, fuzz campaign reports, and the development log

Most project documentation and code comments are written in Korean.

## License

Dual-licensed under [MIT](./LICENSE-MIT) or [Apache-2.0](./LICENSE-APACHE), at your option.
