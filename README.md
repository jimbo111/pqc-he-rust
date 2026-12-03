# crypto-module-extra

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
| SLH-DSA | NIST ACVP test vectors (all 12 sets) and [liboqs](https://github.com/open-quantum-safe/liboqs) 0.15, byte for byte |
| BFV | [Microsoft SEAL](https://github.com/microsoft/SEAL) 4.3.2: ciphertexts decrypt both ways, results bit-exact |

Also: 425 unit / integration tests, 8 fuzz targets (15 h, no crashes), constant-time smoke tests.

## Quick start

Requires Rust 1.85 or newer.

```bash
cargo test --workspace --release
```

```rust
use rand::rngs::OsRng; // any RngCore + CryptoRng
use slh_dsa::{params::SlhDsaShake128f, SigningKey};

let sk = SigningKey::<SlhDsaShake128f>::try_generate(&mut OsRng)?;
let sig = sk.try_sign(&mut OsRng, b"message", b"context")?;
assert!(sk.verifying_key().verify(b"message", b"context", &sig));
```

Optional cross-checks need the external libraries installed. See [CONTRIBUTING.md](./CONTRIBUTING.md#빌드--테스트).

## Documentation

- [CONTRIBUTING.md](./CONTRIBUTING.md): principles, build and test commands, implementation pitfalls, known gaps
- [`dir/`](./dir): design plans, security audit, noise and performance notes, fuzz campaign reports

Most project documentation and code comments are written in Korean.

## License

Dual-licensed under [MIT](./LICENSE-MIT) or [Apache-2.0](./LICENSE-APACHE), at your option.
