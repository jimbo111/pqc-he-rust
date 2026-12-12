# Security Policy

## Status

This is research code. It has not had an independent third-party security audit. The review notes
under [`dir/`](./dir) were written by the project itself. Do not use this code to protect real data.

## Supported versions

Only the latest commit on the default branch is supported. There are no releases.

## Reporting a vulnerability

Report suspected vulnerabilities privately through GitHub private vulnerability reporting:
open the repository's **Security** tab and choose **Report a vulnerability**
(<https://github.com/jimbo111/pqc-he-rust/security/advisories/new>).

Do not open a public issue or pull request for a suspected vulnerability.

Please include:

- the commit hash, the build command and features, `rustc --version`, OS and CPU architecture
- the affected crate and function
- steps to reproduce (a failing test, a fuzz input or a short program is best)
- the expected impact and what the attacker needs (position, privileges, number of queries)

Do not include real keys or personal data in a report.

Reports are handled on a best-effort basis. No response or fix time is promised.

## Scope

In scope:

- the library crates `slh-dsa`, `lattice-math` and `bfv` (default features)

Out of scope (reported problems are treated as ordinary bugs):

- `cross-test-harness`, the fuzz targets under `fuzz/`, test code and the SEAL C++ shim used only for cross-checks
- defects in dependencies or in the external comparison libraries (liboqs, Microsoft SEAL); report those upstream
- properties the README says the code does not provide: BFV is IND-CPA only, with no ciphertext integrity and
  no protection for released decryption results, and there is no protection against power, EM or fault attacks
