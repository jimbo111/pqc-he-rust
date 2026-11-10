//! SEAL 4.3.2 cross-check shim 빌드 (feature `seal-interop`, REVIEW R-23).
//!
//! `SEAL_PREFIX` = SEAL install prefix (`include/SEAL-4.3/seal/seal.h`, `lib/libseal-4.3.a`).
//! 있으면 `c_shims/seal_shim.cpp` 를 컴파일·링크하고 `cfg(seal_linked)` 를 켠다.
//! 없으면 경고만 — feature 를 켠 clippy / MSRV 게이트가 SEAL 없는 머신에서도 통과하도록.

fn main() {
    println!("cargo::rustc-check-cfg=cfg(seal_linked)");
    #[cfg(feature = "seal-interop")]
    seal::build();
}

#[cfg(feature = "seal-interop")]
mod seal {
    use std::path::PathBuf;

    pub fn build() {
        println!("cargo::rerun-if-env-changed=SEAL_PREFIX");
        println!("cargo::rerun-if-changed=c_shims/seal_shim.cpp");
        println!("cargo::rerun-if-changed=c_shims/seal_shim.h");
        let Ok(prefix) = std::env::var("SEAL_PREFIX") else {
            println!("cargo::warning=seal-interop: SEAL_PREFIX not set — SEAL shim not built, cross-check tests are inert");
            return;
        };
        let prefix = PathBuf::from(prefix);
        let include = prefix.join("include").join("SEAL-4.3");
        let lib_dir = prefix.join("lib");
        assert!(
            include.join("seal").join("seal.h").exists(),
            "seal-interop: {} has no seal/seal.h (SEAL 4.3 install prefix expected)",
            include.display()
        );
        cc::Build::new()
            .cpp(true)
            .std("c++17")
            .file("c_shims/seal_shim.cpp")
            .include(&include)
            .warnings(false)
            .compile("seal_shim");
        println!("cargo::rustc-link-search=native={}", lib_dir.display());
        println!("cargo::rustc-link-lib=static=seal-4.3");
        let target = std::env::var("TARGET").unwrap_or_default();
        let cxx = if target.contains("apple") { "c++" } else { "stdc++" };
        println!("cargo::rustc-link-lib=dylib={cxx}");
        println!("cargo::rustc-cfg=seal_linked");
    }
}
