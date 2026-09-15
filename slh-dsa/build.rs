// Build script — link against system liboqs when `liboqs-interop` feature enabled.
//
// liboqs (0.15.0+) provides FIPS 205 final SLH_DSA_PURE_* algorithm strings.
// Rust 측 binding crate 는 쓰지 않는다 (oqs-sys 0.11 = liboqs 0.13 header lag →
// `OQS_SIG` struct layout 불일치). tests/cross_check_liboqs.rs 가 필요한 심볼을 직접 선언.
//
// Prefix 결정 순서:
//   1. `LIBOQS_PREFIX` env (any OS) — `<prefix>/lib/liboqs.a` 또는 `<prefix>/lib/liboqs.{so,dylib}`
//   2. macOS fallback: `brew --prefix liboqs`
//
// Static archive 인 경우 whole-archive link 가 필수 — liboqs 는 알고리즘을 static
// constructor 로 registry 에 등록하므로, dead-code elimination 되면 OQS_SIG_new 가 NULL.

use std::path::Path;

fn main() {
    println!("cargo:rerun-if-env-changed=LIBOQS_PREFIX");
    println!("cargo:rerun-if-env-changed=OPENSSL_PREFIX");
    if std::env::var_os("CARGO_FEATURE_LIBOQS_INTEROP").is_none() {
        return;
    }

    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let prefix = std::env::var("LIBOQS_PREFIX").unwrap_or_else(|_| {
        if target_os == "macos" {
            brew_prefix("liboqs")
        } else {
            panic!("liboqs-interop: set LIBOQS_PREFIX=<liboqs install prefix> (non-macOS has no brew fallback)");
        }
    });
    let lib_dir = format!("{prefix}/lib");
    let static_archive = format!("{lib_dir}/liboqs.a");

    if Path::new(&static_archive).exists() {
        if target_os == "macos" {
            println!("cargo:rustc-link-arg=-Wl,-force_load,{static_archive}");
        } else {
            println!("cargo:rustc-link-arg=-Wl,--whole-archive");
            println!("cargo:rustc-link-arg={static_archive}");
            println!("cargo:rustc-link-arg=-Wl,--no-whole-archive");
        }
    } else {
        // Shared library — dynamic linking 은 registry constructor 가 보존됨.
        println!("cargo:rustc-link-search=native={lib_dir}");
        println!("cargo:rustc-link-lib=dylib=oqs");
        println!("cargo:rustc-link-arg=-Wl,-rpath,{lib_dir}");
    }

    // liboqs default build (OQS_USE_OPENSSL=ON) 은 libcrypto 에 의존.
    if target_os == "macos" {
        let ossl_prefix =
            std::env::var("OPENSSL_PREFIX").unwrap_or_else(|_| brew_prefix("openssl@3"));
        println!("cargo:rustc-link-search=native={ossl_prefix}/lib");
        println!("cargo:rustc-link-lib=framework=Security");
    } else if let Ok(ossl_prefix) = std::env::var("OPENSSL_PREFIX") {
        println!("cargo:rustc-link-search=native={ossl_prefix}/lib");
    }
    println!("cargo:rustc-link-lib=crypto");
}

fn brew_prefix(pkg: &str) -> String {
    let out = std::process::Command::new("brew")
        .args(["--prefix", pkg])
        .output()
        .unwrap_or_else(|e| panic!("brew --prefix {pkg} 실행 실패: {e} (LIBOQS_PREFIX env 로 우회 가능)"));
    if !out.status.success() {
        panic!("brew --prefix {pkg} 실패. brew install {pkg} 먼저 실행 (또는 LIBOQS_PREFIX 지정).");
    }
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}
