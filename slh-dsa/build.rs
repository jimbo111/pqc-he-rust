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
// libcrypto (OpenSSL) link 여부 — liboqs 가 `OQS_USE_OPENSSL=ON` 으로 빌드된 경우에만 필요 (audit SLH-7c):
//   1. `LIBOQS_LINK_OPENSSL=1|0` env 가 있으면 그대로 따른다.
//   2. 없으면 `<prefix>/include/oqs/oqsconfig.h` 의 `#define OQS_USE_OPENSSL` 유무로 판단
//      (`OQS_DLOPEN_OPENSSL` 이면 runtime dlopen 이라 link 불필요).
//   3. 헤더를 못 읽으면: macOS (brew liboqs 는 OpenSSL 사용) 또는 `OPENSSL_PREFIX` 가 설정된 경우에만 link.
//   이전에는 Linux 에서 무조건 `-lcrypto` 를 붙여, OpenSSL 없이 빌드한 liboqs 도 libssl-dev 를 요구했다.
//
// Static archive 인 경우 whole-archive link 가 필수 — liboqs 는 알고리즘을 static
// constructor 로 registry 에 등록하므로, dead-code elimination 되면 OQS_SIG_new 가 NULL.

use std::path::Path;

fn main() {
    println!("cargo:rerun-if-env-changed=LIBOQS_PREFIX");
    println!("cargo:rerun-if-env-changed=OPENSSL_PREFIX");
    println!("cargo:rerun-if-env-changed=LIBOQS_LINK_OPENSSL");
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

    // liboqs default build (OQS_USE_OPENSSL=ON) 은 libcrypto 에 의존 — 그런 빌드일 때만 link.
    if !needs_openssl(&prefix, &target_os) {
        return;
    }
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

/// liboqs 가 libcrypto 를 link-time 에 요구하는가 (파일 상단 주석의 결정 순서).
fn needs_openssl(prefix: &str, target_os: &str) -> bool {
    if let Ok(v) = std::env::var("LIBOQS_LINK_OPENSSL") {
        return !matches!(v.trim(), "" | "0" | "false" | "off" | "no");
    }
    let config = format!("{prefix}/include/oqs/oqsconfig.h");
    println!("cargo:rerun-if-changed={config}");
    if let Ok(text) = std::fs::read_to_string(&config) {
        let defined = |name: &str| {
            text.lines().any(|l| {
                let mut words = l.split_whitespace();
                words.next() == Some("#define") && words.next() == Some(name)
            })
        };
        return defined("OQS_USE_OPENSSL") && !defined("OQS_DLOPEN_OPENSSL");
    }
    target_os == "macos" || std::env::var_os("OPENSSL_PREFIX").is_some()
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
