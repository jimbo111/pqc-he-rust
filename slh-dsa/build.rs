// Build script — link against system liboqs when `liboqs-interop` feature enabled.
//
// liboqs (0.15.0+) provides FIPS 205 final SLH_DSA_PURE_* algorithm strings.
// brew install liboqs → /opt/homebrew/Cellar/liboqs/<ver>/{include,lib}

fn main() {
    if std::env::var_os("CARGO_FEATURE_LIBOQS_INTEROP").is_some() {
        let prefix = brew_prefix("liboqs");
        // Force-load entire archive — liboqs uses static constructors to register
        // algorithm implementations into a runtime registry. Without -force_load,
        // macOS linker dead-code-eliminates them and OQS_SIG_new returns NULL.
        println!(
            "cargo:rustc-link-arg=-Wl,-force_load,{}/lib/liboqs.a",
            prefix
        );
        // openssl@3 (libcrypto)
        let ossl_prefix = brew_prefix("openssl@3");
        println!("cargo:rustc-link-search=native={}/lib", ossl_prefix);
        println!("cargo:rustc-link-lib=crypto");
        println!("cargo:rustc-link-lib=framework=Security");
        println!("cargo:rerun-if-env-changed=LIBOQS_PREFIX");
    }
}

fn brew_prefix(pkg: &str) -> String {
    let out = std::process::Command::new("brew")
        .args(["--prefix", pkg])
        .output()
        .unwrap_or_else(|e| panic!("brew --prefix {pkg} 실행 실패: {e}"));
    if !out.status.success() {
        panic!("brew --prefix {pkg} 실패. brew install {pkg} 먼저 실행.");
    }
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}
