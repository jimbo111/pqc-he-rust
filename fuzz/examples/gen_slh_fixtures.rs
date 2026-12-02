//! `fuzz/fixtures/slh/` 생성기 — SLH-DSA fuzz target 이 쓰는 정상 (공개키, 서명) 12 벌.
//!
//! ```bash
//! cd fuzz
//! cargo run --release --example gen_slh_fixtures             # fixtures/slh/<set>.{pk,sig} 를 다시 쓴다
//! cargo run --release --example gen_slh_fixtures -- --check  # 쓰지 않고 commit 된 파일과 byte 비교 (다르면 exit 1)
//! cargo run --release --example gen_slh_fixtures -- <dir>    # 다른 디렉터리에
//! ```
//!
//! 값의 정의는 `fuzz_targets/slh_common.rs` `honest_generate` 하나뿐이다 (시드 `[1; N]`, `[2; N]`, `[3; N]`,
//! 메시지 `b"fuzz"`, 빈 ctx, deterministic 서명) — 결정적이라 다시 만들어도 같은 byte 다. stable toolchain 으로
//! 돌린다 (sanitizer 없음, 수 초). fixture 파일을 읽지 않으므로 파일이 없어도 빌드된다.

#[macro_use]
#[path = "../fuzz_targets/slh_common.rs"]
mod common;

use slh_dsa::params::SlhParam;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// 한 셋을 계산해 쓰거나 (`check = false`) 기존 파일과 비교한다. 돌려주는 값 = 문제없음.
fn one<P: SlhParam>(id: usize, dir: &Path, check: bool) -> bool {
    let (pk, sig) = common::honest_generate::<P>(id);
    let mut ok = true;
    for (ext, bytes) in [("pk", &pk), ("sig", &sig)] {
        let path = dir.join(format!("{}.{ext}", common::SET_FILES[id]));
        if check {
            let same = std::fs::read(&path).is_ok_and(|old| &old == bytes);
            println!("{} {} ({} bytes)", if same { "ok      " } else { "MISMATCH" }, path.display(), bytes.len());
            ok &= same;
        } else {
            std::fs::write(&path, bytes).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
            println!("wrote {} ({} bytes)", path.display(), bytes.len());
        }
    }
    ok
}

fn main() -> ExitCode {
    let mut check = false;
    let mut dir = PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/slh"));
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--check" => check = true,
            _ => dir = PathBuf::from(arg),
        }
    }
    if !check {
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("create {}: {e}", dir.display()));
    }
    let mut ok = true;
    for id in 0..12 {
        ok &= with_set!(id, one(&dir, check));
    }
    if ok {
        ExitCode::SUCCESS
    } else {
        eprintln!("fixtures differ from what the library produces — regenerate (without --check) and commit");
        ExitCode::FAILURE
    }
}
