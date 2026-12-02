//! commit 된 정상 (공개키, 서명) fixture — `#[path = "slh_fixtures.rs"] mod fixtures;` 로 끌어 쓴다 (target 아님).
//! `slh_common.rs` 를 `mod common` 으로 먼저 선언한 target 에서만 쓸 수 있다.
//!
//! 이전에는 target 이 process 마다 `OnceLock` 안에서 키 생성 + 서명을 했다 — ASan 에서 12 셋 합계 ≈ 26 s
//! (SHAKE-192s 하나가 ≈ 9 s, libFuzzer 가 slow unit 으로 보고; dir/fuzz-campaign-2026-12.md §4.2). 값은 고정 시드 ·
//! 고정 메시지의 결정적 서명이라 한 번 만들어 `fuzz/fixtures/slh/` 에 두고 `include_bytes!` 로 읽는다.
//!
//! **낡은 fixture 는 조용히 지나가지 않는다**: 셋마다 처음 쓸 때 길이, `PK.seed`, 그리고 `verify` (ms) 를 확인해
//! 하나라도 틀리면 재생성 명령과 함께 panic 한다. byte 단위 비교 (라이브러리가 지금도 같은 서명을 만드는가) 는
//! `cargo run --release --example gen_slh_fixtures -- --check`.

use crate::common::{honest_seeds, HONEST_CTX, HONEST_MSG, SET_FILES, SET_NAMES};
use slh_dsa::params::SlhParam;
use slh_dsa::{SigningKey, VerifyingKey};
use std::sync::OnceLock;

macro_rules! fixture_files {
    ($ext:literal: $($stem:literal),* $(,)?) => {
        [$(include_bytes!(concat!("../fixtures/slh/", $stem, ".", $ext)) as &[u8]),*]
    };
}

/// 셋 번호 순 (`slh_common.rs` `SET_FILES` 와 같은 순서 — 순서가 어긋나면 `checked` 의 길이 · verify 확인이 잡는다).
static PK: [&[u8]; 12] = fixture_files!("pk":
    "sha2-128f", "sha2-192f", "sha2-256f", "shake-128f", "shake-192f", "shake-256f",
    "sha2-128s", "sha2-192s", "sha2-256s", "shake-128s", "shake-192s", "shake-256s",
);
static SIG: [&[u8]; 12] = fixture_files!("sig":
    "sha2-128f", "sha2-192f", "sha2-256f", "shake-128f", "shake-192f", "shake-256f",
    "sha2-128s", "sha2-192s", "sha2-256s", "shake-128s", "shake-192s", "shake-256s",
);

/// 셋별 "확인 끝" 표시. generic fn 안의 static 은 monomorphization 사이에 공유되므로 셋 번호로 index 한다.
static CHECKED: [OnceLock<()>; 12] = [const { OnceLock::new() }; 12];

/// fixture `(공개키 bytes, 서명)` — 셋마다 처음 부를 때 한 번 검증한다.
fn checked<P: SlhParam>(id: usize) -> (&'static [u8], &'static [u8]) {
    let (pk, sig) = (PK[id], SIG[id]);
    CHECKED[id].get_or_init(|| {
        let stale = |what: &str| -> ! {
            panic!(
                "stale fixture fuzz/fixtures/slh/{}.{{pk,sig}} ({}): {what} — regenerate with \
                 `cd fuzz && cargo run --release --example gen_slh_fixtures`",
                SET_FILES[id], SET_NAMES[id]
            )
        };
        if pk.len() != P::PK_BYTES {
            stale("public key length");
        }
        if sig.len() != P::sig_bytes() {
            stale("signature length");
        }
        if pk[..P::N] != honest_seeds(P::N).2[..] {
            stale("PK.seed is not the fixed seed");
        }
        let vk = VerifyingKey::<P>::from_bytes(pk).expect("length checked above");
        if !vk.verify(HONEST_MSG, HONEST_CTX, sig) {
            stale("signature does not verify");
        }
    });
    (pk, sig)
}

/// 정상 (검증 키, `HONEST_MSG` / `HONEST_CTX` 의 deterministic 서명).
#[allow(dead_code)]
pub fn honest_vk<P: SlhParam>(id: usize) -> (VerifyingKey<P>, &'static [u8]) {
    let (pk, sig) = checked::<P>(id);
    (VerifyingKey::<P>::from_bytes(pk).expect("checked"), sig)
}

/// 정상 (서명 키, 서명) — SK = `SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root` 를 고정 시드와 fixture 공개키로 조립한다
/// (`from_seeds` 의 XMSS 트리 계산 없음). fixture 의 `PK.root` 가 시드와 맞지 않으면 이 키의 서명은
/// `FaultDetected` 가 되어 target 의 "정상 키는 반드시 서명" 단언이 실패한다 — 역시 조용히 지나가지 않는다.
#[allow(dead_code)]
pub fn honest_sk<P: SlhParam>(id: usize) -> (SigningKey<P>, &'static [u8]) {
    let (pk, sig) = checked::<P>(id);
    let (sk_seed, sk_prf, _) = honest_seeds(P::N);
    let sk_bytes = [&sk_seed[..], &sk_prf[..], pk].concat();
    (SigningKey::<P>::from_bytes(&sk_bytes).expect("4N bytes"), sig)
}
