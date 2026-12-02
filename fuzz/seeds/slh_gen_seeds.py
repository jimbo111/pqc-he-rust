#!/usr/bin/env python3
"""SLH-DSA fuzz target seed 생성 — `python3 fuzz/seeds/slh_gen_seeds.py fuzz/seeds`.

각 target 이 모든 파라미터 셋 / 모드를 처음부터 밟도록 (set, mode) 조합마다 짧은 입력 하나.
내용은 결정적 (os.urandom 없음) — 다시 만들어도 같은 파일.

`--large <dir>`: 서명이 20,000 B 를 넘는 6 셋의 모드 2 full-length seed (합 ≈ 230 KB) 를 `<dir>` 에 쓴다.
commit 하지 않는다 — `-max_len=50000` 으로 돌릴 때만 corpus 에 직접 만든다 (fuzz/README.md):
`python3 fuzz/seeds/slh_gen_seeds.py --large fuzz/corpus/slh_verify_arbitrary`.

`slh_verify_arbitrary` 의 `set*_m1_honestpk` 는 `fuzz/fixtures/slh/<set>.pk` 를 읽는다 (fixture 를 다시 만들었으면
seed 도 다시 만들 것 — `cargo run --release --example gen_slh_fixtures` 다음에 이 스크립트).
"""
import hashlib
import os
import sys

N = [16, 24, 32, 16, 24, 32, 16, 24, 32, 16, 24, 32]  # set id → N (slh_common.rs 표)
# set id → 서명 길이 (FIPS 205 표 2) / fixture 파일 이름 줄기 (slh_common.rs `SET_FILES`)
SIG_BYTES = [17088, 35664, 49856, 17088, 35664, 49856, 7856, 16224, 29792, 7856, 16224, 29792]
SET_FILES = ["sha2-128f", "sha2-192f", "sha2-256f", "shake-128f", "shake-192f", "shake-256f",
             "sha2-128s", "sha2-192s", "sha2-256s", "shake-128s", "shake-192s", "shake-256s"]
MAX_LEN = 20000  # 권장 `-max_len` — 이보다 긴 seed 는 libFuzzer 가 잘라 읽는다
FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "fixtures", "slh")


def rnd(tag: str, n: int) -> bytes:
    return hashlib.shake_256(tag.encode()).digest(n)


def write(root: str, target: str, name: str, data: bytes) -> None:
    d = os.path.join(root, target)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, name), "wb") as f:
        f.write(data)


def mode2_full(s: int) -> bytes:
    """모드 2, 경계 selector 0 (ctx 빈 것) + 길이가 정확히 sig_bytes 인 의사난수 서명."""
    return bytes([s, 2, 0]) + rnd(f"va2f{s}", SIG_BYTES[s] - 1)


def large(out: str) -> None:
    """서명 > 20,000 B 인 6 셋의 모드 2 full-length seed 를 `out` 에 (commit 하지 않음)."""
    os.makedirs(out, exist_ok=True)
    for s in range(12):
        if SIG_BYTES[s] + 3 > MAX_LEN:
            with open(os.path.join(out, f"set{s}_m2_full"), "wb") as f:
                f.write(mode2_full(s))


def main(root: str) -> None:
    # slh_sign_verify: set ‖ seeds 3N ‖ opt_rand N ‖ flip 3 ‖ extra ‖ ctx_len ‖ ctx ‖ msg
    for s in range(6):
        n = N[s]
        for v, (extra, ctx, msg) in enumerate([(1, b"", b"m"), (0, b"ctx", b"message"), (2, bytes(255), b"")]):
            body = rnd(f"sv{s}{v}", 4 * n + 3) + bytes([extra, len(ctx)]) + ctx + msg
            write(root, "slh_sign_verify", f"set{s}_{v}", bytes([s]) + body)
    # slh_verify_arbitrary: set ‖ mode ‖ …
    for s in range(12):
        n = N[s]
        write(root, "slh_verify_arbitrary", f"set{s}_m0", bytes([s, 0]) + rnd(f"va0{s}", 8))
        write(root, "slh_verify_arbitrary", f"set{s}_m0_honest", bytes([s, 0]))
        write(root, "slh_verify_arbitrary", f"set{s}_m1", bytes([s, 1]) + rnd(f"va1{s}", 2 * n) + b"\x02cc" + b"msgmask!")
        write(root, "slh_verify_arbitrary", f"set{s}_m2", bytes([s, 2, 3]) + rnd(f"va2{s}", 40))
        write(root, "slh_verify_arbitrary", f"set{s}_m3", bytes([s, 3]) + b"ctx")
        for k in range(5):
            write(root, "slh_verify_arbitrary", f"set{s}_m4_{k}", bytes([s, 4, k]) + rnd(f"va4{s}{k}", 4 + n))
    # 모드 2 의 깊은 경로: 길이가 정확히 sig_bytes 인 임의 서명 (ctx 빈 것) — libFuzzer 의 길이 제어가 여기까지
    # 자라지 않으므로 seed 로 준다 (`-max_len=20000 -len_control=0` 과 함께). 서명 ≤ 20,000 B 인 여섯 셋 전부
    # (SHA2 / SHAKE 의 128s, 128f, 192s). tag 는 SHA-2 세 셋의 기존 seed 와 같은 byte 가 나오게 그대로 둔다.
    for s in range(12):
        if SIG_BYTES[s] + 3 <= MAX_LEN:
            write(root, "slh_verify_arbitrary", f"set{s}_m2_full", mode2_full(s))
    # 모드 1 + **정상 공개키** · 정상 메시지 · 빈 ctx + 4-byte 순환 mask: 정상 키 아래에서 길이 맞는 (모든 byte 가
    # 정상 서명과 다른) 서명을 2N + 11 bytes 입력으로 — 12 셋 전부, 특히 모드 2 full-length seed 를 둘 수 없는
    # 서명 > 20,000 B 의 6 셋 (192f, 256f, 256s) 이 정상 키로 FORS / hypertree 재계산 끝까지 가는 출발점.
    for s in range(12):
        with open(os.path.join(FIXTURES, SET_FILES[s] + ".pk"), "rb") as f:
            pk = f.read()
        assert len(pk) == 2 * N[s], "fixture public key length"
        write(root, "slh_verify_arbitrary", f"set{s}_m1_honestpk", bytes([s, 1]) + pk + b"\x00" + b"fuzz" + b"\xa5\x5a\x3c\xc3")
    # slh_hash_batch_diff: hash ‖ shape ‖ count ‖ flags ‖ …
    for h in range(6):
        for shape in range(4):
            for flags in (0, 2, 5, 6):
                write(root, "slh_hash_batch_diff", f"h{h}_s{shape}_f{flags}",
                      bytes([h, shape, 7 + shape, flags]) + rnd(f"hb{h}{shape}{flags}", 96))
    # slh_wots_fors_diff: set ‖ op ‖ …
    for s in range(12):
        for op in range(4):
            write(root, "slh_wots_fors_diff", f"set{s}_op{op}", bytes([s, op]) + rnd(f"wf{s}{op}", 120))
    # slh_keys_malformed: set ‖ op ‖ …
    for s in range(12):
        n = N[s]
        write(root, "slh_keys_malformed", f"set{s}_op0_sk", bytes([s, 0]) + rnd(f"km0{s}", 4 * n))
        write(root, "slh_keys_malformed", f"set{s}_op0_pk", bytes([s, 0]) + rnd(f"km0p{s}", 2 * n))
        write(root, "slh_keys_malformed", f"set{s}_op0_seeds", bytes([s, 0, n, n, n]) + rnd(f"km0s{s}", 16))
        write(root, "slh_keys_malformed", f"set{s}_op1_bad", bytes([s, 1, 0]) + rnd(f"km1{s}", 4 * n + 4))
        write(root, "slh_keys_malformed", f"set{s}_op1_good", bytes([s, 1, 1]) + rnd(f"km1{s}", 4 * n + 4))
        write(root, "slh_keys_malformed", f"set{s}_op1_flip", bytes([s, 1, 0x17]) + rnd(f"km1{s}", 4 * n + 4))
        write(root, "slh_keys_malformed", f"set{s}_op2_ok", bytes([s, 2, n, 3, 0]) + rnd(f"km2{s}", 16))
        write(root, "slh_keys_malformed", f"set{s}_op2_rand", bytes([s, 2, n + 1, 3, 0]) + rnd(f"km2{s}", 16))
        write(root, "slh_keys_malformed", f"set{s}_op2_ctx", bytes([s, 2, n, 0, 1]) + rnd(f"km2{s}", 16))
        write(root, "slh_keys_malformed", f"set{s}_op3_honest", bytes([s, 3, n, n]))
        write(root, "slh_keys_malformed", f"set{s}_op3_short", bytes([s, 3, n - 1, n]) + rnd(f"km3{s}", 8))
        write(root, "slh_keys_malformed", f"set{s}_op4", bytes([s, 4]) + rnd(f"km4{s}", 9))


if __name__ == "__main__":
    if len(sys.argv) > 2 and sys.argv[1] == "--large":
        large(sys.argv[2])
        sys.exit(0)
    main(sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.abspath(__file__)))
