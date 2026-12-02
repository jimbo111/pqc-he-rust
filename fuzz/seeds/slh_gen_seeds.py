#!/usr/bin/env python3
"""SLH-DSA fuzz target seed 생성 — `python3 fuzz/seeds/slh_gen_seeds.py fuzz/seeds`.

각 target 이 모든 파라미터 셋 / 모드를 처음부터 밟도록 (set, mode) 조합마다 짧은 입력 하나.
내용은 결정적 (os.urandom 없음) — 다시 만들어도 같은 파일.
"""
import hashlib
import os
import sys

N = [16, 24, 32, 16, 24, 32, 16, 24, 32, 16, 24, 32]  # set id → N (slh_common.rs 표)


def rnd(tag: str, n: int) -> bytes:
    return hashlib.shake_256(tag.encode()).digest(n)


def write(root: str, target: str, name: str, data: bytes) -> None:
    d = os.path.join(root, target)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, name), "wb") as f:
        f.write(data)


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
    # 자라지 않으므로 seed 로 준다 (`-max_len=20000 -len_control=0` 과 함께). 서명 ≤ 20,000 B 인 세 셋.
    for s, sig_bytes in ((6, 7856), (0, 17088), (7, 16224)):
        write(root, "slh_verify_arbitrary", f"set{s}_m2_full", bytes([s, 2, 0]) + rnd(f"va2f{s}", sig_bytes - 1))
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
    main(sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.abspath(__file__)))
