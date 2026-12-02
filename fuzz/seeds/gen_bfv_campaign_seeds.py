#!/usr/bin/env python3
"""bfv_ct_malformed / bfv_enc_differential 의 seed corpus 생성 (2026-12 campaign).

사용: python3 fuzz/seeds/gen_bfv_campaign_seeds.py fuzz/seeds
  → fuzz/seeds/bfv_ct_malformed/*, fuzz/seeds/bfv_enc_differential/*

인코딩은 dir/fuzz-campaign-bfv-2026-12.md §3 (target 소스의 parse 순서와 같다). seed 는 "경로를 바로 밟게" 하는
출발점일 뿐이다 — 성질 판정은 하니스가 한다.
"""
import os
import struct
import sys


def u64(v):
    return struct.pack("<Q", v)


def write(directory, name, data):
    os.makedirs(directory, exist_ok=True)
    with open(os.path.join(directory, name), "wb") as f:
        f.write(bytes(data))


# ---------------------------------------------------------------- bfv_ct_malformed
def malformed_pk(pool, level, shape, p_ops, plain_op=4, seed=1):
    """경우 2 (RNS 키 · 평문) 의 공개키 부분. p_ops = [(sel, col, extra|None)]."""
    out = [2 | (pool << 2), level, shape, len(p_ops)]
    for sel, col, extra in p_ops:
        out += [sel, col]
        if extra is not None:
            out.append(extra)
    out += [0, plain_op]  # 일반 변형 0 회, 평문 변형
    return bytes(out) + u64(seed)


def gen_malformed(directory):
    # shape bit 0: 0 = key level (k + 1 행) 출발, 1 = data level. bit 1–3: b 행 수, bit 4–6: a 행 수
    # (0 그대로, 1 → k − 1, 2 → k, 3 → k + 1, 4 → k + 2).
    def shape(data_level, b_rows=0, a_rows=0):
        return int(data_level) | (b_rows << 1) | (a_rows << 4)

    # P 행 값 selector: bit 0 = a (아니면 b), bit 1 = 마지막 행 (아니면 index k), bit 2.. % 6 =
    # P, P − 1, u64::MAX, 0, P + 1 + extra, q_{k−1}; bit 7 = 행 전체.
    def sel(value, a=False, last=False, fill=False):
        return int(a) | (int(last) << 1) | (value << 2) | (0x80 if fill else 0)

    for pool in range(3):
        for level in range(3):
            tag = f"p{pool}_l{level}"
            write(directory, f"pk_key_{tag}", malformed_pk(pool, level, shape(False), []))
            write(directory, f"pk_data_{tag}", malformed_pk(pool, level, shape(True), []))
        # P 행 경계값 — top level.
        write(directory, f"pk_prow_eq_p_{pool}", malformed_pk(pool, 0, shape(False), [(sel(0), 3, None)]))
        write(directory, f"pk_prow_p_minus_1_{pool}", malformed_pk(pool, 0, shape(False), [(sel(1), 5, None)]))
        write(directory, f"pk_prow_max_{pool}", malformed_pk(pool, 0, shape(False), [(sel(2, a=True), 0, None)]))
        write(directory, f"pk_prow_all_p_minus_1_{pool}",
              malformed_pk(pool, 0, shape(False), [(sel(1, fill=True), 0, None), (sel(1, a=True, fill=True), 0, None)]))
        write(directory, f"pk_prow_all_zero_{pool}",
              malformed_pk(pool, 1, shape(False), [(sel(3, fill=True), 0, None), (sel(3, a=True, fill=True), 0, None)]))
        write(directory, f"pk_prow_p_plus_{pool}", malformed_pk(pool, 2, shape(False), [(sel(4), 7, 9)]))
        # 행 수 k − 1 / k / k + 1 / k + 2 (b, a 같이 · 따로).
        for rows in range(1, 5):
            write(directory, f"pk_rows_both_{rows}_{pool}", malformed_pk(pool, 0, shape(False, rows, rows), []))
            write(directory, f"pk_rows_b_only_{rows}_{pool}", malformed_pk(pool, 1, shape(True, rows, 0), []))
        # data level → key level 로 올리기 (유효) + 평문 범위 밖.
        write(directory, f"pk_lifted_{pool}", malformed_pk(pool, 0, shape(True, 3, 3), []))
        write(directory, f"pk_plain_eq_t_{pool}", malformed_pk(pool, 0, shape(False), [], plain_op=0))
    # 다른 경우의 최소 seed (암호문 변형, single-prime) — pool 별.
    for pool in range(3):
        for case in (0, 1, 3):
            write(directory, f"case{case}_pool{pool}", bytes([case | (pool << 2)]) + bytes(24))


# ---------------------------------------------------------------- bfv_enc_differential
def differential(log_n, primes, special, t_sel, dist, flags, key_seed=1, enc_seed=2, step=1, t_extra=b"",
                 dist_extra=b"", plain=b""):
    """primes = [(bits, idx)] (bits 20..61, idx 0..3), special = None (자동) | (bits, idx)."""
    enc = lambda bits, idx: (bits - 20) + 42 * idx  # noqa: E731
    out = [log_n - 3, len(primes) - 1] + [enc(b, i) for b, i in primes]
    out.append(0 if special is None else enc(*special))
    assert special is None or enc(*special) != 0
    out.append(t_sel)
    out = bytes(out) + t_extra + bytes([dist]) + dist_extra + bytes([flags]) + u64(key_seed) + u64(enc_seed)
    return out + bytes([step & 0xFF]) + plain


def gen_differential(directory):
    all_flags = 0x1F  # 성질 4–7 + single-prime wrapper
    n = 0
    # (이름, log N, data primes, special, t selector)
    shapes = [
        ("k1_40", 4, [(40, 0)], None, 1),
        ("k1_30_sp30", 3, [(30, 0)], (30, 1), 0),
        ("k1_61_sp61", 6, [(61, 0)], (61, 1), 3),
        ("k2_40_sp45", 6, [(40, 0), (40, 1)], (45, 0), 3),
        ("k2_40_sp30", 6, [(40, 0), (40, 1)], (30, 0), 3),
        ("k2_36_sp37_seal_like", 6, [(36, 0), (36, 1)], (37, 0), 3),
        ("k3_50_auto", 5, [(50, 0), (50, 1), (50, 2)], None, 2),
        ("k3_mixed_sp21", 4, [(61, 0), (25, 0), (44, 0)], (21, 0), 1),
        ("k3_30_sp61", 5, [(30, 0), (30, 1), (30, 2)], (61, 2), 4),
    ]
    # 오차 분포 selector (% 6): 0 CBD(1), 1 CBD(21), 2 CBD(1 + (b >> 3) % 32), 3 Gaussian 3.19, 4 σ = b/4, 5 잘린 tail.
    dists = [
        ("cbd1", 0, b""),
        ("cbd21", 1, b""),
        ("cbd32", 2 | (31 << 3), b""),
        ("gauss_he", 3, b""),
        ("gauss_s8", 4, bytes([32])),
        ("gauss_s63", 4, bytes([255])),
        ("gauss_tail6", 5, bytes([13, 20])),  # σ = 3.25, bound 20 = ⌈6σ⌉
        ("cbd1_sparse", 0 | 0x80, b""),
    ]
    for name, log_n, primes, special, t_sel in shapes:
        for dname, dist, extra in dists:
            plain = bytes([3, 2, 4, 5, 6, 200, 0, 3] * (1 << (log_n - 3)))
            write(directory, f"{name}_{dname}",
                  differential(log_n, primes, special, t_sel, dist, all_flags, key_seed=7 + n, enc_seed=99 + n,
                               dist_extra=extra, plain=plain))
            n += 1
    # 큰 t (40 bit) — 큰 Q 에서만 유효.
    write(directory, "k3_61_t40",
          differential(4, [(61, 0), (61, 1), (61, 2)], (61, 3), 6, 1, all_flags, t_extra=u64(0xFFFF_FFFF_FF00_0000)))
    write(directory, "k2_61_t_small_byte", differential(3, [(61, 0), (60, 0)], None, 5, 3, all_flags, t_extra=bytes([251])))


if __name__ == "__main__":
    root = sys.argv[1]
    gen_malformed(os.path.join(root, "bfv_ct_malformed"))
    gen_differential(os.path.join(root, "bfv_enc_differential"))
