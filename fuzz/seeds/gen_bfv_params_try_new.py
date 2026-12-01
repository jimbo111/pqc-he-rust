"""bfv_params_try_new seed 생성기 (입력 인코딩은 fuzz/README.md).

사용: python3 fuzz/seeds/gen_bfv_params_try_new.py fuzz/seeds/bfv_params_try_new   (디렉터리의 기존 파일은 지운다)
"""
import os, struct, sys
out = sys.argv[1]
os.makedirs(out, exist_ok=True)
for f in os.listdir(out):
    os.remove(os.path.join(out, f))

def m1(q):            # 임의 u64 그대로 (q % 4 == 1 이어야 mode 1)
    assert q & 3 == 1
    return q
def m2(bits, skip=0): # 2^bits 아래 (idx + skip) 번째 NTT 소수
    return 2 | (bits - 59) << 2 | skip << 4
def m3(q, n):         # 2N·m + 1, m < 2^52
    m, r = divmod(q - 1, 2 * n)
    assert r == 0 and m < 1 << 52
    return m << 8 | 3

# dist (flags bit 4–5): 0 = CBD(eta), 1 = Gaussian σ = 3.19, 2 = Gaussian σ = eta/4,
#                       3 = Gaussian σ = eta/4 + tail bound = step byte
def seed(name, log_n, k_primes, t, eta, ctor=0, wide_t=False, sparse=None, special=0, b20=0, step=0, dist=0):
    flags = ctor | (4 if wide_t else 0) | (8 if sparse is not None else 0) | dist << 4
    d = bytes([log_n, flags, len(k_primes) - 1, eta]) + struct.pack('<Q', t) + struct.pack('<Q', special)
    d += bytes([sparse if sparse is not None else b20, step & 0xFF])
    for p in k_primes:
        d += struct.pack('<Q', p)
    open(os.path.join(out, name), 'wb').write(d)

seed('n4_17_41', 2, [m1(17), m1(41)], 8, 1, b20=3)
seed('n16_97_193_257', 4, [m1(97), m1(193), m1(257)], 2, 1, b20=7, step=3)
seed('n64_two_59bit', 6, [m2(59), m2(59)], 65537, 21, b20=15, step=5)
seed('n64_special_61bit', 6, [m2(59), m2(59), m2(59)], 257, 21, ctor=1, special=m2(61), step=-7)
seed('n64_small_special', 6, [m2(60), m2(60)], 257, 21, ctor=1, special=m3(7681, 64))  # 13-bit special prime ≪ 60-bit data prime
seed('n16_coeff_modulus', 4, [m2(60), m2(60), m2(60), m2(61)], (1 << 40) + 15, 21, ctor=2, wide_t=True)
seed('n2_k64_62bit_rejected', 1, [m2(62)] * 64, 3, 1)
seed('n2_k61_62bit', 1, [m2(62)] * 61, 3, 1)
seed('n2pow63_rejected', 63, [m1(12289)], 2, 21)
seed('n2pow18_rejected', 18, [m1(12289)], 2, 21)
seed('n32_explicit_psi', 5, [m2(59), m2(60), m2(61)], 65537, 21, ctor=3, special=0x1234567)
seed('n256_50bit', 8, [m3(0x3FFFFFFFFC001, 256)], 2, 21)
seed('n64_sparse64', 6, [m2(59), m2(59)], 2, 21, sparse=64)
seed('n8_wide_t_61bit', 3, [m2(61), m2(61), m2(61)], (1 << 61) - 1, 21, wide_t=True, step=1)
seed('n8_q_above_special', 3, [m2(62), m2(61)], 65537, 21)
seed('n2pow17_one_prime', 17, [m2(59)], 2, 21)
# 오차 분포 (flags bit 4–5) — 위 seed 들은 dist = 0 (CBD) 이라 이전과 byte 단위로 같다.
seed('n64_gauss_he_std', 6, [m2(59), m2(59)], 65537, 0, b20=15, step=5, dist=1)
seed('n64_gauss_sigma8_special', 6, [m2(59), m2(59), m2(59)], 257, 32, ctor=1, special=m2(61), step=-7, dist=2)
seed('n16_gauss_tail_bound', 4, [m2(60), m2(60), m2(60), m2(61)], 65537, 13, ctor=2, step=24, dist=3)  # σ = 3.25, B = 24
seed('n16_gauss_sigma64', 4, [m2(60), m2(60)], 257, 255, dist=2)             # σ = 63.75, B = 861
seed('n4_gauss_bound_rejected', 2, [m1(17), m1(41)], 2, 0, b20=3, dist=1)    # 2·44 ≥ 17
seed('n64_gauss_small_special', 6, [m2(60), m2(60)], 257, 0, ctor=1, special=m3(257, 64), dist=1)  # 2·44 < P = 257
seed('n8_gauss_sigma_out_of_range', 3, [m2(61), m2(61)], 257, 1, dist=2)     # σ = 1/4
seed('n256_gauss_single', 8, [m3(0x3FFFFFFFFC001, 256)], 2, 0, dist=1)
print(sorted(os.listdir(out)))
