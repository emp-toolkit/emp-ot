#!/usr/bin/env python3
"""K-PKE decryption-failure probability, after the CRYSTALS-Kyber estimator
(pq-crystals/security-estimates, Kyber_failure.py and proba_util.py).

Decryption computes v - s^T u = e^T r + e2 + c_v - s^T (e1 + c_u), with s, e, r ~ CBD(eta1),
e1, e2 ~ CBD(eta2), and c_u, c_v the errors of compressing u to d_u and v to d_v bits.
The public key t is ByteEncode12 (no rounding). A message bit is wrong when the error's
centred value reaches q/4; the union bound over the 256 coefficients gives delta.

Exact arithmetic on probability arrays (numpy float64 convolutions of non-negative
values, so tails keep their relative precision).
"""
import math
import sys

import numpy as np

Q = 3329


class Law:
    """A distribution on the integers: p[i] = Pr[X = i + lo]."""

    def __init__(self, lo, p):
        self.lo, self.p = lo, np.asarray(p, dtype=np.float64)

    def conv(self, other):
        return Law(self.lo + other.lo, np.convolve(self.p, other.p))

    def trim(self, eps=1e-300):
        nz = np.nonzero(self.p > eps)[0]
        return Law(self.lo + nz[0], self.p[nz[0]:nz[-1] + 1])

    def tail(self, t):
        """Pr[|X| >= t]."""
        xs = np.arange(self.lo, self.lo + len(self.p))
        return float(self.p[np.abs(xs) >= t].sum())


def cbd(eta):
    xs = range(-eta, eta + 1)
    return Law(-eta, [math.comb(2 * eta, eta + x) / 4 ** eta for x in xs])


def compress_error(d):
    """Law of x - Decompress_d(Compress_d(x)) mod q, centred, for x uniform in Z_q (FIPS 203)."""
    counts = {}
    for x in range(Q):
        y = ((x << d) + Q // 2) // Q % (1 << d)
        z = (y * Q + (1 << (d - 1))) >> d
        e = (x - z) % Q
        if e > Q // 2:
            e -= Q
        counts[e] = counts.get(e, 0) + 1
    lo, hi = min(counts), max(counts)
    return Law(lo, [counts.get(i, 0) / Q for i in range(lo, hi + 1)])


def product(a, b):
    """Law of X * Y for independent X ~ a, Y ~ b."""
    out = {}
    for i, pa in enumerate(a.p):
        if pa == 0:
            continue
        x = a.lo + i
        for j, pb in enumerate(b.p):
            if pb:
                k = x * (b.lo + j)
                out[k] = out.get(k, 0.0) + pa * pb
    lo, hi = min(out), max(out)
    return Law(lo, [out.get(i, 0.0) for i in range(lo, hi + 1)])


def power(a, n):
    """Law of the sum of n independent copies of a."""
    result, base = None, a
    while n:
        if n & 1:
            result = base if result is None else result.conv(base).trim()
        n >>= 1
        if n:
            base = base.conv(base).trim()
    return result


def delta(k, eta1, eta2, du, dv):
    s = cbd(eta1)
    b1 = product(cbd(eta1), cbd(eta1))                    # e_i * r_i
    b2 = product(s, cbd(eta2).conv(compress_error(du)))  # s_i * (e1_i + c_u,i)
    f = power(b1, 256 * k).conv(power(b2, 256 * k)).trim()
    f = f.conv(cbd(eta2)).conv(compress_error(dv)).trim()  # + e2 + c_v
    return 256 * f.tail(math.ceil(Q / 4))


LEVELS = {512: (2, 3, 2), 768: (3, 2, 2), 1024: (4, 2, 2)}


def show(level, du, dv, note=""):
    k, eta1, eta2 = LEVELS[level]
    d = delta(k, eta1, eta2, du, dv)
    ct = 32 * (k * du + dv)
    print(f"ML-KEM-{level:<4} (d_u, d_v) = ({du:2d}, {dv}): ciphertext {ct:4d} B, "
          f"delta = 2^{math.log2(d):8.2f}, 64 * delta = 2^{math.log2(64 * d):8.2f} {note}", flush=True)
    return d, ct


if __name__ == "__main__":
    if sys.argv[1:] == ["check"]:
        show(512, 10, 4, "(FIPS 203; Kyber spec: 2^-139)")
        show(768, 10, 4, "(FIPS 203; Kyber spec: 2^-164)")
        show(1024, 11, 5, "(FIPS 203; Kyber spec: 2^-174)")
        show(512, 9, 4, "(d_v = 4, for comparison)")
        show(512, 9, 3, "(AESOPOT4's choice)")
    else:
        level = int(sys.argv[1])
        for du in range(7, 12):
            for dv in range(2, 6):
                show(level, du, dv)
