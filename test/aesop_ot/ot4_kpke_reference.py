#!/usr/bin/env python3
"""Independent integer reference for AESOPOT4's supplied-rho K-PKE profile.

Source: NIST FIPS 203, published 2024-08-13, Algorithms 5--15 and Eq. 4.7--4.8:
https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf

Two intentional changes: Algorithm 13 receives rho and sigma directly instead
of expanding d with G; ciphertext compression uses du=9, dv=3. The public
vector excludes the separately supplied 32-byte rho. The ring, module rank and
noise are ML-KEM-512's, -768's or -1024's (LEVELS). This is a research PKE
component, not ML-KEM, an official NIST vector, or a production implementation.

No EMP/C++ code, compiled kernels, precomputed Kyber tables, or third-party
crypto package is used. Python integers implement all ring arithmetic and
hashlib implements SHAKE. All fixture seeds and secret vectors are PUBLIC test
data. The code is deliberately not constant time. Run without arguments to
check the checked-in JSON of every level; --write regenerates it, and --level
picks one level.
"""

import argparse
import hashlib
import json
from pathlib import Path

N, Q, DU, DV = 256, 3329, 9, 3
ROOT_OF_UNITY = 17
# FIPS 203's module rank k, eta1 and eta2, and its own (du, dv), per level.
LEVELS = {512: (2, 3, 2), 768: (3, 2, 2), 1024: (4, 2, 2)}
FIPS_COMPRESSION = {512: (10, 4), 768: (10, 4), 1024: (11, 5)}


def fixture_path(level):
    name = "ot4_kpke_fixtures.json" if level == 512 else f"ot4_kpke{level}_fixtures.json"
    return Path(__file__).with_name(name)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def checked_bytes(value, size, name):
    require(isinstance(value, bytes) and len(value) == size,
            f"{name} must contain exactly {size} bytes")
    return value


def bit_reverse7(value):
    return int(f"{value:07b}"[::-1], 2)


def ntt(polynomial):
    """FIPS Algorithm 9, ordinary residues, with no Montgomery factors."""
    require(len(polynomial) == N, "NTT requires 256 coefficients")
    result = [x % Q for x in polynomial]
    index, length = 1, 128
    while length >= 2:
        for start in range(0, N, 2 * length):
            zeta = pow(ROOT_OF_UNITY, bit_reverse7(index), Q)
            index += 1
            for j in range(start, start + length):
                product = zeta * result[j + length] % Q
                result[j + length] = (result[j] - product) % Q
                result[j] = (result[j] + product) % Q
        length //= 2
    return result


def inverse_ntt(representation):
    """FIPS Algorithm 10; unlike Kyber invntt_tomont, returns plain residues."""
    require(len(representation) == N, "inverse NTT requires 256 coefficients")
    result = [x % Q for x in representation]
    index, length = 127, 2
    while length <= 128:
        for start in range(0, N, 2 * length):
            zeta = pow(ROOT_OF_UNITY, bit_reverse7(index), Q)
            index -= 1
            for j in range(start, start + length):
                first, second = result[j], result[j + length]
                result[j] = (first + second) % Q
                result[j + length] = zeta * (second - first) % Q
        length *= 2
    return [x * pow(128, -1, Q) % Q for x in result]


def multiply_ntts(left, right):
    """FIPS Algorithms 11--12: 128 quadratic-ring products."""
    require(len(left) == len(right) == N, "NTT product requires two polynomials")
    result = []
    for i in range(128):
        gamma = pow(ROOT_OF_UNITY, 2 * bit_reverse7(i) + 1, Q)
        a0, a1 = left[2 * i:2 * i + 2]
        b0, b1 = right[2 * i:2 * i + 2]
        result.extend(((a0 * b0 + gamma * a1 * b1) % Q,
                       (a0 * b1 + a1 * b0) % Q))
    return result


def add(*polynomials):
    require(all(len(p) == N for p in polynomials), "invalid polynomial sum")
    return [sum(values) % Q for values in zip(*polynomials)]


def inner_ntt(left, right):
    require(len(left) == len(right) and len(left) in (2, 3, 4), "invalid vector product")
    return add(*(multiply_ntts(a, b) for a, b in zip(left, right)))


def byte_encode(values, width):
    """Generic little-endian bitstream, independent of C++ packing windows."""
    require(1 <= width <= 12 and len(values) == N, "invalid ByteEncode shape")
    limit = Q if width == 12 else 1 << width
    require(all(0 <= x < limit for x in values), "noncanonical ByteEncode input")
    packed = sum(value << (width * i) for i, value in enumerate(values))
    return packed.to_bytes(N * width // 8, "little")


def byte_decode(data, width):
    require(1 <= width <= 12, "invalid ByteDecode width")
    checked_bytes(data, N * width // 8, "ByteDecode input")
    packed = int.from_bytes(data, "little")
    modulus = Q if width == 12 else 1 << width
    return [((packed >> (width * i)) & ((1 << width) - 1)) % modulus
            for i in range(N)]


def round_ratio(numerator, denominator):
    """Exact nonnegative rational rounding; ties round upwards."""
    quotient, remainder = divmod(numerator, denominator)
    return quotient + (2 * remainder >= denominator)


def compress(values, width):
    return [round_ratio((x % Q) * (1 << width), Q) % (1 << width)
            for x in values]


def decompress(values, width):
    return [round_ratio(Q * x, 1 << width) for x in values]


def sample_ntt(rho, column, row):
    """Algorithm 7 on SHAKE128(rho || column_byte || row_byte).

    These values already represent an NTT polynomial. No NTT follows sampling.
    hashlib.digest(n) returns a prefix, so growing n preserves one XOF stream.
    """
    checked_bytes(rho, 32, "rho")
    xof = hashlib.shake_128(rho + bytes((column, row)))
    stream = xof.digest(168)
    position, result = 0, []
    while len(result) < N:
        if position + 3 > len(stream):
            stream = xof.digest(2 * len(stream))
        a, b, c = stream[position:position + 3]
        position += 3
        for value in (a + 256 * (b % 16), b // 16 + 16 * c):
            if value < Q and len(result) < N:
                result.append(value)
    return result


def sample_noise(seed, nonce, eta):
    """Algorithm 8 after PRF_eta(seed, nonce), with explicit individual bits."""
    checked_bytes(seed, 32, "noise seed")
    require(eta in (2, 3) and 0 <= nonce < 256, "invalid CBD parameters")
    data = hashlib.shake_256(seed + bytes((nonce,))).digest(64 * eta)
    bits = [(byte >> j) & 1 for byte in data for j in range(8)]
    return [(sum(bits[2 * i * eta:(2 * i + 1) * eta]) -
             sum(bits[(2 * i + 1) * eta:(2 * i + 2) * eta])) % Q
            for i in range(N)]


def matrix(rho, k):
    return [[sample_ntt(rho, j, i) for j in range(k)] for i in range(k)]


def encode_vector(vector):
    return b"".join(byte_encode(p, 12) for p in vector)


def decode_vector(encoded, level=512):
    k = LEVELS[level][0]
    checked_bytes(encoded, 384 * k, "encoded vector")
    return [byte_decode(encoded[384 * i:384 * (i + 1)], 12) for i in range(k)]


def generate(rho, sigma, level=512):
    """Algorithm 13 starting at line 2 with externally supplied rho, sigma."""
    k, eta1, _ = LEVELS[level]
    checked_bytes(rho, 32, "rho")
    checked_bytes(sigma, 32, "sigma")
    a = matrix(rho, k)
    secret = [ntt(sample_noise(sigma, i, eta1)) for i in range(k)]
    error = [ntt(sample_noise(sigma, k + i, eta1)) for i in range(k)]
    public = [add(inner_ntt(a[i], secret), error[i]) for i in range(k)]
    return encode_vector(public), encode_vector(secret)


def encrypt(rho, public_vector, message, coins, level=512):
    """Algorithm 14 with du=9, dv=3 and rho passed separately."""
    k, eta1, eta2 = LEVELS[level]
    checked_bytes(message, 32, "message")
    checked_bytes(coins, 32, "coins")
    public, a = decode_vector(public_vector, level), matrix(rho, k)
    y = [ntt(sample_noise(coins, i, eta1)) for i in range(k)]
    e1 = [sample_noise(coins, k + i, eta2) for i in range(k)]
    e2 = sample_noise(coins, 2 * k, eta2)
    u = [add(inverse_ntt(inner_ntt([a[j][i] for j in range(k)], y)), e1[i])
         for i in range(k)]
    mu = decompress(byte_decode(message, 1), 1)
    v = add(inverse_ntt(inner_ntt(public, y)), e2, mu)
    return (b"".join(byte_encode(compress(p, DU), DU) for p in u) +
            byte_encode(compress(v, DV), DV))


def decrypt(secret_vector, ciphertext, level=512):
    """Algorithm 15: every correctly sized ciphertext returns a 32-byte value."""
    k = LEVELS[level][0]
    checked_bytes(ciphertext, 32 * (DU * k + DV), "ciphertext")
    secret = decode_vector(secret_vector, level)
    u = [decompress(byte_decode(ciphertext[32 * DU * i:32 * DU * (i + 1)], DU), DU)
         for i in range(k)]
    v = decompress(byte_decode(ciphertext[32 * DU * k:], DV), DV)
    product = inverse_ntt(inner_ntt(secret, [ntt(p) for p in u]))
    difference = [(x - y) % Q for x, y in zip(v, product)]
    return byte_encode(compress(difference, 1), 1)


def direct_ntt(polynomial):
    """Independent polynomial evaluation from FIPS Eq. 4.12, no butterflies."""
    result = []
    for i in range(128):
        gamma = pow(ROOT_OF_UNITY, 2 * bit_reverse7(i) + 1, Q)
        for parity in (0, 1):
            accumulator = 0
            for j in range(127, -1, -1):
                accumulator = (accumulator * gamma + polynomial[2 * j + parity]) % Q
            result.append(accumulator)
    return result


def schoolbook(left, right):
    """Independent multiplication modulo X^256+1, without NTTs."""
    result = [0] * N
    for i, a in enumerate(left):
        for j, b in enumerate(right):
            exponent = i + j
            result[exponent % N] += a * b * (1 if exponent < N else -1)
    return [x % Q for x in result]


def self_check():
    dense = hashlib.shake_256(b"aesop:ot4-kpke:reference-self-check:v1").digest(2 * N)
    polynomials = [[0] * N, [1] + [0] * (N - 1), [0] * (N - 1) + [1],
                   list(range(N)),
                   [int.from_bytes(dense[2 * i:2 * i + 2], "little") % Q
                    for i in range(N)]]
    for p in polynomials:
        require(ntt(p) == direct_ntt(p), "NTT disagrees with direct evaluation")
        require(inverse_ntt(ntt(p)) == p, "NTT inverse mismatch")
    pairs = list(zip(polynomials, reversed(polynomials)))
    pairs.extend(((polynomials[-1], polynomials[-2]), (polynomials[-1], polynomials[-1])))
    for left, right in pairs:
        require(inverse_ntt(multiply_ntts(ntt(left), ntt(right))) == schoolbook(left, right),
                "NTT multiplication disagrees with schoolbook ring product")
    for width in (1, 4, 9, 12):
        modulus = Q if width == 12 else 1 << width
        p = [(i * 19 + 7) % modulus for i in range(N)]
        require(byte_decode(byte_encode(p, width), width) == p, "packing roundtrip failed")
    for width in (1, 4, 9):
        domain = list(range(1 << width))
        require(compress(decompress(domain, width), width) == domain,
                "compression-center roundtrip failed")


def make_fixtures(level):
    self_check()
    k, eta1, eta2 = LEVELS[level]
    vector_bytes, ciphertext_bytes = 384 * k, 32 * (DU * k + DV)
    inputs = [
        ("ascending-full-message", bytes(range(32)), bytes(range(32, 64)),
         bytes(range(64, 96)), bytes(range(32))),
        ("all-zero", bytes(32), bytes(32), bytes(32), bytes(32)),
        ("all-one-message", bytes((255,)) * 32, bytes((85,)) * 32,
         bytes((170,)) * 32, bytes((255,)) * 32),
        ("second-half-only", bytes(reversed(range(32))), bytes((165,)) * 32,
         bytes((90,)) * 32, bytes(16) + bytes(range(240, 256))),
    ]
    cases = []
    for name, rho, sigma, coins, message in inputs:
        public, secret = generate(rho, sigma, level)
        ciphertext = encrypt(rho, public, message, coins, level)
        restored = decrypt(secret, ciphertext, level)
        require(restored == message, f"PKE roundtrip failed for {name}")
        require(len(public) == len(secret) == vector_bytes and len(ciphertext) == ciphertext_bytes,
                "PKE encoded length mismatch")
        # Completeness is distinct from authenticity: arbitrary ciphertexts
        # still decode. The OT protocol does not promise ciphertext rejection.
        for arbitrary in (bytes(ciphertext_bytes), bytes((255,)) * ciphertext_bytes):
            require(len(decrypt(secret, arbitrary, level)) == 32, "decryption not total")
        cases.append({"id": name, "rho": rho.hex(), "sigma": sigma.hex(),
                      "coins": coins.hex(), "message": message.hex(),
                      "public_vector": public.hex(), "secret_vector": secret.hex(),
                      "ciphertext": ciphertext.hex(), "decrypted": restored.hex()})
    return {
        "schema": "aesop-ot4-kpke-fixture-v2",
        "source": {"title": "NIST FIPS 203", "published": "2024-08-13",
                   "url": "https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf",
                   "algorithms": [5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]},
        "parameters": {"n": N, "q": Q, "k": k, "eta1": eta1, "eta2": eta2,
                       "du": DU, "dv": DV, "ntt_root": ROOT_OF_UNITY},
        "adaptations": ["KeyGen starts with supplied rho32 and sigma32, replacing Algorithm 13 line 1",
                        f"du=9 replaces ML-KEM-{level} du={FIPS_COMPRESSION[level][0]}; "
                        f"dv=3 replaces dv={FIPS_COMPRESSION[level][1]}",
                        "public_vector is canonical ByteEncode12(t_hat), excluding rho",
                        "secret_vector is canonical ByteEncode12(s_hat)",
                        "message, seeds, vectors and ciphertext are complete hexadecimal byte strings"],
        "scope": "Public test fixtures generated independently in Python; not official NIST vectors, ML-KEM, an OT transcript, or evidence of security/rare decryption-failure rate",
        "generator": "test/aesop_ot/ot4_kpke_reference.py",
        "generator_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "self_checks": ["NTT against direct evaluation", "inverse NTT",
                        "NTT multiplication against schoolbook negacyclic multiplication",
                        "packing and compression centers", "all 256 plaintext bits",
                        "decryption completeness for all-zero and all-one ciphertexts"],
        "cases": cases,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="regenerate the checked-in fixture JSON")
    parser.add_argument("--level", type=int, choices=sorted(LEVELS), action="append",
                        help="an ML-KEM level (repeatable; default: all)")
    args = parser.parse_args()
    for level in args.level or sorted(LEVELS):
        expected, path = make_fixtures(level), fixture_path(level)
        if args.write:
            path.write_text(json.dumps(expected, indent=2) + "\n", encoding="utf-8")
            print(f"wrote {len(expected['cases'])} public K-PKE fixtures to {path}")
        else:
            actual = json.loads(path.read_text(encoding="utf-8"))
            require(actual == expected, f"checked-in K-PKE fixtures differ from the independent reference: {path.name}")
            print(f"K-PKE reference, ML-KEM-{level}: {len(expected['cases'])} complete fixtures, "
                  "direct NTT and schoolbook checks passed")


if __name__ == "__main__":
    main()
