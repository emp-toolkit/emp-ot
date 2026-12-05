// The K-PKE under AESOPOT4 (emp-ot/base_ot/aesop_ot/aesop_ot4_pke.h), run by the
// vendored mlkem-native in each ML-KEM level's compilation unit
// (emp-ot/base_ot/mlkem/aesop_ot_kpke.h).
//
// Fixtures, at 512, 768 and 1024. Whole public and secret vectors and
// ciphertexts against test/aesop_ot/ot4_kpke_reference.py, an integer K-PKE
// written from FIPS 203 with no C++ code (test/aesop_ot/aesop_ot_fixtures.h
// holds its cases). Decryption is total: every ciphertext-length string
// decrypts.
//
// The ciphertext codec. Compress_d and ByteEncode_d with their inverses, for u
// (d = 9) and v (d = 3), against independent oracles: a nearest-center search
// for compression, rational rounding for decompression, and a bit-by-bit
// stream for the packing; the ciphertext layout at each level's K.
//
// The key matrix's sampler, which parses a fixed number of SHAKE128 bytes per
// entry: against FIPS 203 Algorithm 7 written plainly, on random streams and on
// streams with exactly 256, 255 and no candidates below q.
//
// Single-process (no IO / no `run`).
#include "emp-ot/emp-ot.h"
#include "emp-ot/base_ot/mlkem/mlkem.h"
#include "test/aesop_ot/aesop_ot_fixtures.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <limits>
#include <random>
#include <string>
#include <vector>

using namespace emp;

namespace {

template <std::size_t N>
std::array<std::uint8_t, N> bytes(const char* hex) {
  expecting(std::strlen(hex) == 2 * N, "test_aesop_ot_kpke: fixture length");
  auto digit = [](char c) -> unsigned {
    if (c >= '0' && c <= '9') return c - '0';
    expecting(c >= 'a' && c <= 'f', "test_aesop_ot_kpke: fixture hex");
    return c - 'a' + 10;
  };
  std::array<std::uint8_t, N> result;
  for (std::size_t i = 0; i < N; ++i)
    result[i] = static_cast<std::uint8_t>((digit(hex[2 * i]) << 4) | digit(hex[2 * i + 1]));
  return result;
}

template <int Level>
void fixtures() {
  using Pke = aesop_ot4_pke::Kpke<Level>;
  constexpr std::size_t kVector = sizeof(typename Pke::Vector), kCiphertext = sizeof(typename Pke::Ciphertext);
  expecting(std::string(aesop_ot_fixtures::kKpkeSchema) == "aesop-ot4-kpke-fixture-v2",
            "unknown K-PKE fixture schema");
  for (const auto& c : aesop_ot_fixtures::ForLevel<Level>::kpke) {
    const auto rho = bytes<32>(c.rho), sigma = bytes<32>(c.sigma);
    const auto coins = bytes<32>(c.coins), message = bytes<32>(c.message);
    const auto expected_pk = bytes<kVector>(c.public_vector), expected_sk = bytes<kVector>(c.secret_vector);
    const auto expected_ct = bytes<kCiphertext>(c.ciphertext);
    typename Pke::KeyPair pair;
    Pke::generate(pair, rho, sigma);
    expecting(pair.public_vector == expected_pk && pair.secret_vector == expected_sk,
              "K-PKE KeyGen reference mismatch");
    expecting(Pke::encrypt(rho, expected_pk, message, coins) == expected_ct, "K-PKE Encrypt reference mismatch");
    typename Pke::Message decrypted;
    Pke::decrypt(decrypted, expected_sk, expected_ct);
    expecting(decrypted == bytes<32>(c.decrypted), "K-PKE Decrypt reference mismatch");
    expecting(Pke::canonical(expected_pk) && Pke::canonical(expected_sk), "K-PKE vectors are canonical");
    // The ciphertext space is all strings of its length; there is no KEM reject.
    typename Pke::Ciphertext arbitrary{};
    Pke::decrypt(decrypted, expected_sk, arbitrary);
    arbitrary.fill(255);
    Pke::decrypt(decrypted, expected_sk, arbitrary);
  }
  std::cout << "K-PKE ML-KEM-" << Level << " du9/dv3: complete public/secret vectors (" << kVector
            << " B) and ciphertexts (" << kCiphertext << " B) match "
            << std::size(aesop_ot_fixtures::ForLevel<Level>::kpke) << " independent Python integer fixtures\n";
}

// ---- The ciphertext codec ----------------------------------------------------

constexpr int q = 3329;
constexpr std::size_t n = 256, guard_size = 8;
using Polynomial = std::array<std::int16_t, n>;
using Encoded = std::array<std::uint16_t, n>;
using Wire = std::vector<std::uint8_t>;

struct Width {
  unsigned d;
  unsigned codes() const { return 1U << d; }
  std::size_t bytes() const { return 32 * d; }
};

// Independent compression oracle: search all 2^d + 1 unwrapped quantization
// centers and select the closest to 2^d x. q is odd, so there are no ties.
// This does not reuse the implementation's add/multiply/shift formula.
std::vector<std::uint16_t> compression_reference(Width w) {
  std::vector<std::uint16_t> result(q);
  for (int x = 0; x < q; ++x) {
    long best_distance = std::numeric_limits<long>::max();
    long best_center = -1;
    for (long center = 0; center <= long(w.codes()); ++center) {
      const long delta = long(w.codes()) * x - long(q) * center;
      const long distance = delta < 0 ? -delta : delta;
      expecting(distance != best_distance, "unexpected tie in independent compression oracle");
      if (distance < best_distance) {
        best_distance = distance;
        best_center = center;
      }
    }
    result[x] = static_cast<std::uint16_t>(best_center % long(w.codes()));
  }
  return result;
}

// Rational nearest-integer rounding with ties upward, by quotient and remainder.
std::int16_t decompression_reference(std::uint16_t word, Width w) {
  const unsigned numerator = q * static_cast<unsigned>(word % w.codes());
  return static_cast<std::int16_t>(numerator / w.codes() + (numerator % w.codes() >= w.codes() / 2));
}

// Generic single-bit stream reference, deliberately independent of the
// implementation's accumulator and shifts.
Wire encode_reference(const Encoded& words, Width w) {
  Wire output(w.bytes(), 0);
  std::size_t position = 0;
  for (auto word : words) {
    expecting(word < w.codes(), "invalid independent encoding input");
    for (unsigned bit = 0; bit < w.d; ++bit, ++position) {
      if ((word & 1U) != 0)
        output[position / 8] |= static_cast<std::uint8_t>(1U << (position % 8));
      word /= 2;
    }
  }
  expecting(position == w.bytes() * 8, "independent encoder length mismatch");
  return output;
}

Encoded decode_reference(const Wire& bytes, Width w) {
  Encoded result{};
  std::size_t position = 0;
  for (auto& word : result) {
    unsigned weight = 1;
    for (unsigned bit = 0; bit < w.d; ++bit, ++position, weight *= 2)
      if ((bytes[position / 8] & (1U << (position % 8))) != 0)
        word = static_cast<std::uint16_t>(word + weight);
  }
  expecting(position == w.bytes() * 8, "independent decoder length mismatch");
  return result;
}

void verify_scalars(const std::vector<std::uint16_t>& reference, Width w) {
  // |x - Decompress(Compress(x))| <= q / 2^(d+1) + 1/2, modulo q.
  const int bound = (q + int(w.codes())) / int(2 * w.codes());
  for (int x = 0; x < q; ++x) {
    const auto positive = static_cast<std::int16_t>(x);
    const auto negative = static_cast<std::int16_t>(x - q);
    expecting(emp_mlkem_aesop_ot_compress_coefficient(positive, w.d) == reference[x],
              "positive coefficient compression differs from nearest-center oracle");
    expecting(emp_mlkem_aesop_ot_compress_coefficient(negative, w.d) == reference[x],
              "negative coefficient normalization differs from positive representative");
    const int restored = emp_mlkem_aesop_ot_decompress_coefficient(reference[x], w.d);
    int distance = restored - x;
    if (distance < 0) distance = -distance;
    distance = std::min(distance, q - distance);
    expecting(distance <= bound, "coefficient error exceeds q / 2^(d+1) + 1/2");
  }
  // Every legal code and every set of high neighboring bits a decoder window
  // could carry: only the low d bits may matter.
  for (unsigned word = 0; word <= std::numeric_limits<std::uint16_t>::max(); ++word) {
    const auto encoded = static_cast<std::uint16_t>(word);
    expecting(emp_mlkem_aesop_ot_decompress_coefficient(encoded, w.d) == decompression_reference(encoded, w),
              "decompression has wrong rounding or includes neighboring bits");
  }
  for (unsigned word = 0; word < w.codes(); ++word) {
    const auto restored = decompression_reference(static_cast<std::uint16_t>(word), w);
    expecting(reference[restored] == word, "quantization center does not re-encode to the original code");
  }
}

void verify_regressions(const std::vector<std::uint16_t>& r9, const std::vector<std::uint16_t>& r3) {
  // Explicit points distinguish exact rounding from truncation, a wrong width,
  // or a reciprocal with the wrong rounding correction.
  expecting(r9[4] == 1 && r9[829] == 128 && r9[2500] == 384 && r9[3326] == 0 && r9[3328] == 0,
            "d = 9 compression boundary references changed");
  expecting(decompression_reference(256, Width{9}) == 1665, "d = 9 decompression midpoint must round upward");
  expecting(r3[208] == 0 && r3[209] == 1 && r3[3120] == 7 && r3[3121] == 0 && r3[3328] == 0,
            "d = 3 compression boundary references changed");
  expecting(decompression_reference(4, Width{3}) == 1665, "d = 3 decompression midpoint must round upward");
}

void verify_polynomial(const Polynomial& input, const Encoded& words, Width w) {
  const auto expected = encode_reference(words, w);
  expecting(decode_reference(expected, w) == words, "independent bitstream oracles disagree");

  std::vector<std::uint8_t> guarded_bytes(w.bytes() + 2 * guard_size, 0xa5);
  std::uint8_t* compressed = guarded_bytes.data() + guard_size;
  const auto original_input = input;
  emp_mlkem_aesop_ot_compress_poly(compressed, input.data(), w.d);
  expecting(input == original_input, "compression changed its input coefficients");
  expecting(std::equal(expected.begin(), expected.end(), compressed),
            "ByteEncode_d differs from independent bit-by-bit oracle");
  for (std::size_t i = 0; i < guard_size; ++i)
    expecting(guarded_bytes[i] == 0xa5 && guarded_bytes[guard_size + w.bytes() + i] == 0xa5,
              "compression wrote outside its polynomial");

  std::array<std::int16_t, n + 2 * guard_size> guarded_coefficients;
  guarded_coefficients.fill(0x5a5a);
  std::int16_t* restored = guarded_coefficients.data() + guard_size;
  // The independently encoded input is exactly 32 d bytes, so ASan detects a
  // read past its last byte rather than hiding it inside a guard.
  emp_mlkem_aesop_ot_decompress_poly(restored, expected.data(), w.d);
  for (std::size_t i = 0; i < n; ++i)
    expecting(restored[i] == decompression_reference(words[i], w),
              "ByteDecode_d differs from independent bit/rounding oracle");
  for (std::size_t i = 0; i < guard_size; ++i)
    expecting(guarded_coefficients[i] == 0x5a5a && guarded_coefficients[guard_size + n + i] == 0x5a5a,
              "decompression wrote outside the 256-coefficient polynomial");
}

void verify_words(const Encoded& words, Width w) {
  Polynomial input{};
  for (std::size_t i = 0; i < n; ++i) {
    const int value = decompression_reference(words[i], w);
    input[i] = static_cast<std::int16_t>(i % 2 == 0 ? value : value - q);
  }
  verify_polynomial(input, words, w);
}

void verify_packing(const std::vector<std::uint16_t>& reference, Width w) {
  // Every code at every coefficient position; alternating signed
  // representatives also exercise normalization in the loop.
  for (unsigned word = 0; word < w.codes(); ++word) {
    Encoded words;
    words.fill(static_cast<std::uint16_t>(word));
    verify_words(words, w);
  }
  // Isolated ones and isolated zeros exhaust every bit position of the wire,
  // catching shifted, overwritten and cross-coefficient bits.
  for (std::size_t bit = 0; bit < w.bytes() * 8; ++bit) {
    Wire one(w.bytes(), 0), zero(w.bytes(), 0xff);
    one[bit / 8] = static_cast<std::uint8_t>(1U << (bit % 8));
    zero[bit / 8] ^= static_cast<std::uint8_t>(1U << (bit % 8));
    verify_words(decode_reference(one, w), w);
    verify_words(decode_reference(zero, w), w);
  }
  // Dense unrelated neighbors, and every coefficient value across real calls.
  std::mt19937 random(0x70400904U ^ w.d);  // Test patterns only; no protocol randomness.
  for (unsigned trial = 0; trial < 64; ++trial) {
    Wire bytes(w.bytes());
    for (auto& byte : bytes) byte = static_cast<std::uint8_t>(random());
    verify_words(decode_reference(bytes, w), w);
  }
  for (int start = 0; start < q; start += static_cast<int>(n)) {
    Polynomial input{};
    Encoded words{};
    for (std::size_t i = 0; i < n; ++i) {
      const int value = (start + static_cast<int>(i)) % q;
      input[i] = static_cast<std::int16_t>(i % 2 == 0 ? value : value - q);
      words[i] = reference[value];
    }
    verify_polynomial(input, words, w);
  }
}

// A ciphertext's K + 1 polynomials side by side: u's K d = 9 polynomials, then
// v's d = 3 one. Writing a polynomial cannot alter its neighbors, and each
// decodes from its own offset.
template <int Level>
void verify_ciphertext_layout() {
  constexpr std::size_t K = aesop_ot4_pke::Kpke<Level>::rank;
  const Width w9{9}, w3{3};
  typename aesop_ot4_pke::Kpke<Level>::Ciphertext combined{};
  static_assert(sizeof(combined) == K * 288 + 96);
  std::array<Encoded, K + 1> words{};
  std::array<Polynomial, K + 1> inputs{};
  std::array<Width, K + 1> widths{};
  std::array<std::size_t, K + 1> offsets{};
  for (std::size_t p = 0; p <= K; ++p) {
    widths[p] = p < K ? w9 : w3;
    offsets[p] = 288 * p;
    for (std::size_t i = 0; i < n; ++i) {
      // u: i, 511 - i, then the same shifted by 37 per pair; v: (5 i + 3) mod 8.
      const std::size_t shifted = (i + 37 * (p / 2)) % 512;
      words[p][i] = p < K ? static_cast<std::uint16_t>(p % 2 ? 511 - shifted : shifted)
                          : static_cast<std::uint16_t>((i * 5 + 3) % 8);
      const int value = decompression_reference(words[p][i], widths[p]);
      inputs[p][i] = static_cast<std::int16_t>(p % 2 ? value - q : value);
    }
    emp_mlkem_aesop_ot_compress_poly(combined.data() + offsets[p], inputs[p].data(), widths[p].d);
  }
  for (std::size_t p = 0; p <= K; ++p) {
    const auto wire = encode_reference(words[p], widths[p]);
    expecting(std::equal(wire.begin(), wire.end(), combined.begin() + offsets[p]),
              "ciphertext polynomials overlap or use the wrong stride");
    Polynomial restored{};
    emp_mlkem_aesop_ot_decompress_poly(restored.data(), combined.data() + offsets[p], widths[p].d);
    for (std::size_t i = 0; i < n; ++i)
      expecting(restored[i] == decompression_reference(words[p][i], widths[p]),
                "ciphertext polynomial boundary failed");
  }
}

// ---- The key matrix's sampler ------------------------------------------------

// FIPS 203 Algorithm 7's parse, written plainly: the first 256 candidates below
// q, in order, or fewer if the bytes run out.
std::vector<std::int16_t> sample_reference(const Wire& bytes) {
  std::vector<std::int16_t> out;
  for (std::size_t pos = 0; pos + 3 <= bytes.size() && out.size() < n; pos += 3) {
    const unsigned d1 = bytes[pos] + 256 * (bytes[pos + 1] % 16);
    const unsigned d2 = bytes[pos + 1] / 16 + 16 * bytes[pos + 2];
    if (d1 < unsigned(q)) out.push_back(static_cast<std::int16_t>(d1));
    if (d2 < unsigned(q) && out.size() < n) out.push_back(static_cast<std::int16_t>(d2));
  }
  return out;
}

// The bytes whose 12-bit candidates are `values`, two per 3 bytes.
Wire candidate_bytes(const std::vector<unsigned>& values) {
  expecting(values.size() % 2 == 0, "candidates come in pairs");
  Wire out;
  for (std::size_t i = 0; i < values.size(); i += 2) {
    const unsigned x = values[i], y = values[i + 1];
    out.push_back(static_cast<std::uint8_t>(x));
    out.push_back(static_cast<std::uint8_t>((x >> 8) | ((y & 15U) << 4)));
    out.push_back(static_cast<std::uint8_t>(y >> 4));
  }
  return out;
}

void sampler() {
  constexpr std::size_t kBytes = EMP_MLKEM_AESOP_OT_MATRIX_BYTES, kCandidates = 2 * kBytes / 3;
  static_assert(kBytes == 672 && kCandidates == 448);
  unsigned full_count = 0;
  auto check = [&](const Wire& bytes) {
    expecting(bytes.size() == kBytes, "sampler input length");
    Polynomial r;
    r.fill(-1);
    const int full = emp_mlkem_aesop_ot_sample_ntt(r.data(), bytes.data());
    const auto expected = sample_reference(bytes);
    expecting(full == (expected.size() == n), "the sampler's shortfall flag differs from Algorithm 7");
    if (full) expecting(std::equal(expected.begin(), expected.end(), r.begin()), "the sampler differs from Algorithm 7");
    full_count += full;
  };
  std::mt19937 random(0x53414d50U);  // Test patterns only; no protocol randomness.
  for (unsigned trial = 0; trial < 2000; ++trial) {
    Wire bytes(kBytes);
    for (auto& byte : bytes) byte = static_cast<std::uint8_t>(random());
    check(bytes);
  }
  expecting(full_count == 2000, "a random stream fell short");
  // Rejected candidates first (q and 4095), then accepted ones (0, q - 1 and in
  // between): exactly 256 accepted, the last in the final 3 bytes; 255; none.
  for (const std::size_t accepted : {std::size_t{256}, std::size_t{255}, std::size_t{0}}) {
    std::vector<unsigned> values(kCandidates);
    for (std::size_t i = 0; i < kCandidates; ++i) {
      const std::size_t k = i + accepted - kCandidates;  // index among the accepted
      values[i] = i + accepted < kCandidates ? (i % 2 ? 4095U : unsigned(q))
                                             : static_cast<unsigned>((k * 13) % unsigned(q));
    }
    if (accepted == 256) values[kCandidates - 1] = unsigned(q) - 1;
    check(candidate_bytes(values));
  }
  std::cout << "K-PKE key matrix sampler: " << kBytes << " bytes per entry; 2000 random streams, exactly 256, "
               "255 and no candidates below q match FIPS 203 Algorithm 7 and its shortfall\n";
}

void codec() {
  const auto r9 = compression_reference(Width{9});
  const auto r3 = compression_reference(Width{3});
  verify_regressions(r9, r3);
  verify_scalars(r9, Width{9});
  verify_packing(r9, Width{9});
  verify_scalars(r3, Width{3});
  verify_packing(r3, Width{3});
  verify_ciphertext_layout<512>();
  verify_ciphertext_layout<768>();
  verify_ciphertext_layout<1024>();
  std::cout << "K-PKE codec (d = 9, 3): 6658 signed representatives, 65536 decoder words, "
               "every code at every position, walking bits, dense/boundary/guard checks, "
               "ciphertext layout at K = 2, 3, 4 passed\n";
}
}  // namespace

int main() {
  fixtures<512>();
  fixtures<768>();
  fixtures<1024>();
  codec();
  sampler();
  return 0;
}
