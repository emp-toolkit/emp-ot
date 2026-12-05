#ifndef EMP_OT_AESOP_OT4_PKE_H__
#define EMP_OT_AESOP_OT4_PKE_H__

#include <array>
#include <cstddef>
#include <cstdint>

// The deterministic K-PKE under AESOPOT4 (aesop_ot4.h): FIPS 203's K-PKE at
// ML-KEM-512's, -768's or -1024's ring, module rank K and noise, run by the
// vendored mlkem-native in that level's compilation unit. It is not an ML-KEM
// API: the matrix seed rho is supplied by the OT's random oracle, and the
// ciphertext compresses u to 9 and v to 3 bits per coefficient at every level.
// Vectors of R_q^K are ByteEncode12 of the NTT domain.
namespace emp::aesop_ot4_pke {
using Seed = std::array<std::uint8_t, 32>;
using Message = std::array<std::uint8_t, 32>;

template <int Level>
struct Kpke {
  static_assert(Level == 512 || Level == 768 || Level == 1024,
                "aesop_ot4_pke::Kpke: the ML-KEM parameter set is 512, 768 or 1024");
  static constexpr std::size_t rank = Level == 512 ? 2 : Level == 768 ? 3 : 4;  // K
  using Seed = aesop_ot4_pke::Seed;
  using Message = aesop_ot4_pke::Message;
  using Vector = std::array<std::uint8_t, 384 * rank>;
  using Ciphertext = std::array<std::uint8_t, 32 * (9 * rank + 3)>;
  struct KeyPair { Vector public_vector, secret_vector; };

  // KeyGen under the matrix seed rho and the noise seed, into `out`. Aborts if
  // a matrix entry's fixed read fell short (probability 2^-105.15 per entry).
  static void generate(KeyPair& out, const Seed& rho, const Seed& noise);
  // Encrypt; aborts unless public_vector is a canonical encoding.
  static Ciphertext encrypt(const Seed& rho, const Vector& public_vector,
                            const Message& message, const Seed& coins);
  // Decrypt into `out`; every ciphertext string decrypts. Aborts unless
  // secret_vector is a canonical encoding. Secrets are written in place, so no
  // copy of them is left behind.
  static void decrypt(Message& out, const Vector& secret_vector, const Ciphertext& ciphertext);
  // Whether every 12-bit field of `encoded` is below q = 3329.
  [[nodiscard]] static bool canonical(const Vector& encoded);
};

// The three levels are compiled into libemp-ot (aesop_ot4.cpp).
extern template struct Kpke<512>;
extern template struct Kpke<768>;
extern template struct Kpke<1024>;
}  // namespace emp::aesop_ot4_pke
#endif  // EMP_OT_AESOP_OT4_PKE_H__
