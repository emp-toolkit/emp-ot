#ifndef EMP_OT_AESOP_OT4_H__
#define EMP_OT_AESOP_OT4_H__

#include "emp-ot/base_ot/aesop_ot/aesop_ot4_pke.h"
#include <emp-tool/runtime/io/io_channel.h>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace emp {

/*
 * AESOPOT4: AESOP's two-message 1-out-of-4 base OT, in the K-PKE profile at
 * (d_u, d_v) = (9, 3) that sends each offset as its ByteEncode12 encoding. One
 * invocation per object, under an explicitly supplied SID that the caller never
 * reuses. The sender holds four 256-bit messages T_i[0..3] per instance; the
 * receiver gets the one its choice b_i selects. AESOPOT (aesop_ot.h) runs it
 * behind emp-ot's binary OT interface.
 *
 * The PKE is K-PKE with the matrix seed supplied (aesop_ot4_pke.h), at the ring,
 * module rank K and noise of one ML-KEM level: AESOPOT4_T<512> (= AESOPOT4,
 * K = 2), AESOPOT4_T<768> (= AESOPOT4_768, K = 3) and AESOPOT4_T<1024>
 * (= AESOPOT4_1024, K = 4), with (d_u, d_v) = (9, 3) at every level. Each level
 * has its own profile, which the hashes bind; J, Hhat and the cipher E are given
 * exactly in aesop_ot4_detail.h. For instance i:
 *   Recv (choice b): c ← {0,1}^256 ; (rho, h) := Hhat_b(i, c) ;
 *     (t, s) := KeyGen(rho; fresh noise) ; r := t − h ;
 *     z := E(J(i, b, r), c) ; send (r, z).
 *   Send: for a = 0..3 : c_a := E^-1(J(i, a, r), z) ; (rho_a, h_a) := Hhat_a(i, c_a) ;
 *     ct_a := Encrypt((r + h_a, rho_a), T_i[a]; fresh coins) ; send ct_0..ct_3.
 *   Recv: output Decrypt(s, ct_b).
 * For a = b the sender recovers c_b = c, so r + h_b = t and ct_b decrypts
 * under s.
 *
 * Wire, for m instances i = 1..m in order:
 *   request, receiver to sender, (384 K + 32) m bytes: per instance, the offset
 *     r_i = t_i - h_i as ByteEncode12 (384 K bytes), then z_i (32 bytes);
 *   reply, sender to receiver, 4 · 32 (9 K + 3) m bytes: per (i, a) in
 *     lexicographic order with a = 0..3, the K-PKE ciphertext of T_i[a]
 *     (32 (9 K + 3) bytes: compressed u, then v).
 *                     K   request / instance   ciphertext   reply / instance
 *   AESOPOT4          2    800 B = 768 + 32      672 B        2688 B
 *   AESOPOT4_768      3   1184 B = 1152 + 32     960 B        3840 B
 *   AESOPOT4_1024     4   1568 B = 1536 + 32    1248 B        4992 B
 * Each party reads a flight whole, at its fixed length, and checks all of it
 * before any per-branch hash, cipher, encryption or decryption: a 12-bit field
 * of 3329 or more in any offset, or a short flight, fails the whole batch.
 * Every 32-byte z and every ciphertext-length string is valid; after the checks
 * only a shortfall of Hhat's fixed read (aesop_ot4_detail.h), with negligible
 * probability, can still abort a call. The receiver
 * publishes no output before it has decrypted every instance. A failed check
 * aborts (expecting()).
 *
 * The receiver's choice selects the input of Hhat and the matrix seed of its
 * key, and the sender can recompute all four candidates. So the receiver's work
 * and branches do not depend on its choices: Hhat and the key matrix read
 * fixed lengths of their streams and parse them without branches on the values
 * (aesop_ot4_detail.h, mlkem/aesop_ot_kpke.h), the offset arithmetic is
 * branch-free and select reads all four ciphertexts. Choice-dependent values
 * are wiped after use.
 *
 * Decryption fails, per ciphertext, with probability 2^-59.71 (512), 2^-65.56
 * (768) and 2^-49.31 (1024): the CRYSTALS-Kyber failure estimator at these
 * parameters, test/aesop_ot/kpke_failure.py. A 64-instance bootstrap decrypts
 * 64 ciphertexts: 2^-53.7, 2^-59.6 and 2^-43.3.
 *
 * At 768 and 1024 the higher level adds margin to the lattice assumption, while
 * the overall security stays at the 128-bit level, as for BMM768 and BMM1024:
 * the symmetric parts and the delivered messages are the same at every level.
 *
 * Each call draws its anchors, key-generation noise and encryption coins from
 * one PRG with a 128-bit seed, as BMM does.
 */
template <int Level>
class AESOPOT4_T final {
  static_assert(Level == 512 || Level == 768 || Level == 1024,
                "AESOPOT4_T: the ML-KEM parameter set is 512, 768 or 1024");

 public:
  using Message = aesop_ot4_pke::Message;
  using Table = std::array<Message, 4>;
  using SessionId = std::array<std::uint8_t, 16>;
  // The profile v of the invocation tag D = (v, SID, m): this wire format, its
  // hashes and its cipher, at this level. A protocol that differs on the wire
  // gets a new profile.
  static constexpr const char* profile =
      Level == 512 ? "aesop:ot4:two-message:byteencode12-offset:kpke-du9-dv3:sha3-256:shake256:rijndael256:v2"
      : Level == 768
          ? "aesop:ot4:two-message:byteencode12-offset:kpke768-du9-dv3:sha3-256:shake256:rijndael256:v2"
          : "aesop:ot4:two-message:byteencode12-offset:kpke1024-du9-dv3:sha3-256:shake256:rijndael256:v2";
  static constexpr std::size_t rank = aesop_ot4_pke::Kpke<Level>::rank;  // K
  static constexpr std::size_t offset_bytes = 384 * rank, anchor_bytes = 32;
  static constexpr std::size_t ciphertext_bytes = 32 * (9 * rank + 3);
  static constexpr std::size_t request_bytes = offset_bytes + anchor_bytes;  // per instance
  static constexpr std::size_t reply_bytes = 4 * ciphertext_bytes;          // per instance

  AESOPOT4_T(IOChannel* io, const SessionId& sid);
  AESOPOT4_T(const AESOPOT4_T&) = delete;
  AESOPOT4_T& operator=(const AESOPOT4_T&) = delete;
  void send(std::span<const Table> tables);
  void recv(std::span<Message> outputs, std::span<const std::uint8_t> choices);

 private:
  void begin_(std::size_t count);
  IOChannel* io_;
  const SessionId sid_;
  bool used_ = false;
};

// The three levels are compiled into libemp-ot (aesop_ot4.cpp).
extern template class AESOPOT4_T<512>;
extern template class AESOPOT4_T<768>;
extern template class AESOPOT4_T<1024>;

using AESOPOT4 = AESOPOT4_T<512>;
using AESOPOT4_768 = AESOPOT4_T<768>;
using AESOPOT4_1024 = AESOPOT4_T<1024>;

static_assert(AESOPOT4::request_bytes == 800 && AESOPOT4::reply_bytes == 2688);
static_assert(AESOPOT4_768::request_bytes == 1184 && AESOPOT4_768::reply_bytes == 3840);
static_assert(AESOPOT4_1024::request_bytes == 1568 && AESOPOT4_1024::reply_bytes == 4992);

}  // namespace emp

#endif  // EMP_OT_AESOP_OT4_H__
