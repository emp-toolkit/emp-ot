#ifndef EMP_OT_AESOP_OT4_DETAIL_H__
#define EMP_OT_AESOP_OT4_DETAIL_H__

// AESOPOT4's parts (aesop_ot4.h), exposed for its tests: the offset encoding, the
// two hashes with their exact input bytes, and each party's computation given its
// randomness, at each level (Parts<Level>).
//
// Hash inputs. Integers are little-endian. A variable-length string s is written as
// str(s) = u16(byte length of s) || s.
//   D            = str(AESOPOT4_T<Level>::profile) || SID (16 bytes) || u64(m)
//   J(i, a, r)   = SHA3-256(str("aesop:ot4:J")    || D || u64(i) || u8(a) || ByteEncode12(r))
//   Hhat_a(i, c) = SHAKE256(str("aesop:ot4:Hhat") || D || u64(i) || u8(a) || c)
// where i = 1..m is the instance (the C++ arrays count from 0), a = 0..3 the branch,
// ByteEncode12(r) the 384 K-byte encoding below and c a 32-byte anchor. The labels
// are the same at every level; D, through the profile, separates the levels. The
// stream of Hhat gives rho, its first 32 bytes, then h: 256 K residues mod 3329 in
// K-PKE public-vector order, parsed from the rest of the same stream as FIPS 203's
// SampleNTT parses its stream (each 3 bytes give two 12-bit candidates, each kept if
// below 3329). Both hashes run on mlkem-native's Keccak (emp-ot's mlkem.h), four
// queries at a time where the parties have four: the sender's four branches of an
// instance, and the receiver's instances in groups of four.
//
// ByteEncode12(r) is FIPS 203's ByteEncode_12 of the 256 K coefficients of r in
// K-PKE public-vector order (polynomial 0's 256 coefficients, then polynomial 1's,
// and so on): bits 12j..12j+11 of the 384 K-byte string, read little-endian, hold
// r[j]. A string with a 12-bit field of 3329 or more is not an offset; it is
// rejected, never reduced.
//
// E is Rijndael-256/256 (emp-tool's runtime/crypto/rijndael256.h) under the key
// J(i, a, r), in both directions. Byte 4c + r of a block or key is row r, column c of
// the state, as in the Rijndael specification.
#include "emp-ot/base_ot/aesop_ot/aesop_ot4.h"
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace emp::aesop_ot4_detail {
using aesop_ot4_pke::Message;
using aesop_ot4_pke::Seed;
using Anchor = std::array<std::uint8_t, 32>;  // a Rijndael-256 block
using Key = std::array<std::uint8_t, 32>;     // a Rijndael-256 key

template <int Level>
struct Parts {
  using OT4 = AESOPOT4_T<Level>;
  using Pke = aesop_ot4_pke::Kpke<Level>;
  using Seed = aesop_ot4_detail::Seed;
  using Message = aesop_ot4_detail::Message;
  using Anchor = aesop_ot4_detail::Anchor;
  using Key = aesop_ot4_detail::Key;
  using Vector = typename Pke::Vector;
  using Ciphertext = typename Pke::Ciphertext;
  using Coeffs = std::array<std::uint16_t, 256 * OT4::rank>;  // residues in [0, 3329), public-vector order
  using Offset = std::array<std::uint8_t, OT4::offset_bytes>;  // ByteEncode12 of an offset
  static_assert(sizeof(Offset) == sizeof(Vector));

  // The invocation tag D; its profile is always OT4::profile.
  struct Tag {
    typename OT4::SessionId sid;
    std::uint64_t m;
  };

  static Offset encode_offset(const Coeffs& r);                 // r must be canonical
  static bool decode_offset(Coeffs& r, const Offset& encoded);  // false, r unspecified, iff a field >= 3329

  static std::vector<std::uint8_t> j_input(const Tag& d, std::uint64_t i, unsigned a, const Offset& r);
  static std::vector<std::uint8_t> hhat_input(const Tag& d, std::uint64_t i, unsigned a, const Anchor& c);
  static Key J(const Tag& d, std::uint64_t i, unsigned a, const Offset& r);
  struct Shift {
    Seed rho;
    Coeffs h;
  };
  // Hhat reads exactly the first hhat_blocks = 4 K + 1 136-byte blocks of its
  // stream (9, 13, 17) and parses every candidate in them, accepting with masks
  // instead of branches: the receiver's choice selects Hhat's input, so its work
  // and branches must not depend on the stream. The blocks fall short of rho and
  // 256 K accepted residues with probability 2^-95.05, 2^-108.90 and 2^-125.87,
  // and Hhat then aborts. parse_hhat is that parse, exposed for its tests: false
  // if the bytes hold fewer than 256 K accepted candidates.
  static constexpr std::size_t hhat_blocks = 4 * OT4::rank + 1;
  static constexpr std::size_t hhat_bytes = 136 * hhat_blocks;
  [[nodiscard]] static bool parse_hhat(Shift& out, std::span<const std::uint8_t, hhat_bytes> stream);
  static Shift Hhat(const Tag& d, std::uint64_t i, unsigned a, const Anchor& c);

  // J and Hhat of four queries (i[l], a[l], argument l) under one tag, on the
  // 4-way Keccak: lane l of the result is J(d, i[l], a[l], *r[l]), resp.
  // Hhat(d, i[l], a[l], *c[l]).
  static std::array<Key, 4> J4(const Tag& d, const std::array<std::uint64_t, 4>& i,
                               const std::array<unsigned, 4>& a, const std::array<const Offset*, 4>& r);
  static std::array<Shift, 4> Hhat4(const Tag& d, const std::array<std::uint64_t, 4>& i,
                                    const std::array<unsigned, 4>& a, const std::array<const Anchor*, 4>& c);

  // The receiver's instances i = 1..n, n = b.size(), with choices b, anchors c
  // and key-generation noise seeds: each request entry ByteEncode12(r) || z, and
  // its secret vector.
  struct Request {
    Offset offset;
    Anchor z;
    Vector secret;
  };
  static void requests(const Tag& d, std::span<const std::uint8_t> b, std::span<const Anchor> c,
                       std::span<const Seed> noise, std::span<Request> out);

  // The sender's ciphertexts of T_i[a], at 4(i - 1) + a, for the request entries
  // (offset[i - 1], z[i - 1]) of instances i = 1..n, r[i - 1] the decoded
  // offsets, and the encryption coins in the same order as the ciphertexts.
  static void replies(const Tag& d, std::span<const Coeffs> r, std::span<const Offset> offset,
                      std::span<const Anchor> z, std::span<const typename OT4::Table> tables,
                      std::span<const Seed> coins, std::span<Ciphertext> out);

  // Ciphertext b of four, read with the same memory accesses for every b.
  static Ciphertext select(std::span<const Ciphertext, 4> ciphertexts, unsigned b);
};

// The three levels are compiled into libemp-ot (aesop_ot4.cpp).
extern template struct Parts<512>;
extern template struct Parts<768>;
extern template struct Parts<1024>;
}  // namespace emp::aesop_ot4_detail

#endif  // EMP_OT_AESOP_OT4_DETAIL_H__
