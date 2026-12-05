// AESOPOT4, the two-message 1-out-of-4 OT over full 256-bit messages, at each
// of three ML-KEM levels; aesop_ot4.h has the protocol and wire format,
// aesop_ot4_detail.h the hashes.
// K-PKE follows FIPS 203 Algorithms 13--15 with supplied rho and d_u = 9, d_v = 3,
// on the vendored mlkem-native in the level's compilation unit (mlkem.h).
// https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf
#include "emp-ot/base_ot/aesop_ot/aesop_ot4.h"
#include "emp-ot/base_ot/aesop_ot/aesop_ot4_detail.h"
#include "emp-ot/base_ot/mlkem/mlkem.h"
#include "emp-tool/runtime/core/error.h"
#include "emp-tool/runtime/crypto/prg.h"
#include "emp-tool/runtime/crypto/rijndael256.h"

#include <openssl/crypto.h>
#include <algorithm>
#include <cstring>
#include <limits>
#include <string_view>
#include <type_traits>
#include <vector>

namespace emp {
namespace {
using aesop_ot4_detail::Anchor;
using aesop_ot4_detail::Key;
using aesop_ot4_pke::Message;
using aesop_ot4_pke::Seed;
template <int Level>
using Parts = aesop_ot4_detail::Parts<Level>;
constexpr std::uint32_t kQ = 3329;

// One level's K-PKE in mlkem-native (mlkem.h).
template <int Level>
struct KpkeOps;
#define EMP_AESOP_OT_KPKE_LEVEL(N)                                              \
  template <>                                                                   \
  struct KpkeOps<N> {                                                           \
    static constexpr std::size_t kVectorBytes = EMP_MLKEM##N##_POLYVECBYTES;    \
    static constexpr std::size_t kCtBytes = EMP_MLKEM##N##_AESOP_OT_CTBYTES;    \
    static constexpr auto keygen = &emp_mlkem##N##_aesop_ot_keygen;             \
    static constexpr auto encrypt = &emp_mlkem##N##_aesop_ot_encrypt;           \
    static constexpr auto decrypt = &emp_mlkem##N##_aesop_ot_decrypt;           \
    static constexpr auto canonical = &emp_mlkem##N##_aesop_ot_canonical;       \
  };                                                                            \
  static_assert(sizeof(aesop_ot4_pke::Kpke<N>::Vector) == KpkeOps<N>::kVectorBytes && \
                sizeof(aesop_ot4_pke::Kpke<N>::Ciphertext) == KpkeOps<N>::kCtBytes &&  \
                sizeof(aesop_ot4_pke::Kpke<N>::Ciphertext) == AESOPOT4_T<N>::ciphertext_bytes && \
                std::tuple_size_v<Parts<N>::Coeffs> == 256 * AESOPOT4_T<N>::rank);
EMP_AESOP_OT_KPKE_LEVEL(512)
EMP_AESOP_OT_KPKE_LEVEL(768)
EMP_AESOP_OT_KPKE_LEVEL(1024)
#undef EMP_AESOP_OT_KPKE_LEVEL
static_assert(sizeof(Message) == EMP_MLKEM_MSGBYTES && sizeof(Seed) == EMP_MLKEM_SYMBYTES);

// ByteEncode12 of an element of R_q^K in the NTT domain (aesop_ot4_pke.h), and back.
template <int Level>
bool decode_canonical(typename Parts<Level>::Coeffs& out, const typename Parts<Level>::Vector& bytes) {
  if (!KpkeOps<Level>::canonical(bytes.data())) return false;
  for (std::size_t i = 0; i < out.size() / 2; ++i) {
    const auto* p = bytes.data() + 3 * i;
    out[2 * i] = static_cast<std::uint16_t>(p[0] | ((p[1] & 15U) << 8));
    out[2 * i + 1] = static_cast<std::uint16_t>((p[1] >> 4) | (unsigned(p[2]) << 4));
  }
  return true;
}

template <int Level>
typename Parts<Level>::Vector encode(const typename Parts<Level>::Coeffs& value) {
  typename Parts<Level>::Vector result;
  for (std::size_t i = 0; i < value.size() / 2; ++i) {
    const unsigned a = value[2 * i], b = value[2 * i + 1];
    result[3 * i] = static_cast<std::uint8_t>(a);
    result[3 * i + 1] = static_cast<std::uint8_t>((a >> 8) | (b << 4));
    result[3 * i + 2] = static_cast<std::uint8_t>(b >> 4);
  }
  return result;
}

// (a + b) mod q and (a - b) mod q for a, b in [0, q), without a branch: the
// receiver's offset depends on its choice.
std::uint16_t reduce_once(std::uint32_t x) {  // x in [0, 2q)
  const std::uint32_t y = x - kQ;
  return static_cast<std::uint16_t>(y + ((0U - (y >> 31)) & kQ));
}
template <std::size_t N>
std::array<std::uint16_t, N> add(const std::array<std::uint16_t, N>& a, const std::array<std::uint16_t, N>& b) {
  std::array<std::uint16_t, N> r;
  for (std::size_t i = 0; i < r.size(); ++i) r[i] = reduce_once(std::uint32_t(a[i]) + b[i]);
  return r;
}
template <std::size_t N>
std::array<std::uint16_t, N> sub(const std::array<std::uint16_t, N>& a, const std::array<std::uint16_t, N>& b) {
  std::array<std::uint16_t, N> r;
  for (std::size_t i = 0; i < r.size(); ++i) r[i] = reduce_once(std::uint32_t(a[i]) + kQ - b[i]);
  return r;
}

// The four instances of the group of n that starts at g. A short last group repeats
// its last instance; the repeated lanes' results are dropped.
std::array<std::size_t, 4> group(std::size_t g, std::size_t n) {
  return {g, std::min(g + 1, n - 1), std::min(g + 2, n - 1), std::min(g + 3, n - 1)};
}

void put_u16(std::vector<std::uint8_t>& out, std::uint16_t n) {
  out.push_back(static_cast<std::uint8_t>(n));
  out.push_back(static_cast<std::uint8_t>(n >> 8));
}
void put_u64(std::vector<std::uint8_t>& out, std::uint64_t n) {
  for (unsigned shift = 0; shift < 64; shift += 8) out.push_back(static_cast<std::uint8_t>(n >> shift));
}
void put_string(std::vector<std::uint8_t>& out, std::string_view s) {
  expecting(s.size() <= std::numeric_limits<std::uint16_t>::max(), "AESOPOT4: hash label too long");
  put_u16(out, static_cast<std::uint16_t>(s.size()));
  out.insert(out.end(), s.begin(), s.end());
}
// str(label) || D || u64(i) || u8(a); the caller appends the argument.
template <int Level>
std::vector<std::uint8_t> hash_prefix(std::string_view label, const typename Parts<Level>::Tag& d,
                                      std::uint64_t i, unsigned a, std::size_t argument) {
  expecting(d.m > 0 && i >= 1 && i <= d.m && a < 4, "AESOPOT4: hash index outside the batch");
  const std::string_view profile = AESOPOT4_T<Level>::profile;
  std::vector<std::uint8_t> input;
  input.reserve(2 + label.size() + 2 + profile.size() + 16 + 8 + 8 + 1 + argument);
  put_string(input, label);
  put_string(input, profile);
  input.insert(input.end(), d.sid.begin(), d.sid.end());
  put_u64(input, d.m);
  put_u64(input, i);
  input.push_back(static_cast<std::uint8_t>(a));
  return input;
}

// One call's randomness, as BMM draws its coins: a PRG with a fresh 128-bit seed.
// Its key schedule is wiped on return, with the values it produced.
static_assert(std::is_trivially_destructible_v<PRG>);
struct CallPrg {
  PRG prg;
  ~CallPrg() { OPENSSL_cleanse(&prg, sizeof(prg)); }
  // Fills `values`, an array of bytes or a vector of byte arrays, in one draw.
  template <class T>
  void fill(T& values) {
    prg.random_data_unaligned(values.data(), static_cast<std::int64_t>(values.size() * sizeof(values[0])));
  }
};

template <class T>
void cleanse(T& value) { OPENSSL_cleanse(value.data(), value.size() * sizeof(value[0])); }

template <class Vector>
struct SecretVectors {
  explicit SecretVectors(std::size_t count) : values(count) {}
  ~SecretVectors() { OPENSSL_cleanse(values.data(), values.size() * sizeof(Vector)); }
  std::vector<Vector> values;
};

// E and its inverse on emp-tool's Rijndael-256/256: both directions run on the AES
// round instructions with fixed byte permutations, the key schedules included, so
// they take constant time. emp-tool's blocks and keys are two consecutive `block`s
// holding the bytes in our order. One block per call; the round keys are wiped on
// return.
static_assert(sizeof(Key) == 2 * sizeof(block) && sizeof(Anchor) == 2 * sizeof(block));

template <class Schedule>
struct WipedSchedule {
  Schedule keys;
  ~WipedSchedule() { OPENSSL_cleanse(&keys, sizeof(keys)); }
};

Anchor cipher_encrypt(const Key& key, const Anchor& plaintext) {
  block k[2], x[2];
  std::memcpy(k, key.data(), sizeof(k));
  std::memcpy(x, plaintext.data(), sizeof(x));
  WipedSchedule<R256_KEY> s;
  R256_set_encrypt_key(k, &s.keys);
  OPENSSL_cleanse(k, sizeof(k));
  R256_ecb_encrypt_blks<1>(x, &s.keys);
  Anchor out;
  std::memcpy(out.data(), x, sizeof(x));
  return out;
}

Anchor cipher_decrypt(const Key& key, const Anchor& ciphertext) {
  block k[2], x[2];
  std::memcpy(k, key.data(), sizeof(k));
  std::memcpy(x, ciphertext.data(), sizeof(x));
  WipedSchedule<R256_DEC_KEY> s;
  R256_set_decrypt_key(k, &s.keys);
  OPENSSL_cleanse(k, sizeof(k));
  R256_ecb_decrypt_blks<1>(x, &s.keys);
  Anchor out;
  std::memcpy(out.data(), x, sizeof(x));
  OPENSSL_cleanse(x, sizeof(x));
  return out;
}

// Keeps a value opaque to the optimizer, so that a mask stays a mask.
template <class T>
T opaque(T x) {
#if defined(__GNUC__) || defined(__clang__)
  __asm__ volatile("" : "+r"(x));
#endif
  return x;
}
}  // namespace

namespace aesop_ot4_pke {
template <int Level>
bool Kpke<Level>::canonical(const Vector& encoded) {
  return KpkeOps<Level>::canonical(encoded.data()) != 0;
}

template <int Level>
void Kpke<Level>::generate(KeyPair& out, const Seed& rho, const Seed& noise) {
  expecting(KpkeOps<Level>::keygen(out.public_vector.data(), out.secret_vector.data(), rho.data(),
                                   noise.data()) == 0,
            "AESOPOT4 PKE: a matrix entry's stream held too few coefficients");
}

template <int Level>
typename Kpke<Level>::Ciphertext Kpke<Level>::encrypt(const Seed& rho, const Vector& public_vector,
                                                      const Message& message, const Seed& coins) {
  Ciphertext result;
  expecting(KpkeOps<Level>::encrypt(result.data(), rho.data(), public_vector.data(), message.data(),
                                    coins.data()) == 0,
            "AESOPOT4 PKE: noncanonical public vector");
  return result;
}

template <int Level>
void Kpke<Level>::decrypt(Message& out, const Vector& secret_vector, const Ciphertext& ciphertext) {
  expecting(KpkeOps<Level>::decrypt(out.data(), ciphertext.data(), secret_vector.data()) == 0,
            "AESOPOT4 PKE: noncanonical secret vector");
}

template struct Kpke<512>;
template struct Kpke<768>;
template struct Kpke<1024>;
}  // namespace aesop_ot4_pke

namespace aesop_ot4_detail {
// The offset goes out in the request: its codec handles nothing secret.
template <int Level>
typename Parts<Level>::Offset Parts<Level>::encode_offset(const Coeffs& r) {
  for (const auto x : r) expecting(x < kQ, "AESOPOT4: offset of a noncanonical vector");
  return encode<Level>(r);
}

template <int Level>
bool Parts<Level>::decode_offset(Coeffs& r, const Offset& encoded) {
  return decode_canonical<Level>(r, encoded);
}

template <int Level>
std::vector<std::uint8_t> Parts<Level>::j_input(const Tag& d, std::uint64_t i, unsigned a, const Offset& r) {
  auto input = hash_prefix<Level>("aesop:ot4:J", d, i, a, r.size());
  input.insert(input.end(), r.begin(), r.end());
  return input;
}

template <int Level>
std::vector<std::uint8_t> Parts<Level>::hhat_input(const Tag& d, std::uint64_t i, unsigned a, const Anchor& c) {
  auto input = hash_prefix<Level>("aesop:ot4:Hhat", d, i, a, c.size());
  input.insert(input.end(), c.begin(), c.end());
  return input;
}

template <int Level>
Key Parts<Level>::J(const Tag& d, std::uint64_t i, unsigned a, const Offset& r) {
  auto input = j_input(d, i, a, r);
  Key key;
  emp_mlkem_sha3_256(key.data(), input.data(), input.size());
  cleanse(input);
  return key;
}

template <int Level>
bool Parts<Level>::parse_hhat(Shift& out, std::span<const std::uint8_t, hhat_bytes> stream) {
  std::memcpy(out.rho.data(), stream.data(), out.rho.size());
  // Every candidate is stored at the next free slot, which moves past it only
  // if it is below q.
  std::array<std::uint16_t, 2 * ((hhat_bytes - sizeof(Seed)) / 3)> slot{};
  std::size_t count = 0;
  for (std::size_t pos = out.rho.size(); pos + 3 <= stream.size(); pos += 3) {
    const std::uint32_t x = stream[pos] | ((stream[pos + 1] & 15U) << 8);
    const std::uint32_t y = (stream[pos + 1] >> 4) | (std::uint32_t(stream[pos + 2]) << 4);
    slot[count] = static_cast<std::uint16_t>(x);
    count += opaque((x - kQ) >> 31);  // 1 exactly when x < q
    slot[count] = static_cast<std::uint16_t>(y);
    count += opaque((y - kQ) >> 31);
  }
  std::copy_n(slot.begin(), out.h.size(), out.h.begin());
  cleanse(slot);
  return count >= out.h.size();
}

template <int Level>
typename Parts<Level>::Shift Parts<Level>::Hhat(const Tag& d, std::uint64_t i, unsigned a, const Anchor& c) {
  auto input = hhat_input(d, i, a, c);
  std::array<std::uint8_t, hhat_bytes> stream;
  emp_mlkem_shake256(stream.data(), stream.size(), input.data(), input.size());
  Shift result;
  const bool full = parse_hhat(result, stream);
  cleanse(stream);
  cleanse(input);
  expecting(full, "AESOPOT4: Hhat's stream held too few residues");
  return result;
}

template <int Level>
std::array<Key, 4> Parts<Level>::J4(const Tag& d, const std::array<std::uint64_t, 4>& i,
                                    const std::array<unsigned, 4>& a, const std::array<const Offset*, 4>& r) {
  std::array<std::vector<std::uint8_t>, 4> input;
  for (unsigned l = 0; l < 4; ++l) input[l] = j_input(d, i[l], a[l], *r[l]);
  std::array<Key, 4> out;
  emp_mlkem_sha3_256x4(out[0].data(), out[1].data(), out[2].data(), out[3].data(), input[0].data(),
                       input[1].data(), input[2].data(), input[3].data(), input[0].size());
  for (auto& in : input) cleanse(in);
  return out;
}

template <int Level>
std::array<typename Parts<Level>::Shift, 4> Parts<Level>::Hhat4(const Tag& d, const std::array<std::uint64_t, 4>& i,
                                                                const std::array<unsigned, 4>& a,
                                                                const std::array<const Anchor*, 4>& c) {
  std::array<std::vector<std::uint8_t>, 4> input;
  for (unsigned l = 0; l < 4; ++l) input[l] = hhat_input(d, i[l], a[l], *c[l]);
  std::array<std::array<std::uint8_t, hhat_bytes>, 4> stream;
  emp_mlkem_shake256x4(stream[0].data(), stream[1].data(), stream[2].data(), stream[3].data(), hhat_bytes,
                       input[0].data(), input[1].data(), input[2].data(), input[3].data(), input[0].size());
  std::array<Shift, 4> out;
  bool full = true;
  for (unsigned l = 0; l < 4; ++l) {
    full &= parse_hhat(out[l], stream[l]);
    cleanse(input[l]);
    cleanse(stream[l]);
  }
  expecting(full, "AESOPOT4: Hhat's stream held too few residues");
  return out;
}

template <int Level>
void Parts<Level>::requests(const Tag& d, std::span<const std::uint8_t> b, std::span<const Anchor> c,
                            std::span<const Seed> noise, std::span<Request> out) {
  const std::size_t n = b.size();
  expecting(c.size() == n && noise.size() == n && out.size() == n, "AESOPOT4: request batch mismatch");
  for (std::size_t g = 0; g < n; g += 4) {
    const auto k = group(g, n);
    const std::array<std::uint64_t, 4> i{k[0] + 1, k[1] + 1, k[2] + 1, k[3] + 1};
    const std::array<unsigned, 4> choice{b[k[0]], b[k[1]], b[k[2]], b[k[3]]};
    auto shifts = Hhat4(d, i, choice, {&c[k[0]], &c[k[1]], &c[k[2]], &c[k[3]]});
    for (std::size_t l = 0; l < 4 && g + l < n; ++l) {
      typename Pke::KeyPair pair;
      Pke::generate(pair, shifts[l].rho, noise[g + l]);
      Coeffs t;
      expecting(decode_canonical<Level>(t, pair.public_vector), "AESOPOT4: generated noncanonical key");
      out[g + l].offset = encode_offset(sub(t, shifts[l].h));
      out[g + l].secret = pair.secret_vector;
      // t = r + h identifies the branch, as the secret vector does.
      cleanse(pair.public_vector);
      cleanse(pair.secret_vector);
      cleanse(t);
    }
    for (auto& shift : shifts) {
      cleanse(shift.rho);
      cleanse(shift.h);
    }
    auto keys = J4(d, i, choice, {&out[k[0]].offset, &out[k[1]].offset, &out[k[2]].offset, &out[k[3]].offset});
    for (std::size_t l = 0; l < 4 && g + l < n; ++l) out[g + l].z = cipher_encrypt(keys[l], c[g + l]);
    for (auto& key : keys) cleanse(key);
  }
}

template <int Level>
void Parts<Level>::replies(const Tag& d, std::span<const Coeffs> r, std::span<const Offset> offset,
                           std::span<const Anchor> z, std::span<const typename OT4::Table> tables,
                           std::span<const Seed> coins, std::span<Ciphertext> out) {
  const std::size_t n = r.size();
  expecting(offset.size() == n && z.size() == n && tables.size() == n && coins.size() == 4 * n &&
                out.size() == 4 * n,
            "AESOPOT4: reply batch mismatch");
  constexpr std::array<unsigned, 4> branches{0, 1, 2, 3};
  for (std::size_t k = 0; k < n; ++k) {
    const std::uint64_t i = k + 1;
    const std::array<std::uint64_t, 4> instance{i, i, i, i};
    const Offset* e = &offset[k];
    const auto keys = J4(d, instance, branches, {e, e, e, e});
    std::array<Anchor, 4> c;
    for (unsigned a = 0; a < 4; ++a) c[a] = cipher_decrypt(keys[a], z[k]);
    const auto shifts = Hhat4(d, instance, branches, {&c[0], &c[1], &c[2], &c[3]});
    for (unsigned a = 0; a < 4; ++a)
      out[4 * k + a] =
          Pke::encrypt(shifts[a].rho, encode<Level>(add(r[k], shifts[a].h)), tables[k][a], coins[4 * k + a]);
  }
}

template <int Level>
typename Parts<Level>::Ciphertext Parts<Level>::select(std::span<const Ciphertext, 4> ciphertexts, unsigned b) {
  Ciphertext out{};
  for (unsigned a = 0; a < 4; ++a) {
    const std::uint32_t differ = (((a ^ b) | (0U - (a ^ b))) >> 31) & 1U;  // 0 iff a == b
    const std::uint8_t mask = opaque(static_cast<std::uint8_t>(differ - 1U));
    for (std::size_t n = 0; n < out.size(); ++n) out[n] |= ciphertexts[a][n] & mask;
  }
  return out;
}

template struct Parts<512>;
template struct Parts<768>;
template struct Parts<1024>;
}  // namespace aesop_ot4_detail

template <int Level>
AESOPOT4_T<Level>::AESOPOT4_T(IOChannel* io, const SessionId& sid) : io_(io), sid_(sid) {
  expecting(io_ != nullptr, "AESOPOT4: null channel");
}

template <int Level>
void AESOPOT4_T<Level>::begin_(std::size_t count) {
  expecting(!used_, "AESOPOT4: instance already consumed");
  expecting(count > 0, "AESOPOT4: batch must be positive");
  expecting(count <= std::numeric_limits<std::size_t>::max() / reply_bytes &&
                count <= static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) / reply_bytes,
            "AESOPOT4: payload length overflow");
  used_ = true;  // Even a failed transcript cannot be retried on this object.
}

template <int Level>
void AESOPOT4_T<Level>::recv(std::span<Message> outputs, std::span<const std::uint8_t> choices) {
  using P = Parts<Level>;
  expecting(outputs.size() == choices.size(), "AESOPOT4: output/choice count mismatch");
  for (auto choice : choices) expecting(choice < 4, "AESOPOT4: choice outside [0,3]");
  const auto count = outputs.size();
  begin_(count);
  const typename P::Tag d{sid_, count};
  SecretVectors<typename P::Vector> secrets(count);
  std::vector<std::uint8_t> request(count * request_bytes);
  {
    std::vector<Anchor> c(count);
    std::vector<Seed> noise(count);
    CallPrg prg;
    prg.fill(c);
    prg.fill(noise);
    std::vector<typename P::Request> entries(count);
    P::requests(d, choices, c, noise, entries);
    for (std::size_t k = 0; k < count; ++k) {
      std::memcpy(request.data() + k * request_bytes, entries[k].offset.data(), offset_bytes);
      std::memcpy(request.data() + k * request_bytes + offset_bytes, entries[k].z.data(), anchor_bytes);
      secrets.values[k] = entries[k].secret;
      cleanse(entries[k].secret);
    }
    cleanse(c);
    cleanse(noise);
  }
  io_->send_data(request.data(), static_cast<std::int64_t>(request.size()));  // request
  io_->flush();
  std::vector<typename P::Ciphertext> reply(4 * count);
  io_->recv_data(reply.data(), static_cast<std::int64_t>(count * reply_bytes));  // reply, whole
  // Every ciphertext-length string is a ciphertext, so the whole reply is now
  // valid. Stage all outputs until every instance has decrypted.
  std::vector<Message> decoded(count);
  for (std::size_t k = 0; k < count; ++k) {
    auto selected = P::select(std::span<const typename P::Ciphertext, 4>(reply.data() + 4 * k, 4), choices[k]);
    P::Pke::decrypt(decoded[k], secrets.values[k], selected);
    cleanse(selected);
  }
  std::copy(decoded.begin(), decoded.end(), outputs.begin());
  OPENSSL_cleanse(decoded.data(), decoded.size() * sizeof(Message));
}

template <int Level>
void AESOPOT4_T<Level>::send(std::span<const Table> tables) {
  using P = Parts<Level>;
  const auto count = tables.size();
  begin_(count);
  const typename P::Tag d{sid_, count};
  std::vector<std::uint8_t> request(count * request_bytes);
  io_->recv_data(request.data(), static_cast<std::int64_t>(request.size()));  // request, whole
  // Every offset, before any per-branch work: one 12-bit field of 3329 or more
  // anywhere fails the batch.
  std::vector<typename P::Coeffs> offsets(count);
  std::vector<typename P::Offset> encoded(count);
  std::vector<Anchor> z(count);
  for (std::size_t k = 0; k < count; ++k) {
    std::memcpy(encoded[k].data(), request.data() + k * request_bytes, offset_bytes);
    expecting(P::decode_offset(offsets[k], encoded[k]), "AESOPOT4: request offset out of range");
    std::memcpy(z[k].data(), request.data() + k * request_bytes + offset_bytes, anchor_bytes);
  }
  std::vector<Seed> coins(4 * count);
  CallPrg{}.fill(coins);
  std::vector<typename P::Ciphertext> reply(4 * count);
  P::replies(d, offsets, encoded, z, tables, coins, reply);
  cleanse(coins);
  io_->send_data(reply.data(), static_cast<std::int64_t>(count * reply_bytes));  // reply
  io_->flush();
}

template class AESOPOT4_T<512>;
template class AESOPOT4_T<768>;
template class AESOPOT4_T<1024>;
}  // namespace emp
