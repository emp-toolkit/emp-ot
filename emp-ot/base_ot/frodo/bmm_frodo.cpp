#include "emp-ot/base_ot/bmm_frodo.h"
#include "emp-ot/base_ot/frodo/frodo.h"

// The PKE underlying this BMM OT is FrodoPKE, the IND-CPA core of FrodoKEM,
// at the chosen parameter set, run by the vendored FrodoKEM code (frodo.h):
//   Gen : pk = (seed_A, B = A·S + E), sk = S   (S, E from FrodoKEM's error
//                                              distribution; A from seed_A)
//   Enc : C1 = S'·A + E', C2 = S'·B + E'' + Encode(m)
//   Dec : m = Decode(C2 − C1·S)
// Public keys, r and the Ĥ outputs are elements of G = {0,1}^128 × Z_q^{n×8}.
// A 128-bit OT message occupies the first 16 bytes of the plaintext; the
// remaining bytes, if any, are zero. There is no KEM–DEM wrapper.

#include <openssl/crypto.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string_view>
#include <vector>

namespace emp {

namespace {

// One FrodoKEM level's FrodoPKE sizes and operations (frodo.h), and the
// domains of the level's random oracles.
template <int Level> struct Frodo;
#define EMP_BMM_FRODO_LEVEL(N)                                                   \
    template <> struct Frodo<N> {                                                \
        static constexpr int kPkBytes         = EMP_FRODO##N##_PKBYTES;          \
        static constexpr int kSkBytes         = EMP_FRODO##N##_SKBYTES;          \
        static constexpr int kCtBytes         = EMP_FRODO##N##_CTBYTES;          \
        static constexpr int kMsgBytes        = EMP_FRODO##N##_MSGBYTES;         \
        static constexpr int kKeygenCoinBytes = EMP_FRODO##N##_KEYGEN_COINBYTES; \
        static constexpr int kEncCoinBytes    = EMP_FRODO##N##_ENC_COINBYTES;    \
        static constexpr std::string_view kCbDomain   = "emp-ot:bmm-frodo" #N ":cb";   \
        static constexpr std::string_view kHhatDomain = "emp-ot:bmm-frodo" #N ":hhat"; \
        static constexpr auto receiver_key = &emp_frodo##N##_bmm_receiver_key;   \
        static constexpr auto sender_keys  = &emp_frodo##N##_bmm_sender_keys;    \
        static constexpr auto encrypt      = &emp_frodo##N##_encrypt;            \
        static constexpr auto decrypt      = &emp_frodo##N##_decrypt;            \
    };
EMP_BMM_FRODO_LEVEL(640)
EMP_BMM_FRODO_LEVEL(976)
EMP_BMM_FRODO_LEVEL(1344)
#undef EMP_BMM_FRODO_LEVEL

// Symmetric security parameter λ = 256 bits. The correlation-breaker strings
// c_0, c_1, ĉ_β and the H_β oracle outputs live in {0,1}^λ; with λ = 256,
// BMM's q²/2^λ term stays ≤ 2^{-128} against a malicious receiver making
// q ≈ 2^64 random-oracle queries. λ is the SYMMETRIC parameter only — the
// lattice is the chosen FrodoKEM level, and the delivered OT message is a
// 128-bit `block` (the base-OT → 128-bit-extension contract).
constexpr int kLambdaBytes = 32;            // λ = 256 bits
static_assert(Hash::DIGEST_SIZE == kLambdaBytes,
              "H_β's output is one RO digest");

// 256-bit field for the correlation breaker.
struct lam_t { uint8_t v[kLambdaBytes]; };
inline lam_t lam_xor(const lam_t& a, const lam_t& b) {
    lam_t r;
    for (int i = 0; i < kLambdaBytes; ++i) r.v[i] = a.v[i] ^ b.v[i];
    return r;
}

// Per-OT wire sizes.
//   recv → send : r (an element of G, encoded as a FrodoPKE public key) + c_0 + c_1.
//   send → recv : one FrodoPKE ciphertext per branch.
template <int Level> struct Wire {
    static constexpr int kRecvBytesPerOT     = Frodo<Level>::kPkBytes + 2 * kLambdaBytes;
    static constexpr int kSendBytesPerBranch = Frodo<Level>::kCtBytes;
    static constexpr int kSendBytesPerOT     = 2 * kSendBytesPerBranch;
};

// OTs per chunk. Within a chunk the receiver sends every first message before
// it reads a reply, and the sender reads every first message before it sends
// a reply, so only one direction carries data at a time: a party's writes can
// wait for the transport, but the two can never wait on each other, whatever
// the transport's buffering. The receiver keeps a chunk's secret keys and the
// sender a chunk's replies.
constexpr int64_t kChunk = 128;

// Ĥ_β : {0,1}^λ → G, the hash into the public-key group, is one SHAKE call
// (frodo.h) over this fixed-length input:
//   domain || sid (16 bytes) || i (8 bytes, little-endian) || β (1 byte) || ĉ.
// The domain names the level and the oracle, and every other field has a
// fixed length, so the encoding is injective. Both parties derive the same
// element for the same inputs, so the r ± Ĥ_β cancellation is exact.
template <int Level>
using HhatInput = std::array<uint8_t, Frodo<Level>::kHhatDomain.size() + 16 + 8 + 1 + kLambdaBytes>;

template <int Level>
HhatInput<Level> hhat_input(block sid, int64_t i, uint8_t beta, const lam_t& c_hat) {
    HhatInput<Level> in;
    constexpr std::string_view domain = Frodo<Level>::kHhatDomain;
    size_t off = 0;
    std::memcpy(in.data() + off, domain.data(), domain.size());  off += domain.size();
    std::memcpy(in.data() + off, &sid, 16);                       off += 16;
    const uint64_t ii = static_cast<uint64_t>(i);
    for (int k = 0; k < 8; ++k) in[off++] = static_cast<uint8_t>(ii >> (8 * k));
    in[off++] = beta;
    std::memcpy(in.data() + off, c_hat.v, kLambdaBytes);
    return in;
}

// H_β : G × {0,1}^λ → {0,1}^λ, the correlation-breaker oracle (λ = 256-bit
// output). `r_bytes` is r's wire encoding, hashed verbatim so both parties
// absorb identical bytes.
template <int Level>
lam_t h_correlation(block sid, int64_t i, int beta, const uint8_t* r_bytes,
                    const lam_t& c) {
    lam_t out;
    RO(Frodo<Level>::kCbDomain, sid)
        .absorb((uint64_t)i)
        .absorb((uint64_t)beta)
        .absorb(r_bytes, Frodo<Level>::kPkBytes)
        .absorb(c.v, kLambdaBytes)
        .squeeze_digest(out.v);
    return out;
}

// out = bit ? b : a, for bit in {0, 1}, without a branch on bit.
inline void select_bytes(uint8_t* out, const uint8_t* a, const uint8_t* b,
                         size_t n, uint8_t bit) {
    const uint8_t mask = (uint8_t)(0u - bit);
    for (size_t k = 0; k < n; ++k) out[k] = a[k] ^ (mask & (a[k] ^ b[k]));
}

}  // anonymous namespace

template <int Level>
BMMFrodo_T<Level>::BMMFrodo_T(IOChannel* io_) { this->io = io_; }

// ----- Receiver (R in the paper). Round 1 send, Round 2 recv + decrypt. -----
// Everything that shows the choice bits next to the transcript (the coins,
// ĉ_b, Ĥ's input and H_b's output, the secret keys, the selected ciphertext,
// the decrypted plaintext) is cleansed once used.
template <int Level>
void BMMFrodo_T<Level>::recv(block* data, const bool* b, int64_t length) {
    using F = Frodo<Level>;
    using W = Wire<Level>;
    expect_ot_args(length, data, b,
                   "BMMFrodo::recv: invalid length or null buffer");
    fix_sid_();
    // Per-OT payloads are wider than a block; kSendBytesPerOT is the larger
    // element size, so this bound keeps both directions' byte counts in range.
    expecting(length <= std::numeric_limits<int64_t>::max() / W::kSendBytesPerOT,
              "BMMFrodo::recv: payload byte count overflow");
    if (length == 0) return;

    // The secret keys of the chunk's OTs: OT i uses slot i - start.
    std::vector<uint8_t> sk((size_t)std::min(kChunk, length) * F::kSkBytes);
    std::vector<uint8_t> out(W::kRecvBytesPerOT);
    std::vector<uint8_t> in(W::kSendBytesPerOT);
    std::vector<uint8_t> ct(F::kCtBytes);

    PRG prg;

    for (int64_t start = 0; start < length; start += kChunk) {
        const int64_t end = std::min(start + kChunk, length);

        // Round 1 (R→S): every first message (r, c_0, c_1) of the chunk.
        for (int64_t i = start; i < end; ++i) {
            const uint8_t bb = b[i] ? 1 : 0;
            uint8_t* sk_i = &sk[(size_t)(i - start) * F::kSkBytes];

            // Gen's coins (seed_A, seed_SE), then ĉ_b, c_b ← {0,1}^λ.
            uint8_t coins[F::kKeygenCoinBytes];
            prg.random_data_unaligned(coins, sizeof coins);
            lam_t c_hat_b, c_b;
            prg.random_data_unaligned(c_hat_b.v, kLambdaBytes);
            prg.random_data_unaligned(c_b.v,     kLambdaBytes);

            // (pk_b, sk_b) ← Gen ; r = pk_b − Ĥ_b(ĉ_b).
            HhatInput<Level> h_in = hhat_input<Level>(sid.value(), i, bb, c_hat_b);
            expecting(F::receiver_key(out.data(), sk_i, coins, h_in.data(), h_in.size()) == 0,
                      "BMMFrodo::recv: out of memory");

            // c_{1−b} = ĉ_b ⊕ H_b(r, c_b); c_b goes in slot b, c_{1−b} in 1 − b.
            lam_t h             = h_correlation<Level>(sid.value(), i, bb, out.data(), c_b);
            const lam_t c_other = lam_xor(c_hat_b, h);
            uint8_t* c0 = out.data() + F::kPkBytes;
            uint8_t* c1 = c0 + kLambdaBytes;
            select_bytes(c0, c_b.v, c_other.v, kLambdaBytes, bb);
            select_bytes(c1, c_other.v, c_b.v, kLambdaBytes, bb);

            OPENSSL_cleanse(coins, sizeof coins);
            OPENSSL_cleanse(c_hat_b.v, kLambdaBytes);
            OPENSSL_cleanse(h_in.data(), h_in.size());
            OPENSSL_cleanse(h.v, kLambdaBytes);

            io->send_data(out.data(), W::kRecvBytesPerOT);
            io->flush();
        }

        // Round 2 (S→R): (ct_0, ct_1) for each OT of the chunk. Decrypt ct_b.
        for (int64_t i = start; i < end; ++i) {
            const uint8_t bb = b[i] ? 1 : 0;
            io->recv_data(in.data(), W::kSendBytesPerOT);
            select_bytes(ct.data(), in.data(), in.data() + W::kSendBytesPerBranch,
                         F::kCtBytes, bb);
            uint8_t m_b[F::kMsgBytes];
            expecting(F::decrypt(m_b, ct.data(), &sk[(size_t)(i - start) * F::kSkBytes]) == 0,
                      "BMMFrodo::recv: out of memory");
            std::memcpy(&data[i], m_b, sizeof(block));
            OPENSSL_cleanse(m_b, sizeof m_b);
        }
        OPENSSL_cleanse(sk.data(), sk.size());
        OPENSSL_cleanse(ct.data(), ct.size());
    }
}

// ----- Sender (S in the paper). Round 1 recv, Round 2 send. -----
// The plaintexts and the encryption coins are cleansed once used.
template <int Level>
void BMMFrodo_T<Level>::send(const block* data0, const block* data1, int64_t length) {
    using F = Frodo<Level>;
    using W = Wire<Level>;
    expect_ot_args(length, data0, data1,
                   "BMMFrodo::send: invalid length or null buffer");
    fix_sid_();
    // Per-OT payloads are wider than a block; kSendBytesPerOT is the larger
    // element size, so this bound keeps both directions' byte counts in range.
    expecting(length <= std::numeric_limits<int64_t>::max() / W::kSendBytesPerOT,
              "BMMFrodo::send: payload byte count overflow");
    if (length == 0) return;

    // One OT's Round 1 payload (r, c_0, c_1), its two public keys, and the
    // chunk's Round 2 replies (ct_0, ct_1), in OT order.
    std::vector<uint8_t> in(W::kRecvBytesPerOT);
    std::vector<uint8_t> pk(2 * (size_t)F::kPkBytes);
    std::vector<uint8_t> replies((size_t)std::min(kChunk, length) * W::kSendBytesPerOT);

    PRG prg;

    for (int64_t start = 0; start < length; start += kChunk) {
        const int64_t end = std::min(start + kChunk, length);

        for (int64_t i = start; i < end; ++i) {
            // Round 1 (R→S): OT i's (r, c_0, c_1). Every encoding of r is
            // the canonical encoding of an element of G (frodo.h).
            io->recv_data(in.data(), W::kRecvBytesPerOT);
            const uint8_t* r_bytes = in.data();
            lam_t c0, c1;
            std::memcpy(c0.v, in.data() + F::kPkBytes,                kLambdaBytes);
            std::memcpy(c1.v, in.data() + F::kPkBytes + kLambdaBytes, kLambdaBytes);

            // ĉ_0 = c_1 ⊕ H_0(r,c_0) ; ĉ_1 = c_0 ⊕ H_1(r,c_1).
            const lam_t c_hat[2] = {
                lam_xor(c1, h_correlation<Level>(sid.value(), i, 0, r_bytes, c0)),
                lam_xor(c0, h_correlation<Level>(sid.value(), i, 1, r_bytes, c1))
            };

            // pk_β = r + Ĥ_β(ĉ_β).
            const HhatInput<Level> h_in0 = hhat_input<Level>(sid.value(), i, 0, c_hat[0]);
            const HhatInput<Level> h_in1 = hhat_input<Level>(sid.value(), i, 1, c_hat[1]);
            uint8_t* pk0 = pk.data();
            uint8_t* pk1 = pk.data() + F::kPkBytes;
            expecting(F::sender_keys(pk0, pk1, r_bytes, h_in0.data(), h_in1.data(),
                                     h_in0.size()) == 0,
                      "BMMFrodo::send: out of memory");

            // ct_β = Enc(pk_β, data_β): the 128-bit OT message in the first
            // 16 bytes of the plaintext, the rest zero. IND-CPA permits the
            // fixed padding.
            uint8_t* reply = &replies[(size_t)(i - start) * W::kSendBytesPerOT];
            for (int beta = 0; beta < 2; ++beta) {
                uint8_t m[F::kMsgBytes] = {};
                const block& message = (beta == 0) ? data0[i] : data1[i];
                std::memcpy(m, &message, sizeof(block));
                uint8_t coins[F::kEncCoinBytes];
                prg.random_data_unaligned(coins, sizeof coins);
                expecting(F::encrypt(reply + (size_t)beta * W::kSendBytesPerBranch, m,
                                     beta == 0 ? pk0 : pk1, coins) == 0,
                          "BMMFrodo::send: out of memory");
                OPENSSL_cleanse(m, sizeof m);
                OPENSSL_cleanse(coins, sizeof coins);
            }
        }

        // Round 2 (S→R): the chunk's replies, once its last first message is in.
        io->send_data(replies.data(), (end - start) * W::kSendBytesPerOT);
        io->flush();
    }
}

template class BMMFrodo_T<640>;
template class BMMFrodo_T<976>;
template class BMMFrodo_T<1344>;

}  // namespace emp
