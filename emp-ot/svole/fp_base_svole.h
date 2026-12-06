#ifndef EMP_OT_SVOLE_FP_BASE_SVOLE_H__
#define EMP_OT_SVOLE_FP_BASE_SVOLE_H__

#include "emp-ot/base_ot/base_ot_select.h"
#include "emp-ot/svole/fp_utility.h"
#include "emp-tool/emp-tool.h"
#include <algorithm>
#include <memory>
#include <vector>

// Bootstrap layer for FpVOLE: COPE-based seed sVOLE plus its chi-fold
// consistency check. Provides both Cope and Base_svole in one header,
// which is all FpVOLE includes to get them.
//
// Why not Ferret for Cope's base OTs: Cope is a chosen-bit OT
// construction — the OT-receiver picks delta_bool, the OT-sender
// supplies both K0,K1. Mapping that onto raw Ferret COT requires the
// chooser to be the COT-*receiver*, but the F_p sVOLE Δ-holder
// (ALICE) must be the inner-Ferret COT-*sender* to drive the main
// MPFSS sibling-OT layer (c[j]=base[j]^K0[j], identical to the F_2k
// case). The two roles conflict, so Cope runs its own base OTs instead
// of a second Ferret with swapped roles: DefaultBaseOT (base_ot_select.h),
// one per bit of Δ (MERSENNE_PRIME_EXP = 61), in one call that completes
// before Cope uses an output. A base OT with a smallest batch, as CSW's
// kMinLength, runs that many and Cope drops the rest. AESOPOT runs OTs 2p and 2p+1 as one 1-out-of-4 OT (aesop_ot.h), so
// a malicious Cope receiver can make a pair's two keys depend on both of
// its bits of Δ: a selective failure can then test a predicate of two bits
// of Δ at once, on top of the one-bit tests described at sender_check.

namespace emp {

// Fewest OTs one call of base OT T may run: T::kMinLength where T has one.
template <typename T>
constexpr int64_t base_ot_min_length() {
  if constexpr (requires { T::kMinLength; }) return T::kMinLength;
  else return 1;
}

// =================================================================
// Cope — COPE folding chosen-input OT into F_p sVOLE pairs.
// =================================================================

class Cope {
public:
  int party;
  int64_t m;
  IOChannel *io;
  block sid;                 // session id forwarded to the base OT
  __uint128_t delta;
  std::vector<PRG> G0, G1;
  std::unique_ptr<bool[]> delta_bool;
  __uint128_t mask;

  Cope(int party, IOChannel *io, int64_t m, block sid)
      : party(party), m(m), io(io), sid(sid) {
    mask = (__uint128_t)0xFFFFFFFFFFFFFFFFLL;
  }

  // sender
  void initialize(__uint128_t delta_in) {
    this->delta = delta_in;
    delta_bool.reset(new bool[m]);
    delta64_to_bool(delta_bool.get(), delta_in);

    // Choice bits: Δ's m bits, then fresh random bits up to the base OT's
    // smallest batch.
    const int64_t n = std::max<int64_t>(m, base_ot_min_length<DefaultBaseOT>());
    std::unique_ptr<bool[]> choice(new bool[n]);
    std::copy(delta_bool.get(), delta_bool.get() + m, choice.get());
    if (n > m) {
      PRG prg;
      prg.random_bool(choice.get() + m, n - m);
    }
    std::vector<block> K(n);
    DefaultBaseOT ot(io);
    ot.set_sid(sid);
    ot.recv(K.data(), choice.get(), n);

    G0.resize(m);
    for (int64_t i = 0; i < m; ++i)
      G0[i].reseed(K.data() + i);
  }

  // recver
  void initialize() {
    // K0 = K[0, n), K1 = K[n, 2n); only the first m OTs feed Cope.
    const int64_t n = std::max<int64_t>(m, base_ot_min_length<DefaultBaseOT>());
    std::vector<block> K(2 * n);
    PRG prg;
    prg.random_block(K.data(), 2 * n);
    DefaultBaseOT ot(io);
    ot.set_sid(sid);
    ot.send(K.data(), K.data() + n, n);

    G0.resize(m);
    G1.resize(m);
    for (int64_t i = 0; i < m; ++i) {
      G0[i].reseed(K.data() + i);
      G1[i].reseed(K.data() + n + i);
    }
  }

  // sender: single
  __uint128_t extend() {
    std::vector<__uint128_t> w(m), v(m);
    for (int64_t i = 0; i < m; ++i) {
      G0[i].random_block((block *)(&w[i]), 1);
      extract_fp(w[i]);
    }

    io->recv_data(v.data(), m * sizeof(__uint128_t));
    for (int64_t i = 0; i < m; ++i)
      expecting(v[i] < p, "received a non-canonical F_p element");
    __uint128_t ch[2];
    ch[0] = (__uint128_t)0;
    for (int64_t i = 0; i < m; ++i) {
      ch[1] = v[i];
      v[i] = mod(w[i] + ch[delta_bool[i]], pr);
    }

    return prm2pr(v.data());
  }

  // sender: batch. One bit position at a time: draw w_i, receive the
  // receiver's `size` corrections for position i, and add the position's
  // term into ret, so only one position's values are held at a time.
  void extend(__uint128_t *ret, int64_t size) {
    std::vector<uint64_t> w(size), v(size);
    memset(ret, 0, size * sizeof(__uint128_t));
    uint64_t ch[2];
    ch[0] = (uint64_t)0;
    for (int64_t i = 0; i < m; ++i) {
      G0[i].random_data_unaligned(w.data(), size * sizeof(uint64_t));
      recv_fp(io, v.data(), size);
      for (int64_t j = 0; j < size; ++j) {
        ch[1] = v[j];
        v[j] = add_mod(mod(w[j]), ch[delta_bool[i]]);
      }
      prm2pr_add(ret, v.data(), i, size);
    }
  }

  // recver: single
  __uint128_t extend(__uint128_t u) {
    std::vector<__uint128_t> w0(m), w1(m), tau(m);
    for (int64_t i = 0; i < m; ++i) {
      G0[i].random_block((block *)(&w0[i]), 1);
      G1[i].random_block((block *)(&w1[i]), 1);
      extract_fp(w0[i]);
      extract_fp(w1[i]);
      w1[i] = mod(w1[i] + u, pr);
      w1[i] = pr - w1[i];
      tau[i] = mod(w0[i] + w1[i], pr);
    }

    io->send_data(tau.data(), m * sizeof(__uint128_t));
    io->flush();

    return prm2pr(w0.data());
  }

  // recver: batch. One bit position at a time: the position's `size`
  // corrections tau go out in one send_data, which puts the same bytes in
  // the same order on the wire and into the transcript as one send per
  // element, and the position's term is added into ret before the next
  // position is drawn, so only one position's values are held at a time.
  void extend(__uint128_t *ret, uint64_t *u, int64_t size) {
    std::vector<uint64_t> w0(size), tau(size);
    memset(ret, 0, size * sizeof(__uint128_t));
    for (int64_t i = 0; i < m; ++i) {
      G0[i].random_data_unaligned(w0.data(), size * sizeof(uint64_t));
      G1[i].random_data_unaligned(tau.data(), size * sizeof(uint64_t));
      for (int64_t j = 0; j < size; ++j) {
        w0[j] = mod(w0[j]);
        uint64_t w1 = mod(tau[j]);

        w1 = add_mod(w1, u[j]);
        w1 = PR - w1;
        tau[j] = add_mod(w0[j], w1);
      }
      io->send_data(tau.data(), size * sizeof(uint64_t));
      prm2pr_add(ret, w0.data(), i, size);
    }
  }

  void delta64_to_bool(bool *bdata, __uint128_t u128) {
    uint64_t *ptr = (uint64_t *)(&u128);
    uint64_t in = ptr[0];
    for (int64_t i = 0; i < m; ++i) {
      bdata[i] = ((in & 0x1LL) == 1);
      in >>= 1;
    }
  }

  __uint128_t prm2pr(__uint128_t *a) {
    __uint128_t ret = (__uint128_t)0;
    __uint128_t tmp;
    for (int64_t i = 0; i < m; ++i) {
      tmp = mod(a[i] << i, pr);
      ret = mod(ret + tmp, pr);
    }
    return ret;
  }

  void prm2pr(__uint128_t *ret, __uint128_t *a, int64_t size) {
    memset(ret, 0, size * sizeof(__uint128_t));
    __uint128_t tmp;
    for (int64_t i = 0; i < m; ++i) {
      for (int64_t j = 0; j < size; ++j) {
        tmp = mod(a[i * size + j] << i, pr);
        ret[j] = mod(ret[j] + tmp, pr);
      }
    }
  }

  // Bit position i's term of the batch prm2pr: ret[j] += 2^i * a[j] mod p.
  // The batch extends zero ret and call it for i = 0, 1, ..., m - 1, so each
  // ret[j] receives the terms of Σ_i 2^i * a_i[j] in increasing i.
  void prm2pr_add(__uint128_t *ret, const uint64_t *a, int64_t i,
                  int64_t size) {
    __uint128_t tmp;
    for (int64_t j = 0; j < size; ++j) {
      tmp = (__uint128_t)a[j];
      tmp = mod(tmp << i, pr);
      ret[j] = (__uint128_t)add_mod(ret[j], tmp);
    }
  }
};

// =================================================================
// Base_svole — seed sVOLE via Cope, with chi-fold consistency
// check (one round per triple_gen_send/recv call).
// =================================================================

// Templated on the AuthValue carrier (AuthValueFp; defined in
// fp_vole.h). Passing it as a template parameter makes the name
// lookup of AV-typed expressions dependent, so this header can
// forward-use the carrier without a complete definition here.
template <typename AuthValue> class Base_svole {
public:
  using AV = AuthValue;  // val-first carrier

  int party;
  IOChannel *io;
  std::unique_ptr<Cope> cope;
  __uint128_t Delta;

  // SENDER (ALICE = Δ-holder)
  Base_svole(int party, IOChannel *io, block sid, __uint128_t Delta)
      : party(party), io(io), Delta(Delta) {
    cope = std::make_unique<Cope>(party, io, MERSENNE_PRIME_EXP, sid);
    cope->initialize(Delta);
  }

  // RECEIVER (BOB)
  Base_svole(int party, IOChannel *io, block sid) : party(party), io(io) {
    cope = std::make_unique<Cope>(party, io, MERSENNE_PRIME_EXP, sid);
    cope->initialize();
  }

  // Sender produces (val=0, mac=cope_mac) pairs.
  void triple_gen_send(AV *share, int64_t size) {
    std::vector<__uint128_t> macs(size);
    cope->extend(macs.data(), size);
    __uint128_t b;
    cope->extend(&b, 1);
    sender_check(macs.data(), (uint64_t)b, size);
    for (int64_t i = 0; i < size; ++i)
      share[i] = AV{0, (uint64_t)macs[i]};
  }

  // Receiver produces (val=x, mac=cope_mac) pairs.
  void triple_gen_recv(AV *share, int64_t size) {
    PRG prg;
    std::vector<uint64_t> x(size + 1);
    prg.random_data_unaligned(x.data(), (size + 1) * sizeof(uint64_t));
    for (int64_t i = 0; i < size + 1; ++i) x[i] = mod(x[i]);
    std::vector<__uint128_t> macs(size);
    cope->extend(macs.data(), x.data(), size);
    __uint128_t c;
    cope->extend(&c, &x[size], 1);
    recver_check(macs.data(), x.data(), (uint64_t)c, x[size], size);
    for (int64_t i = 0; i < size; ++i)
      share[i] = AV{x[i], (uint64_t)macs[i]};
  }

  // Internal: chi-fold over raw mod-p macs (low 64 of __uint128_t).
  //
  // Selective failure on Δ's bits. Cope's corrections for bit position i
  // reach the sender's keys only where Δ_i = 1, so a cheating receiver can
  // send corrections for one position that encode a different u, then
  // shift its check reply by what that changes if Δ_i = 1: the check
  // passes iff its guess of Δ_i is right. It learns k bits of Δ this way
  // with probability 2^-k, and the check aborts otherwise, so learning all
  // of Δ, or forging a MAC with the bits it learned, still succeeds with
  // probability about 2^-61. FpVOLE's outputs rest only on Δ as a whole
  // staying unpredictable, so the base sVOLE accepts this leakage.
  void sender_check(__uint128_t *macs, uint64_t b, int64_t size) {
    PRG prg;
    uint64_t seed;
    prg.random_data_unaligned(&seed, sizeof(uint64_t));
    seed = mod(seed);
    io->send_data(&seed, sizeof(uint64_t));
    std::vector<uint64_t> chi(size);
    uni_hash_coeff_gen(chi.data(), seed, size);
    uint64_t y = vector_inn_prdt_sum_red(macs, chi.data(), size);
    y = add_mod(y, b);
    uint64_t xz[2];
    recv_fp(io, xz, 2);
    xz[1] = mult_mod(xz[1], (uint64_t)Delta);
    y = add_mod(y, xz[1]);
    expecting(y == xz[0], "base sVOLE check fails");
  }

  void recver_check(__uint128_t *macs, uint64_t *x, uint64_t c, uint64_t a,
                    int64_t size) {
    uint64_t seed;
    recv_fp(io, &seed, 1);
    std::vector<uint64_t> chi(size);
    uni_hash_coeff_gen(chi.data(), seed, size);
    uint64_t xz[2];
    xz[0] = vector_inn_prdt_sum_red(macs, chi.data(), size);
    xz[1] = vector_inn_prdt_sum_red(x, chi.data(), size);
    xz[0] = add_mod(xz[0], c);
    xz[1] = add_mod(xz[1], a);
    io->send_data(xz, 2 * sizeof(uint64_t));
    io->flush();
  }
};

} // namespace emp

#endif
