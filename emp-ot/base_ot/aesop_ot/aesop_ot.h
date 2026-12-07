#ifndef EMP_OT_AESOP_OT_H__
#define EMP_OT_AESOP_OT_H__

#include "emp-ot/base_ot/aesop_ot/aesop_ot4.h"
#include "emp-ot/ot.h"
#include <cstdint>

namespace emp {

/*
 * AESOPOT: AESOPOT4 (aesop_ot4.h), AESOP's two-message 1-out-of-4 OT over
 * K-PKE, behind the binary OT interface, so that the OT extensions, unchanged,
 * bootstrap from it. At each ML-KEM level of AESOPOT4: AESOPOT_T<512>
 * (= AESOPOT), AESOPOT_T<768> (= AESOPOT768) and AESOPOT_T<1024>
 * (= AESOPOT1024).
 *
 * The binary calls are a pure re-indexing of one AESOPOT4 batch, with no other
 * computation or message: OTs 2p and 2p+1 form OT4 p, whose table entry 2c+d is
 * (message c of OT 2p) || (message d of OT 2p+1), and whose receiver choice is
 * 2 b_2p + b_2p+1. A call of n OTs runs ceil(n / 2) OT4s: for an odd n, the last
 * one pairs OT n-1 with a padding OT whose messages are zero and whose choice is
 * 0, and drops its output. An honest sender's table gives the receiver its
 * selected messages and nothing more. The messages are 128-bit blocks at every
 * level.
 *
 * A malicious sender may give OT4 tables that do not split into two binary
 * tables, making a pair's outputs depend on both choice bits. In SoftSpoken's
 * bootstrap, one call of 128 OTs with index o_i + j for level j of tree i,
 * where o_i is the first bit of tree i's chunk, every pair is two adjacent
 * levels of one tree, as every chunk has an even width and starts at an even
 * bit. At k = 2, 4, 8 and 16 every tree has depth k, and the composition is
 * exactly the SoftSpoken bootstrap of AESOP's construction, which is given
 * for trees of one even depth; at k = 10, 12 and 14 the trees have two even
 * depths, k - 2 and k. SoftSpoken's tree check accounts for such tables.
 * Ferret bootstraps through a SoftSpoken<8>. IKNP's bootstrap is one call of
 * 127 OTs, one per column: there such a table makes the selective abort of
 * IKNP's check depend on two bits of Delta jointly. AESOPOT reports
 * is_malicious_secure().
 *
 * One call per object: a second call, a count below 1 or a null buffer aborts
 * before anything is sent.
 *
 * Wire: one AESOPOT4 batch of ceil(n / 2) instances under this OT's session id,
 * so one round trip. For SoftSpoken's bootstrap of 128 OTs:
 *                 receiver to sender   sender to receiver
 *   AESOPOT         51200 B              172032 B
 *   AESOPOT768      75776 B              245760 B
 *   AESOPOT1024    100352 B              319488 B
 */
template <int Level>
class AESOPOT_T final : public OT {
 public:
  explicit AESOPOT_T(IOChannel* io);
  AESOPOT_T(const AESOPOT_T&) = delete;
  AESOPOT_T& operator=(const AESOPOT_T&) = delete;

  void send(const block* data0, const block* data1, int64_t length) override;
  void recv(block* data, const bool* b, int64_t length) override;
  // See above for what a malicious sender can do.
  bool is_malicious_secure() const override { return true; }

 private:
  typename AESOPOT4_T<Level>::SessionId begin_(int64_t length);
  bool used_ = false;
};

// The three levels are compiled into libemp-ot (aesop_ot.cpp).
extern template class AESOPOT_T<512>;
extern template class AESOPOT_T<768>;
extern template class AESOPOT_T<1024>;

using AESOPOT = AESOPOT_T<512>;
using AESOPOT768 = AESOPOT_T<768>;
using AESOPOT1024 = AESOPOT_T<1024>;

}  // namespace emp

#endif  // EMP_OT_AESOP_OT_H__
