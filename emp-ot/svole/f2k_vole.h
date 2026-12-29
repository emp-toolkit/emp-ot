#ifndef EMP_OT_SVOLE_F2K_VOLE_H__
#define EMP_OT_SVOLE_F2K_VOLE_H__

#include "emp-ot/common/mp_gadget.h"   // ChiFoldFlavor + MultiPointGadget AuthValue contract
#include "emp-ot/svole/svole.h"

// F_2 ⊂ F_{2^128} sVOLE: AuthValueF2k carrier + F2kVOLE alias over
// the generic Svole<AuthValue>. Bootstrap is Galois packing of
// M*128 raw Ferret COTs into M seed sVOLE pairs, with optional
// tiered recursion via a smaller inner Svole when M exceeds the
// threshold.

namespace emp {

// Forward declaration so the carrier's Bootstrap can reference Svole<>
// before it's fully visible (Svole.h is already included above).
template <typename AuthValue> class Svole;

// Concrete carrier + ops for F_2k sVOLE. Storage is val/mac pair
// (val-first, 32 bytes total). Static methods provide field
// arithmetic, chi-fold derivation, LPN-side ops, and the protocol
// hooks (delta-holder convention, Bootstrap, on_set_delta).
struct AuthValueF2k {
  using F = block;

  // Storage (val-first by convention, and part of the layout contract:
  // val at offset 0, mac at offset 16).
  F val;
  F mac;

  // -------- Field arithmetic --------
  static inline F    f_zero()              { return zero_block; }
  static inline F    f_add (F a, F b)      { return a ^ b; }
  static inline F    f_sub (F a, F b)      { return a ^ b; }
  static inline F    f_mul (F a, F b)      { block r; gfmul(a, b, &r); return r; }
  // Every block is a GF(2^128) element.
  static inline bool f_canonical(F)        { return true; }

  // -------- Wire-format traits --------
  // Per-tree wire ships secret_sum:F; cGGM doesn't pre-mask the per-
  // leaf LSB (α-fill is via secret_sum subtraction in MPFSS).
  static constexpr bool kHasSecretSum = true;
  static constexpr bool kClearLeafLSB = false;
  static constexpr ChiFoldFlavor kChiFoldFlavor = ChiFoldFlavor::FTyped;

  // -------- Element conversion --------
  // cGGM block leaf → AuthValueF2k (mac copied verbatim, val = 0).
  static inline AuthValueF2k auth_from_block(block leaf) {
    return AuthValueF2k{ zero_block, leaf };
  }

  // -------- Chi-fold helpers --------
  // Per-tree chi vector: PRG-expand the FS-bound chi seed directly into
  // sz F_2^128 elements (mirrors Ferret's expand_chi).
  static inline void expand_chi(block chi_seed, F* chi, int64_t sz) {
    PRG prg(&chi_seed);
    prg.random_block(chi, sz);
  }

  // VW[idx] = Σ chi[i] · leaves[i].mac. Reduction in GF(2^128) is
  // linear, so accumulate the 256-bit carry-less products first and reduce
  // once at the end. The mac fields are strided inside AuthValueF2k and cannot
  // be passed to emp-tool's contiguous vector inner-product helper directly.
  static inline void accumulate_VW(F& VW_slot, const F* chi,
                                   const AuthValueF2k* leaves, int64_t sz) {
    F lo0 = zero_block, hi0 = zero_block;
    F lo1 = zero_block, hi1 = zero_block;
    F lo2 = zero_block, hi2 = zero_block;
    F lo3 = zero_block, hi3 = zero_block;

    int64_t i = 0;
    for (; i + 4 <= sz; i += 4) {
      F lo, hi;
      mul128(chi[i], leaves[i].mac, &lo, &hi);
      lo0 = lo0 ^ lo;
      hi0 = hi0 ^ hi;
      mul128(chi[i + 1], leaves[i + 1].mac, &lo, &hi);
      lo1 = lo1 ^ lo;
      hi1 = hi1 ^ hi;
      mul128(chi[i + 2], leaves[i + 2].mac, &lo, &hi);
      lo2 = lo2 ^ lo;
      hi2 = hi2 ^ hi;
      mul128(chi[i + 3], leaves[i + 3].mac, &lo, &hi);
      lo3 = lo3 ^ lo;
      hi3 = hi3 ^ hi;
    }
    for (; i < sz; ++i) {
      F lo, hi;
      mul128(chi[i], leaves[i].mac, &lo, &hi);
      lo0 = lo0 ^ lo;
      hi0 = hi0 ^ hi;
    }

    const F lo = (lo0 ^ lo1) ^ (lo2 ^ lo3);
    const F hi = (hi0 ^ hi1) ^ (hi2 ^ hi3);
    VW_slot = reduce(lo, hi);
  }

  // Σ mac over one tree (the gadget's secret_sum and nodes_sum): XOR needs
  // no reduction.
  struct MacSum {
    block s = zero_block;
    void add(F x) { s = s ^ x; }
    F value() const { return s; }
  };

  // -------- LPN ops (Lpn<AuthValueF2k, tuning::lpn_d>) --------
  // Every LPN matrix entry is a pseudorandom GF(2^128) element rather than
  // 0/1 (see lpn.h), applied to val and mac alike.
  static constexpr bool kLpnCoefficients = true;

  // -------- Svole protocol hooks --------

  // Domain of the public LPN-matrix seed RO(domain, sid) (svole.h).
  static constexpr char kLpnSeedDomain[] = "emp-ot:f2kvole:lpn-seed";

  // F_2k convention: BOB is the Δ-holder externally.
  static constexpr int delta_holder_party() { return BOB; }

  // Ferret samples its own Δ in its ctor. For F_2^k that block IS the
  // sVOLE Δ — read it back at Svole-ctor time.
  static inline F resolve_delta(Ferret *f) { return f->Delta; }

  // User-supplied Δ is propagated into the inner Ferret so that the
  // Galois-packed seed pairs (and downstream cGGM leaves) correlate
  // under the requested Δ. A Ferret the caller gave has bootstrapped under
  // its own Δ, which is then this sVOLE's Δ and cannot be replaced.
  static inline void on_set_delta(F delta, Ferret *f) {
    expecting(!f->setup_done,
              "F2k set_delta: the Δ of an sVOLE over a given Ferret "
              "is that Ferret's");
    bool bits[128];
    const uint8_t *bytes = reinterpret_cast<const uint8_t *>(&delta);
    for (int i = 0; i < 128; ++i)
      bits[i] = (bytes[i / 8] >> (i % 8)) & 1;
    expecting(bits[0], "F2k set_delta: Δ.LSB must be 1");
    f->set_delta(bits);
  }

  // Bootstrap: Galois packing, with tiered nesting when the main param's M
  // exceeds ferret_bootstrap_nest_factor times ferret_b9's.
  struct Bootstrap {
    static void run(Svole<AuthValueF2k> &svole) {
      const int64_t M = svole_M(svole.param);
      constexpr PrimalLPNParameter base_param = tuning::ferret_b9;
      const int64_t base_M = svole_M(base_param);

      if (M > tuning::ferret_bootstrap_nest_factor * base_M) {
        // Nested: a smaller Svole (ferret_b9) provides M seed
        // pairs. Inner's own bootstrap hits the base case (direct
        // Galois packing) since its M is below the nest threshold. Over a
        // given Ferret the inner one draws from it too, and so has its Δ.
        const bool own = svole.owns_ferret();
        Svole<AuthValueF2k> inner(svole.party, svole.io_,
                                  svole.malicious, base_param,
                                  own ? nullptr : svole.base_ferret_);
        inner.set_sid(svole.sid.derive());
        if (own && svole.is_delta_holder()) inner.set_delta(svole.delta());
        inner.run(svole.carry_next_.data(), M);
      } else {
        // Base case: direct Galois packing of M * 128 raw Ferret COTs.
        // They are drawn in one session of the inner Ferret, which nothing
        // has drawn from before the bootstrap, a window of whole 128-COT
        // groups at a time, and each window is packed before the next is
        // drawn, so only one window is held. The session makes the same
        // next() calls as one rcot of M * 128 COTs, so the COTs, the wire
        // bytes and the tail the Ferret keeps for its next draw are the same.
        // A window of 1024 groups is a whole number of the Ferret's trees.
        // A given Ferret is already in the caller's session, and the windows
        // are drawn from that.
        constexpr int64_t kWindowGroups = 1024;
        Ferret &ferret = *svole.base_ferret_;
        const bool own = svole.owns_ferret();
        const int64_t window_groups = std::min<int64_t>(M, kWindowGroups);
        std::vector<block> window((size_t)window_groups * 128);
        GaloisFieldPacking pack;
        if (own) ferret.begin();
        for (int64_t g = 0; g < M; g += window_groups) {
          const int64_t n = std::min<int64_t>(window_groups, M - g);
          ferret.next_n(window.data(), n * 128);
          for (int64_t i = 0; i < n; ++i) {
            const block *cots = window.data() + i * 128;
            AuthValueF2k &pair = svole.carry_next_[g + i];
            pair.val = zero_block;
            // Non-Δ-holder packs the val side from RCOT LSBs; the
            // Δ-holder keeps val = 0 (no val on the sender side).
            if (!svole.is_delta_holder()) {
              bool val_b[128];
              for (int kk = 0; kk < 128; ++kk)
                val_b[kk] = getLSB(cots[kk]);
              pair.val = bool_to_block(val_b);
            }
            pack.packing(&pair.mac, cots);
          }
        }
        if (own) ferret.end();
      }
    }
  };
};

// Convenience alias naming the F_2^k carrier.
template <typename AuthValue = AuthValueF2k>
using F2kVOLE = Svole<AuthValue>;

} // namespace emp
#endif
