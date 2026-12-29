#ifndef EMP_OT_SVOLE_SVOLE_H__
#define EMP_OT_SVOLE_SVOLE_H__

#include "emp-ot/common/lpn.h"
#include "emp-ot/common/mp_gadget.h"
#include "emp-ot/common/streaming_extension.h"
#include "emp-ot/common/table_alloc.h"
#include "emp-ot/ot_extension/ferret/ferret.h"
#include <memory>
#include <vector>

// Svole<AuthValue>: the single sVOLE extension class. Both the
// F_2^k case (AuthValue=AuthValueF2k) and the F_p case
// (AuthValue=AuthValueFp) instantiate this with their respective
// concrete carrier-and-ops type. F2kVOLE / FpVOLE are `using`
// aliases over the corresponding carrier.
//
// Structurally parallel to Ferret (emp-ot/ot_extension/ferret/ferret.h):
// both inherit StreamingExtension<Element> (Ferret indirectly via
// OTExtension), implement the same 4-step round loop in begin / next /
// end (bootstrap → swap → reset tree_idx_ → inner_begin; rollover-check
// → process_one_tree; refill → inner_end), and use MultiPointGadget as
// the per-tree inner gadget. Both ping-pong a `carry_curr_/_next_`
// buffer of `refill_trees * 2^tree_depth` elements where refill trees
// write directly into next_.
//
// Party convention is carrier-determined via
// `AuthValue::delta_holder_party()` (returns ALICE or BOB). The
// invariant in both cases is:
//
//   Δ-holder party ↔ inner-Ferret-ALICE ↔ MPFSS sender ↔ rcot caller.
//
// Raw COTs (the F2k seed pairs and every tree's sibling OTs) come from one
// Ferret. By default the instance builds and owns it. A caller that already
// runs a Ferret can pass it to the constructor instead: the instance then
// draws from the session the caller holds open, and builds no Ferret. Its
// F2k values then sit under that Ferret's Δ, since the seed pairs are packed
// from its COTs and nothing else brings a Δ in: a protocol that needs COTs
// and F2k values under one Δ gets them from one source, with no second Δ
// for the Δ-holder to choose.
//
// Storage: carry_curr_/_next_ are AuthValue[] (val-first {val, mac}).
// Δ-holder: val = 0 throughout (no val on the sender side).
// Non-Δ-holder: val at sparse positions after MPFSS, dense after LPN.

namespace emp {

// Round geometry, derived from PrimalLPNParameter (shared with Ferret
// and with both F2k / F_p sVOLE).
//   n = t * 2^tree_depth        (trees this round, total LPN-folded outputs)
//   M = t + k + 1               (carry-over to next round: slots [0, t)
//                                 seed the trees, slot t masks the
//                                 malicious chi-fold check, and slots
//                                 [t+1, t+k] are the LPN secret)
inline constexpr int64_t svole_n(const PrimalLPNParameter &p) {
  return p.t * (int64_t{1} << p.tree_depth);
}
inline constexpr int64_t svole_M(const PrimalLPNParameter &p) {
  return p.t + p.k + 1;
}

// Public LPN-matrix seed of one sVOLE amplifier, derived as Ferret derives
// its own: RO(domain, sid). Both parties compute it locally from the shared
// session id, so it needs no wire exchange. The domain names the protocol and
// the amplifier, so protocols sharing a sid, and FpVOLE's main and pre-stage
// matrices, draw independent matrices.
inline block svole_lpn_seed(std::string_view domain, block sid) {
  return RO(domain, sid).squeeze_block();
}

// =================================================================
// Svole<AuthValue> — the sVOLE class for F_2^k and F_p.
// =================================================================

template <typename AuthValue_>
class Svole : public StreamingExtension<AuthValue_> {
public:
  using AuthValue = AuthValue_;
  using F         = typename AuthValue::F;

  PrimalLPNParameter param;

  // State is intentionally public so AuthValue::Bootstrap::run
  // can populate carry_next_ + pull from base_ferret_ without `friend`
  // declarations.
  IOChannel *io_;
  F delta_value_;

  // Session id for this VOLE instance. Svole is not an OT, so it carries its
  // own SessionID, fixed as an OT's is (ot.h): a sid set via set_sid before
  // the first begin()/run() is kept; otherwise bootstrap takes the channel's
  // next session id, and a channel without a session root is an error. The id
  // is never zero. It seeds the public LPN matrix and is propagated as a
  // derived child sid to the inner Ferret, to the main gadgets (whose checks
  // and cGGM tree keys bind it), and to the bootstrap: on the F2k path to the
  // nested bootstrap Svole; on the Fp path to the COPE base OT and then to the
  // pre-stage gadgets.
  SessionID sid;
  bool sid_fixed_ = false;
  void set_sid(SessionID s) {
    expecting(!this->setup_done, "set_sid: bootstrap already fired");
    const block v = s.value();
    expecting(!cmpBlock(&v, &zero_block, 1), "set_sid: the session id is zero");
    sid = s;
    sid_fixed_ = true;
  }
  const SessionID &session_id() const { return sid; }

  // Ping-pong carry-over buffers. Size = `refill_trees * 2^tree_depth`
  // to mirror Ferret's slack-tolerant pattern: refill trees in
  // run_refill_() write directly here, and the first M = svole_M(param)
  // entries become next round's read region. Line-aligned, and huge-page
  // backed where the system allows it (table_alloc.h).
  std::vector<AuthValue, LpnTableAllocator<AuthValue>> carry_curr_,
      carry_next_;
  // Per-round scratch for MPFSS sibling-OT base COTs (t * tree_depth
  // raw blocks from inner Ferret). Refilled in inner_run_begin_().
  std::vector<block>     base_cots_;

  // The Ferret that supplies the raw COTs: the caller's if one was given
  // at construction, otherwise this instance's own (owned_ferret_).
  Ferret                                              *base_ferret_;
  std::unique_ptr<Ferret>                              owned_ferret_;
  std::unique_ptr<MultiPointGadgetSender<AuthValue>>   gadget_send_;
  std::unique_ptr<MultiPointGadgetReceiver<AuthValue>> gadget_recv_;
  std::unique_ptr<Lpn<AuthValue, tuning::lpn_d>>       lpn_;

  // `ferret` is the caller's Ferret to draw raw COTs from, or nullptr to
  // build one. A given Ferret is not owned. It must be the COT sender on the
  // Δ-holder and the receiver on the other party, on the same channel, and
  // inside an open session (begin() called, end() not yet) at construction
  // and whenever this instance runs: the draws go through its next_n, in
  // stream order with the caller's own. This instance never calls set_sid,
  // begin or end on it.
  Svole(int party, IOChannel *io, bool malicious = true,
        PrimalLPNParameter param = tuning::ferret_b12,
        Ferret *ferret = nullptr)
      : StreamingExtension<AuthValue>(party, malicious),
        param(param), io_(io), base_ferret_(ferret) {
    validate_primal_lpn_parameter(param);
    // Δ-holder ↔ inner-Ferret-ALICE (COT-sender) in both carriers.
    const int inner_party =
        (party == AuthValue::delta_holder_party()) ? ALICE : BOB;
    if (base_ferret_ == nullptr) {
      owned_ferret_ = std::make_unique<Ferret>(inner_party, io, malicious);
      base_ferret_ = owned_ferret_.get();
    } else {
      expecting(base_ferret_->party == inner_party,
                "Svole: the given Ferret must be the COT sender on the "
                "Δ-holder and the receiver on the other party");
      expecting(base_ferret_->malicious || !malicious,
                "Svole: a malicious sVOLE needs a malicious Ferret");
      // Whether the session is open now is checked by next_n at each draw.
      expecting(base_ferret_->setup_done,
                "Svole: call begin on the given Ferret first");
    }

    gadget_send_ = std::make_unique<MultiPointGadgetSender<AuthValue>>(
        param.t, param.tree_depth, io);
    gadget_recv_ = std::make_unique<MultiPointGadgetReceiver<AuthValue>>(
        param.t, param.tree_depth, io);
    if (malicious) {
      gadget_send_->set_malicious();
      gadget_recv_->set_malicious();
    }
    lpn_ = std::make_unique<Lpn<AuthValue, tuning::lpn_d>>(param.k);
    // A coefficient LPN folds val and mac separately, and the Δ-holder's val
    // half is zero throughout, so it folds mac only.
    if constexpr (lpn_has_coefficients<AuthValue>)
      if (is_delta_holder()) lpn_->fold_mac_only();

    const int64_t carry_blocks =
        param.refill_trees * (int64_t{1} << param.tree_depth);
    carry_curr_.assign(carry_blocks, AuthValue{});
    carry_next_.assign(carry_blocks, AuthValue{});
    base_cots_.assign(param.t * param.tree_depth, zero_block);

    // Only the holder owns Δ. F2k reuses inner Ferret's auto-sampled block;
    // Fp samples a canonical nonzero field element independently.
    delta_value_ = is_delta_holder()
                       ? AuthValue::resolve_delta(base_ferret_)
                       : AuthValue::f_zero();
  }

  ~Svole() override = default;

  bool is_delta_holder() const {
    return this->party == AuthValue::delta_holder_party();
  }

  // False when the raw COTs come from a Ferret the caller gave.
  bool owns_ferret() const { return owned_ferret_ != nullptr; }

  // Δ-holder-only, pre-bootstrap. Stored in delta_value_ and
  // additionally propagated into the inner Ferret iff the carrier
  // requires it (F2k case: Ferret Δ === sVOLE Δ; F_p case: no-op).
  // An F2k instance over a given Ferret has that Ferret's Δ, and this
  // call is refused.
  // The Δ should be uniformly random, and one that a session used is
  // spent if the session aborts: an abort can tell the peer which of its
  // guesses about Δ failed.
  void set_delta(F delta) {
    expecting(is_delta_holder(), "set_delta: caller is not Δ-holder");
    expecting(!this->setup_done, "set_delta: bootstrap already fired");
    delta_value_ = delta;
    AuthValue::on_set_delta(delta, base_ferret_);
  }

  F delta() const {
    expecting(is_delta_holder(), "delta: caller is not Δ-holder");
    return delta_value_;
  }

  int64_t chunk_size() const override {
    return int64_t{1} << param.tree_depth;
  }

  // Per-chunk extend direction: the Δ-holder maps to the ALICE/sender role and
  // drives MultiPointGadgetSender, which sends the cGGM correction per tree —
  // so the sender is send-dominant (like Ferret, the opposite of IKNP/SoftSpoken).
  static constexpr bool kSenderSendsOnExtend = true;

  // Largest chunk-aligned count of user-visible outputs per round.
  // Equal to `(param.t - param.refill_trees) * chunk` by the
  // refill_trees = ceil(M / chunk) identity (param.refill_trees uses
  // Ferret-M; svole_M ≤ Ferret-M, so the identity still satisfies the
  // sVOLE carry-over constraint, with some slack).
  int64_t chunk_aligned_buf_sz() const {
    return (param.t - param.refill_trees) * chunk_size();
  }

  // Pull raw COTs. The Ferret's party (ALICE for Δ-holder, BOB otherwise)
  // determines the role implicitly. The instance's own Ferret serves a
  // one-shot rcot; a given one serves them from the caller's open session.
  void pull_cots_(block *buf, int64_t num) {
    if (owns_ferret()) base_ferret_->rcot(buf, num);
    else               base_ferret_->next_n(buf, num);
  }

  // -------- Streaming lifecycle --------

  void begin() override {
    this->enter_session_();
    bootstrap_();
    std::swap(carry_curr_, carry_next_);
    tree_idx_ = 0;
    inner_run_begin_();
  }

  void next(AuthValue *out) override {
    this->expect_in_session_();
    // Auto-rollover: if this round's user-visible budget is full,
    // run end+begin transparently before producing the user's tree.
    // Uses public end()/begin() so the session tripwire flips cleanly.
    const int64_t user_budget_trees = param.t - param.refill_trees;
    if (tree_idx_ == user_budget_trees) {
      end();
      begin();
    }
    process_one_tree_(out);
  }

  void end() override {
    this->expect_in_session_();
    run_refill_();
    inner_run_end_();
    this->exit_session_();
  }

private:
  // -------- Per-stage helpers --------

  // Lazy bootstrap, gated by setup_done. Delegates to the carrier's
  // protocol-specific Bootstrap (Galois packing for F2k; COPE +
  // Base_svole + pre-stage MPFSS+LPN for F_p).
  void bootstrap_() {
    if (this->setup_done) return;
    if (!io_->fs_enabled())
      io_->enable_fs(/*send_first=*/is_delta_holder());
    if (!sid_fixed_) {
      expecting(io_->has_session_root(),
                "Svole: no session id; call set_sid() before the first use, "
                "or use a channel with a session root");
      set_sid(io_->next_session_id());
    }
    // Session-separate the inner Ferret before it bootstraps (its rcot is
    // first consumed inside Bootstrap::run / inner_run_begin_). A given
    // Ferret keeps the id it was set up under; the child id is derived
    // either way, so the ids below do not depend on the COT source.
    const SessionID ferret_sid = sid.derive();
    if (owns_ferret()) base_ferret_->set_sid(ferret_sid);
    // The main MPFSS gadget's own id: its checks bind it and its trees are
    // keyed from it (cggm::TreeKeys).
    const SessionID gadget_sid = sid.derive();
    if (is_delta_holder()) gadget_send_->set_sid(gadget_sid);
    else                   gadget_recv_->set_sid(gadget_sid);
    // One-shot per-instance LPN matrix, seeded now that sid is final. Later
    // rounds let lpn_'s PRG state advance naturally through compute_slice.
    lpn_->reseed(svole_lpn_seed(AuthValue::kLpnSeedDomain, sid.value()));
    AuthValue::Bootstrap::run(*this);
    this->setup_done = true;
  }

  // Pull one round's worth of base COTs from inner Ferret, then run
  // the MPFSS gadget's per-round begin on the active side.
  void inner_run_begin_() {
    pull_cots_(base_cots_.data(), (int64_t)base_cots_.size());
    if (is_delta_holder()) {
      // cGGM Δ = Ferret's block Δ (for F2k this equals delta_value_;
      // for F_p they are independent). Chi-fold Δ = delta_value_.
      gadget_send_->set_cggm_delta(base_ferret_->Delta);
      gadget_send_->set_delta(delta_value_);
      gadget_send_->run_begin();
    } else {
      gadget_recv_->run_begin();
    }
  }

  // Per-tree body. `dst` is either the user's `out` (user-visible
  // tree) or `carry_next_ + (refill_idx) * chunk` (refill tree). The
  // MPFSS gadget writes leaves directly into `dst`; LPN folds
  // in-place over the same `dst` slot.
  void process_one_tree_(AuthValue *dst) {
    const int64_t chunk = chunk_size();
    const int64_t tt = param.t;
    const block *base_i =
        base_cots_.data() + tree_idx_ * param.tree_depth;

    if (is_delta_holder()) {
      gadget_send_->run_next_tree(dst, base_i, tree_idx_,
                                   carry_curr_[tree_idx_].mac);
    } else {
      uint32_t alpha = gadget_recv_->run_next_tree(
          dst, base_i, tree_idx_, carry_curr_[tree_idx_].mac);
      // Insert val at α from the carry-over slot.
      dst[alpha].val = carry_curr_[tree_idx_].val;
    }

    // LPN slice folds the secret (carry_curr_[t+1 .. t+k]) into dst's
    // chunk entries. Slot t is not part of it: it masks the round-final
    // check, whose x* is sent in the clear, so it must not appear anywhere
    // else.
    lpn_->compute_slice(dst, carry_curr_.data() + tt + 1, chunk);

    tree_idx_++;
  }

  // Round-final chi-fold check, masked by carry slot t (used nowhere else).
  void inner_run_end_() {
    if (is_delta_holder()) {
      gadget_send_->run_end_typed(carry_curr_[param.t]);
    } else {
      gadget_recv_->run_end_typed(carry_curr_.data(), carry_curr_[param.t]);
    }
  }

  // Refill trees write LPN-folded outputs directly into carry_next_
  // (parallel to Ferret's pattern). First M of those become next
  // round's carry_curr_ after the swap in begin(); the trailing
  // slack is unused on the read side.
  void run_refill_() {
    const int64_t chunk = chunk_size();
    for (int64_t i = 0; i < param.refill_trees; ++i) {
      process_one_tree_(carry_next_.data() + i * chunk);
    }
  }

  int64_t tree_idx_ = 0;
};

} // namespace emp

#endif
