#ifndef EMP_SOFTSPOKEN_H__
#define EMP_SOFTSPOKEN_H__
#include <emp-tool/emp-tool.h>
#include "emp-ot/ot_extension/ot_extension.h"
#include "emp-ot/ot_extension/plane_check.h"
#include "emp-ot/base_ot/base_ot_select.h"
#include "emp-ot/common/cggm.h"
#include "emp-ot/ot_extension/softspoken/sfvole_butterfly.h"
#include "emp-ot/tuning.h"
#include <cstdint>
#include <cstring>
#include <memory>
#include <type_traits>

namespace emp { namespace softspoken {

// Conv: F_2-linear bit packing between the chunks' fields F_{2^{w_i}} and
// F_{2^128}. Bulk direction is one sse_trans_n128 of the plane buffer (see
// softspoken.cpp); the scalar inverse (Δ → the n slices α_i) is inlined at
// bootstrap_send_'s single use site.

// The chunk profile of SoftSpoken<k>. Δ splits into n = ceil(128 / k)
// sub-VOLEs, one per chunk of consecutive bits. The widths are even and as
// equal as possible: the first n_narrow<k>() chunks are k - 2 bits wide and
// the others k bits. A chunk of w bits costs 2^w PRG blocks per 128 COTs, so
// equal widths do the least work for a given n. Even widths keep every
// chunk's first bit even, so a base OT that runs OTs 2p and 2p + 1 as one OT
// (AESOPOT) always gets two adjacent levels of one tree. For k in {2, 4, 8,
// 16}, k divides 128 and every chunk is k bits wide.
template <int k>
constexpr bool supported_k() {
    return k == 2 || k == 4 || k == 8 || k == 10 || k == 12 || k == 14 ||
           k == 16;
}

template <int k>
constexpr int n_subvoles() {
    static_assert(supported_k<k>(),
                  "softspoken: k must be 2, 4, 8, 10, 12, 14 or 16");
    return (128 + k - 1) / k;
}

// Number of chunks k - 2 bits wide; they come first.
template <int k>
constexpr int n_narrow() {
    return (n_subvoles<k>() * k - 128) / 2;
}

// Width of chunk i.
template <int k>
constexpr int width(int i) {
    return i < n_narrow<k>() ? k - 2 : k;
}

// First bit of chunk i in Δ, which is also its first plane in a chunk's
// plane buffer. bit_offset<k>(n_subvoles<k>()) is 128.
template <int k>
constexpr int bit_offset(int i) {
    return i < n_narrow<k>()
               ? i * (k - 2)
               : n_narrow<k>() * (k - 2) + (i - n_narrow<k>()) * k;
}

// First leaf of chunk i's tree in the trees' concatenated leaves; the total
// at i = n_subvoles<k>().
template <int k>
constexpr int64_t leaf_offset(int i) {
    return i < n_narrow<k>()
               ? int64_t{i} << (k - 2)
               : (int64_t{n_narrow<k>()} << (k - 2)) +
                     (int64_t{i - n_narrow<k>()} << k);
}

// Call f with chunk i's width as a compile-time constant
// (std::integral_constant); a profile has at most two widths.
template <int k, class F>
inline void with_width(int i, F&& f) {
    if constexpr (n_narrow<k>() > 0) {
        if (i < n_narrow<k>()) {
            f(std::integral_constant<int, k - 2>{});
            return;
        }
    }
    f(std::integral_constant<int, k>{});
}

// Maximum chunk size (in bpr-blocks) the streaming pipeline emits.
constexpr int kMaxChunkBlocks = emp::tuning::softspoken_chunk_blocks_max;

// Per-k chunk size (in bpr-blocks). Values live in tuning.h.
template <int k>
constexpr int chunk_blocks_for() {
    return emp::tuning::softspoken_chunk_blocks<k>();
}

}}  // namespace emp::softspoken

namespace emp {

// SoftSpoken OT Extension — RandomCOT subclass.
// [REF] L. Roy, "SoftSpoken" (Crypto '22, eprint 2022/192).
//
// Templated on k, the width of the widest sub-VOLE: k ∈ {2, 4, 8, 10, 12, 14,
// 16}, with the chunk profile above. A COT costs n - 1 correction bits for
// n = ceil(128 / k) sub-VOLEs, and sum_i 2^{w_i} / 128 PRG blocks, at most
// about 2^k / k. Larger k sends less and computes more. Pre-instantiated for
// every supported k in softspoken.cpp.
//
// Pipeline + malicious-mode design lives in softspoken.cpp.
template <int k, int kChunkBlocks = softspoken::chunk_blocks_for<k>()>
class SoftSpoken : public OTExtension {
public:
    static constexpr int n = softspoken::n_subvoles<k>();
    static_assert(softspoken::bit_offset<k>(n) == 128,
                  "softspoken: the chunks must cover the 128 bits of Delta");

    // The base OT is DefaultBaseOT (base_ot_select.h) unless another is
    // passed as the fourth ctor arg.
    explicit SoftSpoken(int party, IOChannel* io_,
                          bool malicious = true,
                          std::unique_ptr<OT> base_ot = nullptr);
    ~SoftSpoken() override = default;

    // Spawn a lane: a clone that SHARES this (already-bootstrapped) instance's
    // checked VOLE material (leaves, alphas, Δ) but runs an INDEPENDENT COT
    // extension on `new_io`. Lets L lanes extend DISJOINT output ranges
    // concurrently on L channels (one COT instance's compute/transfer then
    // fills more cores).
    //
    // Each lane takes a fresh child of this instance's session id
    // (sid.derive()) and expands the shared leaves under session keys derived
    // from that id (session_key_), so every lane, a lane of a lane included,
    // is its own keystream domain; no caller-chosen value can repeat one.
    // Both parties must clone in the same order, which keeps their derive()
    // counters, and so the lanes' ids, in step. This parent, and every `new_io`, must
    // outlive the clone.
    std::unique_ptr<SoftSpoken> clone_lane(IOChannel* new_io) {
        const SessionID lane_sid = this->sid.derive();
        return std::unique_ptr<SoftSpoken>(
            new SoftSpoken(OTExtension::CloneInit{}, *this, new_io, lane_sid));
    }

    // Window streams. A window stream is a clone that, like a lane, shares
    // this (already-bootstrapped) instance's checked leaves and Δ and takes a
    // fresh child of its session id, but stays on this instance's channel and
    // extends only the widest chunks: the last window_chunks(min_bits) of
    // them, the fewest whose widths add up to at least min_bits. Its first
    // chunk gives the choice bits and each other chunk takes one correction
    // bit, so a window COT costs window_chunks(min_bits) - 1 bits instead of
    // n - 1.
    //
    // A window COT is correlated under Δ & window_mask(min_bits), which is
    // the window stream's Delta: M = K ⊕ u·Δ holds on bit 0 (the choice bit u,
    // as in every COT) and on the window, and both blocks are zero on every
    // other bit. The receiver lacks only the window's bits of its key, so a
    // window COT must never be hashed: the chosen-message and random-OT
    // wrappers refuse a window stream. What it gives is random COTs, with or
    // without the chosen-choice correction (send_cot / recv_cot).
    //
    // The window stream is an extension of its own: its session keys come
    // from its own session id, and it has its own begin / next / check / end,
    // counted plan and consistency check, with its own sacrificial chunk. Its
    // check covers its chunks only, and this instance's check never covers
    // them. Both parties must clone in the same order relative to their other
    // clones and with the same min_bits, and then draw from this instance and
    // from the window stream in one order, since the two share the channel
    // and its transcript. The channel must outlive the window stream. A
    // window stream has lanes (clone_lane) but no window streams of its own.
    std::unique_ptr<SoftSpoken> clone_window(int min_bits) {
        const SessionID window_sid = this->sid.derive();
        return std::unique_ptr<SoftSpoken>(
            new SoftSpoken(WindowInit{}, *this, window_sid, min_bits));
    }

    // The number of chunks a window of at least min_bits bits takes, or -1 if
    // the chunks above chunk 0 have fewer bits.
    static constexpr int window_chunks(int min_bits) {
        int bits = 0, c = 0;
        while (c < n - 1 && bits < min_bits) {
            bits += softspoken::width<k>(n - 1 - c);
            ++c;
        }
        return (min_bits >= 1 && bits >= min_bits) ? c : -1;
    }

    // The bits of Δ a window COT of at least min_bits bits is correlated
    // under: bit 0 and the window's chunks, which run up to bit 127.
    static constexpr block window_mask(int min_bits) {
        const int c = window_chunks(min_bits);
        const int o = c > 0 ? softspoken::bit_offset<k>(n - c) : 128;
        const uint64_t lo = o >= 64 ? 1 : ((~uint64_t{0} << o) | 1);
        const uint64_t hi = o >= 128 ? 0
                          : o >= 64  ? (~uint64_t{0} << (o - 64))
                                     : ~uint64_t{0};
        return makeBlock(hi, lo);
    }

    static constexpr int kChunkBlocks_value = kChunkBlocks;
    static constexpr int kChunkOTs          = kChunkBlocks * 128;
    int64_t chunk_size() const override { return kChunkOTs; }

    // Per-chunk extend (next()) traffic direction: the OT-sender role here is
    // recv-dominant (recv_block of the d_buf correction), the receiver send-
    // dominant. Callers that interleave the COT with a fixed-direction protocol
    // on the same sockets read this to place the send-dominant role on the
    // send channel. (Ferret is the opposite — its sender sends per tree.)
    static constexpr bool kSenderSendsOnExtend = false;

    // StreamingExtension lifecycle. Party-dispatches inline to the
    // private per-role helpers below — SoftSpoken's sender and receiver
    // paths share no per-stage work.
    using OTExtension::begin;
    void begin() override;
    void next(block* out) override;
    void end() override;

private:
    // Clone ctor (used by clone_lane): construct a FRESH object — leaving all
    // mutable base-class state at its default — then copy the parent's shared
    // checked material. Never copy-construct a clone (that would alias the
    // parent's leftover_/mitccrh/prg). Defined in softspoken.cpp.
    SoftSpoken(OTExtension::CloneInit, const SoftSpoken& parent,
               IOChannel* new_io, SessionID lane_sid);

    // Window ctor (used by clone_window): the clone ctor on the parent's
    // channel, then the window's chunks and Δ. Defined in softspoken.cpp.
    struct WindowInit {};
    SoftSpoken(WindowInit, const SoftSpoken& parent, SessionID window_sid,
               int min_bits);

    // The first chunk this stream extends; it extends chunks
    // [first_chunk_, n). 0 for a full stream, n - window_chunks(min_bits)
    // for a window stream.
    int first_chunk_ = 0;

    void expect_full_delta_(const char* message) const override {
        expecting(first_chunk_ == 0, message);
    }

    uint64_t session_ = 0;

    // The AES key under which session `s` expands the leaves: a public
    // function of this instance's session id and the session counter. A lane
    // has its own id, a child of its parent's, so the parent, every lane and
    // every session use distinct keys.
    block session_key_(uint64_t s) const {
        return RO("emp-ot:softspoken:session-key", this->sid.value())
                   .absorb(s).squeeze_block();
    }

    // COT-Sender (= VOLE-Receiver / PPRF-Receiver) state: chunk i's slice of
    // Δ, the point at which its tree is punctured.
    int alphas_[n] = {0};

    // The n trees' leaves, tree i at softspoken::leaf_offset<k>(i): whole on
    // the COT-receiver; on the COT-sender punctured at alphas_[i] and stored
    // permuted by it (leaf alphas_[i] ⊕ y at index y, the punctured one at
    // 0). The bootstrap builds them and its tree check rewrites them; after
    // that they are read-only and shared with every clone.
    std::shared_ptr<const BlockVec> leaves_;

    // Streaming session state.
    uint64_t cur_send_session_ = 0;
    uint64_t cur_recv_session_ = 0;
    int64_t cur_send_b0_ = 0;
    int64_t cur_recv_b0_ = 0;

    // Per-chunk scratch (lazily resized on first _next; reused across
    // chunks within and across sessions).
    BlockVec planes_chunk_;         // 128 * kChunkBlocks blocks
    BlockVec d_bufs_chunk_;         // (n - 1) * kChunkBlocks blocks

    // Malicious-mode subspace-VOLE consistency check (plane_check.h).
    PlaneCheck plane_check_;

    // Setup halves, lazy on first begin() per role.
    void bootstrap_send_();
    void bootstrap_recv_();
    void ensure_chunk_scratch_();

    // The bootstrap's public AES keys, from two children of this instance's
    // session id that both roles derive first thing in their bootstrap: the
    // cGGM tree keys (tree i is keyed at (0, i)) and the PPRF check key.
    struct BootstrapKeys {
        cggm::TreeKeys trees;
        block pprf_check;
    };
    BootstrapKeys bootstrap_keys_() {
        BootstrapKeys keys;
        keys.trees.reset(this->sid.derive().value());
        keys.pprf_check = this->sid.derive().value();
        return keys;
    }

    // Malicious-mode PPRF check (Roy '22 Fig. protpprfconsistency). It
    // rewrites the leaves in place.
    void pprf_check_send(block check_key, BlockVec& leaves);
    void pprf_check_recv(block check_key, BlockVec& leaves);
    // Per-chunk pipeline at arbitrary bs (1..kChunkBlocks). Called with
    // bs=kChunkBlocks from {send,recv}_next_, bs=1 from the sacrificial
    // chunk in {send,recv}_end_, and the rounded-up tail from
    // next_sized_tail_.
    void send_chunk_pipeline(block* out, int64_t bs);
    void recv_chunk_pipeline(block* out, int64_t bs);

    // Counted begin() can finish at SoftSpoken's native 128-COT unit instead
    // of materializing a complete public chunk.
    int64_t next_sized_tail_(block* out, int64_t requested) override;

    // Per-role bodies invoked from begin/next/end with inline
    // party-dispatch.
    void send_begin_();
    void send_next_(block* out);
    void send_end_();
    void recv_begin_();
    void recv_next_(block* out);
    void recv_end_();
};

extern template class SoftSpoken<2>;
extern template class SoftSpoken<4>;
extern template class SoftSpoken<8>;
extern template class SoftSpoken<10>;
extern template class SoftSpoken<12>;
extern template class SoftSpoken<14>;
extern template class SoftSpoken<16>;
// Bootstrap-sized chunk variant for Ferret::bootstrap_.
extern template class SoftSpoken<8, emp::tuning::softspoken_ferret_bootstrap_chunk_blocks>;

} // namespace emp
#endif
