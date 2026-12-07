// SoftSpoken OT Extension implementation. See header for the public
// interface; the rest of this file documents the design.
//
// ===== Protocol shape =====
//
// RandomCOT: after sfvole_sender_butterfly / sfvole_receiver_butterfly
// emit (u, V) and (W) respectively, the COT relation Conv(V[j]) ⊕
// Conv(W[j]) = u_canonical[j] · Δ holds at the full-block level. rcot()
// exposes this with the LSB-encoded choice convention (LSB(K) = 0,
// LSB(M) = u_canonical[j]). send_cot / recv_cot are inherited from
// RandomCOT, which adds the standard 1-bit-per-COT chosen-message
// correction wrapper.
//
// Δ has LSB=1 (forced by the base OTExtension ctor / set_delta).
// The LSB-encoded choice convention needs that bit to round-trip
// the COT relation correctly.
//
// ===== Per-k chunk-size rationale =====
//
// kChunkBlocks (chunk_blocks_for<k>() in the header; values live in
// tuning.h — 64 for k = 2 and 4 and 128 from k = 8 on, selected by
// per-arch sweeps; see tuning.h for the cache-pressure rationale).
//
// Ferret's bootstrap instantiates SoftSpoken<8, kChunkBlocks> with
// tuning::softspoken_ferret_bootstrap_chunk_blocks, sized so the smallest
// set's one-shot base-COT request (ferret_b9.M) fits in a single chunk
// instead of overshooting it by most of a default-size chunk and shipping
// unused PPRF planes over the wire.
//
// ===== Streaming pipeline =====
//
// begin / next / end (and the one-shot rcot wrapper from
// StreamingExtension::run) chunk the OT-output axis: each session
// gets a fresh key (session_key_); cur_*_b0_ tracks the per-session PRG
// counter offset (in bpr-blocks) consumed by previous next() calls
// so the keystream across chunks of one session matches one bulk
// PRG invocation.
//
// Per chunk:
//   1. For every sub-VOLE i ∈ [0, n), sfvole_*_butterfly at its width
//      w_i writes this chunk's u_canonical / v_planes (OT-receiver side)
//      or w_planes (OT-sender side), w_i planes from plane o_i on.
//   2. OT-receiver side batches the n-1 d_buf_i = u_canonical ⊕ u_i
//      vectors into one io->send_block; OT-sender side reads them
//      with io->recv_block and applies the per-bit XOR to w_planes_i.
//   3. LSB pinning: sub-VOLE 0's plane 0 is forced to 0 / u_canonical
//      on the two sides so bit_0 of every output block carries the
//      receiver's choice.
//   4. One sse_trans_n128 over the chunk-local plane buffer writes
//      bs*128 OT blocks.
//   5. Malicious mode: PlaneCheck folds the chunk's 128 planes.
//
// ===== Malicious mode =====
//
// Two checks compose to upgrade from semi-honest to malicious-secure
// (Roy '22 Fig. protpprfconsistency + protvoleconsistency):
//
//   (1) PPRF check, once at end of bootstrap_*_. The PPRF-sender (=
//       COT-receiver) commits to its leaves via an expanded SHA-256
//       digest + XOR t̂ over PRG'-expanded check material. The
//       PPRF-receiver reconstructs s'_{α_i} (the 2λ check material,
//       not the real leaf) from t̂ and the digest, verifying the
//       commitment without learning leaves[α_i]. Bounds the per-sub-
//       VOLE selective-abort leakage to affinesub(F_2^{w_i}) (Roy Prop.
//       pprfcheckattack). Over AESOPOT, which runs base OTs 2p and 2p+1
//       as one 1-out-of-4 OT, each two adjacent levels of a tree come
//       from one table that a malicious PPRF-sender need not build from
//       two binary tables. The check then accepts exactly the choices of
//       the pair whose entry agrees with the committed tree, which can be
//       any subset of the four (all but one, say), not only an affine
//       one. Details inline below at pprf_check_send / pprf_check_recv.
//
//   (2) Subspace VOLE check (Roy '22 Fig. 9), once per begin/next…/end
//       session; PlaneCheck in plane_check.h, shared with IKNP. Each
//       chunk's d_bufs are absorbed into the IOChannel FS transcript via
//       send_data / recv_data, and both sides then fold the chunk's 128
//       planes (after derandomization and the LSB pinning) under that
//       chunk's challenges. One 128-OT sacrificial chunk runs in *_end
//       before the receiver sends Ũ and the digest of its per-plane
//       folds, and the sender compares them with its own.
//
// ===== Window streams =====
//
// clone_window (softspoken.h) gives a second stream over the same checked
// leaves and on the same channel: the subspace VOLE of the window's chunks
// [first_chunk_, n) alone, which is Roy '22's construction with the
// repetition code of that length in place of length n. It runs the chunk
// pipeline above with these differences:
//
//   1. Only the window's chunks are expanded, under the window stream's own
//      session keys (its own session id), so its keystream never meets the
//      parent's or a lane's at the same counter, where a full and a window
//      chunk together would show the receiver the difference of their u.
//   2. u_canonical is the u of the window's first chunk, and the d_bufs are
//      those of its other chunks.
//   3. Pinning: plane 0 as in every stream; every other plane below the
//      window is zero on both sides.
//   4. PlaneCheck folds all 128 planes, the window's first chunk among them:
//      that chunk ties Ũ to the choice bits, and without it the receiver
//      could shift every corrected chunk by one common error and claim a Ũ
//      that matches.
//
// The window stream has its own PlaneCheck, and its end() its own sacrificial
// window chunk; the sender verifies under Δ restricted to bit 0 and the
// window. Its chunks never enter the parent's fold, nor the parent's its
// own: with window chunks added into the parent's per-plane sums, a receiver
// could shift the choice bits that the full COTs carry on the window's
// chunks, make up for it in the window chunks' Ũ, and pass under every Δ.

#include "emp-ot/ot_extension/softspoken/softspoken.h"
#include "emp-ot/ot_extension/softspoken/ss_bench_phases.h"
#include <algorithm>
#include <cstring>

namespace emp {

template <int k, int kChunkBlocks>
SoftSpoken<k, kChunkBlocks>::SoftSpoken(int party, IOChannel* io_, bool malicious,
                              std::unique_ptr<OT> base_ot)
    : OTExtension(party, io_, malicious,
                  base_ot ? std::move(base_ot)
                          : std::unique_ptr<OT>(new DefaultBaseOT(io_))) {
}

// Clone ctor (see softspoken.h clone_lane). A FRESH object via the CloneInit
// base ctor (no base OT, no Δ sample; all mutable streaming/COT state at its
// default), then take the parent's SHARED, checked material. The leaves are
// read-only once the parent's bootstrap pprf_check has rewritten them, so the
// clone shares them; the shared pointer keeps them alive for as long as any
// instance uses them (the caller still owns new_io).
template <int k, int kChunkBlocks>
SoftSpoken<k, kChunkBlocks>::SoftSpoken(OTExtension::CloneInit ci,
                              const SoftSpoken& parent,
                              IOChannel* new_io, SessionID lane_sid)
    : OTExtension(ci, parent.party, new_io, parent.malicious) {
    expecting(parent.setup_done, "clone_lane: parent not bootstrapped");
    leaves_ = parent.leaves_;
    first_chunk_ = parent.first_chunk_;   // a lane of a window stream is one
    for (int i = 0; i < n; ++i) alphas_[i] = parent.alphas_[i];
    this->Delta = parent.Delta;
    std::memcpy(this->delta_bool, parent.delta_bool, sizeof(this->delta_bool));
    // The lane's own sid, a fresh child of the parent's (clone_lane derived
    // it). Its malicious-check challenges and its session keys bind it.
    this->sid = lane_sid;
    this->sid_fixed_ = true;
    this->setup_done = true;              // clone skips bootstrap
    // Own malicious-check FS transcript on this lane's channel, guarded (as at
    // the end of bootstrap_send_ / bootstrap_recv_) so an already-FS-enabled
    // channel is idempotent, not a double-enable abort. send_first matches the
    // role, so both ends of the lane agree.
    if (this->malicious && !new_io->fs_enabled())
        new_io->enable_fs(this->is_ot_sender());
}

// Window ctor (see softspoken.h clone_window): a clone on the parent's own
// channel, turned into a window stream. Its Δ is the parent's on bit 0 and the
// window and zero elsewhere, which is the Δ its COTs are correlated under and
// the one its consistency check verifies; the receiver's stays zero.
template <int k, int kChunkBlocks>
SoftSpoken<k, kChunkBlocks>::SoftSpoken(WindowInit, const SoftSpoken& parent,
                                        SessionID window_sid, int min_bits)
    : SoftSpoken(OTExtension::CloneInit{}, parent, parent.io, window_sid) {
    expecting(parent.first_chunk_ == 0,
              "clone_window: a window stream has no window streams");
    const int c = window_chunks(min_bits);
    expecting(c >= 1,
              "clone_window: min_bits must be from 1 to the bits above chunk 0");
    first_chunk_ = n - c;
    const int o = softspoken::bit_offset<k>(first_chunk_);
    for (int p = 1; p < o; ++p) this->delta_bool[p] = false;
    this->Delta = this->Delta & window_mask(min_bits);
}

template <int k, int kChunkBlocks>
void SoftSpoken<k, kChunkBlocks>::bootstrap_send_() {
    this->fix_sid_();
    const BootstrapKeys keys = bootstrap_keys_();
    // α_i is chunk i's slice of Δ: w_i bits from bit o_i on (bit m of α_i =
    // delta_bool[o_i + m]), with w_i = width<k>(i) and o_i = bit_offset<k>(i).
    // α_i is the sub-VOLE's field element in F_{2^{w_i}}; the butterfly
    // indexes leaves[x] by it.
    //
    // The split-layout cGGM stores the leaf for path p at index
    // bit_reverse(p), so a path-p puncture holes storage slot
    // bit_reverse(p). We want the hole at storage slot α_i (so storage
    // index == field element and the butterfly needs no reordering), so
    // we drive the tree with path = bit_reverse(α_i). The base-OT choice
    // for level j (instance o_i + j-1, MSB-first) is then 1 − (path bit at
    // level j) = !bit_{j-1}(α_i). AESOPOT relies on this layout: every w_i
    // and o_i is even, so base OTs 2p and 2p+1 are two adjacent levels of
    // one tree.
    const int total = 128;
    // unsigned char (not bool) so .data() is contiguous one-byte-each
    // storage; the OT::recv signature still expects bool* so we
    // reinterpret_cast at the call boundary.
    default_init_vector<unsigned char> choices(total);
    for (int i = 0; i < n; ++i) {
        const int w = softspoken::width<k>(i);
        const int o = softspoken::bit_offset<k>(i);
        int alpha = 0;
        for (int m = 0; m < w; ++m)
            if (delta_bool[o + m]) alpha |= 1 << m;
        for (int j = 1; j <= w; ++j)
            choices[o + (j-1)] = !((alpha >> (j - 1)) & 1);
        alphas_[i] = alpha;
    }

    BlockVec received(total);
    base_ot->recv(received.data(),
                  reinterpret_cast<bool*>(choices.data()), total);

    // Reconstruct each sub-VOLE's punctured GGM tree under path =
    // bit_reverse(α_i); cggm::eval_receiver then fills leaves[x] for
    // x != α_i and pins leaves[α_i] (storage == field element) to zero.
    BlockVec leaves(static_cast<size_t>(softspoken::leaf_offset<k>(n)));
    block K_recv[k];
    for (int i = 0; i < n; ++i) {
        const int w = softspoken::width<k>(i);
        const int o = softspoken::bit_offset<k>(i);
        for (int j = 0; j < w; ++j) K_recv[j] = received[o + j];
        cggm::eval_receiver(w, (int)cggm::bit_reverse((uint32_t)alphas_[i], w),
                            K_recv, &leaves[softspoken::leaf_offset<k>(i)],
                            keys.trees.key(0, (uint64_t)i));
    }

    if (malicious) pprf_check_recv(keys.pprf_check, leaves);

    // Store tree i permuted by α_i, leaf α_i ⊕ y at index y, so that every
    // chunk's butterfly reads its leaves in one fixed order whatever Δ is
    // (sfvole_receiver_butterfly). XOR with α_i is one swap of the two halves
    // of every pair (y, y ⊕ 2^b) for each set bit b; each swap is masked, so
    // the stores and their order do not depend on α_i either. The punctured
    // leaf, zero, moves to index 0.
    for (int i = 0; i < n; ++i) {
        block* tree = &leaves[softspoken::leaf_offset<k>(i)];
        const int w = softspoken::width<k>(i);
        for (int b = 0; b < w; ++b) {
            const uint64_t m = uint64_t{0} - uint64_t((alphas_[i] >> b) & 1);
            const block mask = makeBlock(m, m);
            const int64_t step = int64_t{1} << b;
            for (int64_t y = 0; y < (int64_t{1} << w); ++y) {
                if (y & step) continue;
                const block t = (tree[y] ^ tree[y | step]) & mask;
                tree[y] = tree[y] ^ t;
                tree[y | step] = tree[y | step] ^ t;
            }
        }
    }
    leaves_ = std::make_shared<const BlockVec>(std::move(leaves));

    setup_done = true;
    // OT-sender is the FS send_first side (convention shared across
    // IKNP / SoftSpoken / Ferret). When ferret nests SoftSpoken it
    // has already enabled FS, so this is a no-op.
    if (malicious && !this->io->fs_enabled())
        this->io->enable_fs(/*send_first=*/is_ot_sender());
}

template <int k, int kChunkBlocks>
void SoftSpoken<k, kChunkBlocks>::bootstrap_recv_() {
    this->fix_sid_();
    const BootstrapKeys keys = bootstrap_keys_();
    // Build n GGM trees and ship the per-level XOR sums via base OT.
    // Each tree gets a fresh Δ and root from this instance's own PRG;
    // K0[h] = level-(h+1) left-side XOR-sum, K1[h] = K0[h] ⊕ Δ (leveled
    // correlation, paper §2.2). The trees are this side's secret: the
    // leaves, and so the corrections and the choice bits, follow from
    // them, so they must be fresh for every instance.
    BlockVec leaves(static_cast<size_t>(softspoken::leaf_offset<k>(n)));
    const int total = 128;
    BlockVec K0(total), K1(total);
    block K0_buf[k];
    for (int i = 0; i < n; ++i) {
        const int w = softspoken::width<k>(i);
        const int o = softspoken::bit_offset<k>(i);
        block Delta, root;
        this->prg.random_block(&Delta, 1);
        this->prg.random_block(&root, 1);
        // build_sender stores leaves in the split layout (leaf for path p
        // at index bit_reverse(p)); the sub-VOLE sender has no puncture and
        // its butterfly reads leaves[x] as field element x, matching the
        // receiver's storage==field-element convention (see bootstrap_send_).
        cggm::build_sender(w, Delta, root,
                           &leaves[softspoken::leaf_offset<k>(i)], K0_buf,
                           keys.trees.key(0, (uint64_t)i));
        for (int j = 0; j < w; ++j) {
            K0[o + j] = K0_buf[j];
            K1[o + j] = K0_buf[j] ^ Delta;
        }
    }
    base_ot->send(K0.data(), K1.data(), total);

    if (malicious) pprf_check_send(keys.pprf_check, leaves);
    leaves_ = std::make_shared<const BlockVec>(std::move(leaves));

    setup_done = true;
    if (malicious && !this->io->fs_enabled())
        this->io->enable_fs(/*send_first=*/is_ot_sender());
}

// =====================================================================
// Malicious-mode: PPRF consistency check (Roy '22 Fig. protpprfconsistency)
// =====================================================================
//
// Each cGGM leaf is expanded by PRG' into three blocks under a public
// AES key shared by both parties:
//   exp = aes_ctr_fill_dm<3>(0, &check_K, cGGM_leaf)   // CRH, 3λ output
//     exp[0]  -> the "real" leaf that downstream sfvole uses
//                (PRG'_1 in the paper); overwrites leaves_*_[y] in place.
//     exp[1:] -> s'_y, the 2λ check material (PRG'_0).
// The separation is the security-critical part: the receiver's t̂-based
// reconstruction below recovers only s'_{α_i}, not the real leaf, so
// the PPRF-Receiver still doesn't know leaves_*_[α_i] after the check.
//
// Per sub-VOLE i, the PPRF-Sender accumulates t̂_i = (⊕_y exp[1],
// ⊕_y exp[2]) and feeds every (exp[1], exp[2]) pair into a single
// global SHA-256 over (i, y) in fixed order. One rolling digest binds
// the sender across every tree at once (catches cross-tree swap
// attempts that per-tree digests would miss).
//
// The PPRF-Receiver expands every y ≠ α_i identically, accumulates
// the same XOR, reconstructs s'_{α_i} = t̂_i ⊕ ⊕_{y≠α_i} (exp[1],
// exp[2]), feeds the resulting 2^{w_i} × 2-block vector through its own
// rolling SHA-256, and compares.
//
// check_K is this instance's own key, a child of its session id
// (bootstrap_keys_). The receiver learns s'_{α_i} of a leaf it does not know,
// so a key shared across instances would let one evaluation of AES be tested
// against the missing leaves of all of them at once; under a per-instance key
// it reaches this instance's n trees only.

template <int k, int kChunkBlocks>
void SoftSpoken<k, kChunkBlocks>::pprf_check_send(block check_key,
                                                  BlockVec& leaves) {
    constexpr int kHashSize = Hash::DIGEST_SIZE;  // 32 B

    AES_KEY check_K;
    AES_set_encrypt_key(check_key, &check_K);

    // t̂_i ∈ {0,1}^{2λ}: 2-block XOR per sub-VOLE of the s'_y values.
    BlockVec t_buf(static_cast<size_t>(n) * 2);

    Hash hash;

    for (int i = 0; i < n; ++i) {
        block* leaves_i = &leaves[softspoken::leaf_offset<k>(i)];
        const int q = 1 << softspoken::width<k>(i);
        block tx = zero_block, ty = zero_block;
        for (int y = 0; y < q; ++y) {
            block exp[3];
            emp::aes_ctr_fill_dm<3>(exp, /*counter=*/0, &check_K, leaves_i[y]);
            leaves_i[y] = exp[0];          // real leaf for sfvole downstream
            tx = tx ^ exp[1];
            ty = ty ^ exp[2];
            hash.put(&exp[1], 2 * sizeof(block));
        }
        t_buf[(size_t)i * 2]     = tx;
        t_buf[(size_t)i * 2 + 1] = ty;
    }

    unsigned char digest[kHashSize];
    hash.digest(digest);

    this->io->send_block(t_buf.data(), n * 2);
    this->io->send_data(digest, kHashSize);
    this->io->flush();
}

template <int k, int kChunkBlocks>
void SoftSpoken<k, kChunkBlocks>::pprf_check_recv(block check_key,
                                                  BlockVec& leaves) {
    constexpr int kHashSize = Hash::DIGEST_SIZE;

    AES_KEY check_K;
    AES_set_encrypt_key(check_key, &check_K);

    BlockVec t_buf(static_cast<size_t>(n) * 2);
    unsigned char their_digest[kHashSize];
    this->io->recv_block(t_buf.data(), n * 2);
    this->io->recv_data(their_digest, kHashSize);

    Hash hash;

    // Per-tree scratch for s'_y values; we need a second pass per tree
    // to feed the global hash in (i, y) order, since s'_{α_i} only
    // becomes known after XOR-accumulating the rest.
    BlockVec s_buf(static_cast<size_t>(1 << k) * 2);

    for (int i = 0; i < n; ++i) {
        block* leaves_i = &leaves[softspoken::leaf_offset<k>(i)];
        const int q = 1 << softspoken::width<k>(i);
        block tx = zero_block, ty = zero_block;
        for (int y = 0; y < q; ++y) {
            if (y == alphas_[i]) continue;     // leaves[α] = zero_block, pinned
            block exp[3];
            emp::aes_ctr_fill_dm<3>(exp, /*counter=*/0, &check_K, leaves_i[y]);
            leaves_i[y] = exp[0];              // real leaf for sfvole downstream
            s_buf[(size_t)y * 2]     = exp[1];
            s_buf[(size_t)y * 2 + 1] = exp[2];
            tx = tx ^ exp[1];
            ty = ty ^ exp[2];
        }
        // Reconstructed s'_{α_i}. Receiver learns this 2λ value, but
        // PRG' security keeps the real leaf PRG'_1(cGGM_leaf_{α_i})
        // hidden — leaves[α_i] stays zero_block.
        s_buf[(size_t)alphas_[i] * 2]     = t_buf[(size_t)i * 2]     ^ tx;
        s_buf[(size_t)alphas_[i] * 2 + 1] = t_buf[(size_t)i * 2 + 1] ^ ty;

        hash.put(s_buf.data(), q * 2 * sizeof(block));
    }

    unsigned char our_digest[kHashSize];
    hash.digest(our_digest);
    expecting(std::memcmp(our_digest, their_digest, kHashSize) == 0,
              "SoftSpoken PPRF check failed");
}

// =====================================================================
// Streaming API
// =====================================================================
//
// Each {send,recv}_chunk_pipeline call processes one chunk of bs * 128 OTs:
// bs = kChunkBlocks from next(), ceil(r / 128) for a counted tail of r
// COTs, and 1 for the sacrificial end chunk. Internally:
//
//   * For every sub-VOLE i in [0, n), sfvole_*_butterfly produces this
//     chunk's u / v_planes (sender side, a.k.a. OT-receiver) or w_planes
//     (receiver side, a.k.a. OT-sender), via
//     the butterfly kernel — one session-shared fixed AES key, leaves
//     XORed in as plaintext tweaks. PRG counter offset = cur_*_b0_
//     (advances by `bs` per chunk within the session) so the keystream
//     slice across chunks of one session matches one bulk PRG invocation.
//
//   * The OT-receiver side (recv_chunk_pipeline) batches all n-1 d_buf_i
//     vectors of this chunk into one io->send_block call (saves
//     n-2 NetIO ops per chunk vs sub-VOLE-by-sub-VOLE sends). The
//     OT-sender side (send_chunk_pipeline) reads them with a matching
//     batched io->recv_block. Both bytes-on-the-wire orderings are
//     fixed: chunk 0's d_bufs (sub-VOLE 1..n-1 concatenated), then
//     chunk 1's, etc.
//
//   * After the chunk's planes are populated (and derand-applied on
//     the OT-sender side), one 128×(bs·128) sse_trans against the
//     chunk-local plane buffer writes `bs * 128` OT blocks to `out`
//     — the plane-major layout is exactly the row-major byte layout
//     sse_trans expects, so no gather scratch is needed. The LSB
//     convention is applied to the same chunk-local slice.
//
// Memory: the dominant inner-loop scratch is `planes_chunk_` of
// 128*kChunkBlocks blocks (one per plane and bpr-block); tuning.h sizes kChunkBlocks
// to keep it cache-resident while amortizing per-chunk setup.

template <int k, int kChunkBlocks>
void SoftSpoken<k, kChunkBlocks>::ensure_chunk_scratch_() {
    // The chunks cover the 128 planes (static_assert in the class).
    if (planes_chunk_.size() < static_cast<size_t>(128) * kChunkBlocks)
        planes_chunk_.resize(static_cast<size_t>(128) * kChunkBlocks);
    if constexpr (n > 1) {
        if (d_bufs_chunk_.size() < static_cast<size_t>(n - 1) * kChunkBlocks)
            d_bufs_chunk_.resize(static_cast<size_t>(n - 1) * kChunkBlocks);
    }
}

// StreamingExtension lifecycle: party-dispatch inline to the per-role
// helpers below. Sender and receiver paths share no per-stage work.
template <int k, int kChunkBlocks>
void SoftSpoken<k, kChunkBlocks>::begin() {
    this->enter_session_();
    if (this->is_ot_sender()) send_begin_();
    else                      recv_begin_();
}

template <int k, int kChunkBlocks>
void SoftSpoken<k, kChunkBlocks>::next(block* out) {
    this->expect_in_session_();
    if (this->is_ot_sender()) send_next_(out);
    else                      recv_next_(out);
    this->mark_chunk_unchecked_();
}

template <int k, int kChunkBlocks>
int64_t SoftSpoken<k, kChunkBlocks>::next_sized_tail_(block* out,
                                                      int64_t requested) {
    this->expect_in_session_();
    expecting(requested > 0 && requested <= kChunkOTs,
              "SoftSpoken: invalid sized-tail count");
    const int64_t bs = 1 + (requested - 1) / 128;
    if (this->is_ot_sender()) send_chunk_pipeline(out, bs);
    else                      recv_chunk_pipeline(out, bs);
    this->mark_chunk_unchecked_();
    return bs * 128;
}

template <int k, int kChunkBlocks>
void SoftSpoken<k, kChunkBlocks>::end() {
    this->expect_in_session_();
    if (this->can_close_checked_continuation_()) {
        this->mark_checked_continuation_closed_();
        this->exit_session_();
        return;
    }
    if (this->is_ot_sender()) send_end_();
    else                      recv_end_();
    this->mark_chunks_checked_();
    this->exit_session_();
}

template <int k, int kChunkBlocks>
void SoftSpoken<k, kChunkBlocks>::send_begin_() {
    if (!setup_done) bootstrap_send_();
    cur_send_session_ = session_++;
    cur_send_b0_ = 0;
    if (malicious) plane_check_.reset();
    EMP_SS_PHASE_RESET(send);
}

template <int k, int kChunkBlocks>
void SoftSpoken<k, kChunkBlocks>::send_end_() {
    if (malicious) {
        // Sacrificial 128-OT chunk: its random choice bits mask Ũ. Run at
        // bs=1 directly (not through send_next_, which would compute a full
        // kChunkOTs).
        block scratch[128];
        send_chunk_pipeline(scratch, /*bs=*/1);
        expecting(plane_check_.verify(this->io, this->sid.value(),
                                      this->delta_bool),
                  "SoftSpoken subspace VOLE check failed");
    }
    EMP_SS_PHASE_REPORT(send);
}

template <int k, int kChunkBlocks>
void SoftSpoken<k, kChunkBlocks>::send_next_(block* out) {
    send_chunk_pipeline(out, /*bs=*/kChunkBlocks);
}

template <int k, int kChunkBlocks>
void SoftSpoken<k, kChunkBlocks>::send_chunk_pipeline(block* out, int64_t bs) {
    const int64_t b0 = cur_send_b0_;             // PRG counter offset
    // The chunks this stream extends: all n, or a window stream's.
    const int lo = first_chunk_;

    ensure_chunk_scratch_();
    block* w_planes_chunk = planes_chunk_.data();
    block* d_bufs = d_bufs_chunk_.data();

    // One session AES key, scheduled once per chunk and shared across every
    // sub-VOLE's butterfly (the session is constant within a chunk). It derives
    // from this instance's sid (session_key_), so each lane is an independent
    // keystream domain over the shared leaves.
    AES_KEY session_K;
    AES_set_encrypt_key(session_key_(cur_send_session_), &session_K);

    // Compute every sub-VOLE's contribution to this chunk's w_planes.
    {
        EMP_SS_PHASE(send, butterfly);
        const block* leaves = leaves_->data();
        for (int i = lo; i < n; ++i) {
            block* w_i = w_planes_chunk + softspoken::bit_offset<k>(i) * bs;
            const block* leaves_i = leaves + softspoken::leaf_offset<k>(i);
            softspoken::with_width<k>(i, [&](auto w) {
                softspoken::sfvole_receiver_butterfly<decltype(w)::value>(
                    leaves_i, &session_K, b0, bs, w_i);
            });
        }
    }

    // Pull this chunk's batched d_bufs (one vector of bs blocks per chunk
    // after the stream's first).
    if (n - lo > 1) {
        const int64_t total_d_blocks = (int64_t)(n - lo - 1) * bs;
        {
            EMP_SS_PHASE(send, io);
            this->io->recv_block(d_bufs, total_d_blocks);
        }
        // d_bufs are now absorbed into the IOChannel FS transcript via
        // recv_block → recv_data; the matching send side absorbs the
        // same bytes via send_data, so both sides' PlaneCheck::fold draws
        // the same challenges.
        EMP_SS_PHASE(send, derand);
        for (int i = lo + 1; i < n; ++i) {
            block* w_i = w_planes_chunk + softspoken::bit_offset<k>(i) * bs;
            const block* d_i = d_bufs + (i - lo - 1) * bs;
            // Sub-space VOLE derandomization: for each set bit b of
            // alpha_i, XOR d_i into plane b. Mirrors the sender's
            // d_i = u_canonical ^ u_temp_i contribution. Masked, not
            // branched, so the work does not depend on alpha_i.
            for (int b = 0; b < softspoken::width<k>(i); ++b) {
                const uint64_t m =
                    uint64_t{0} - uint64_t((alphas_[i] >> b) & 1);
                const block mask = makeBlock(m, m);
                block* plane = w_i + b * bs;
                for (int64_t j = 0; j < bs; ++j)
                    plane[j] = plane[j] ^ (d_i[j] & mask);
            }
        }
    }

    {
        EMP_SS_PHASE(send, transpose);
        // LSB convention (IKNP-style construction): force sub-VOLE 0's plane
        // 0 to zero, so after Conv bit_0 of every output block is zero.
        // Mirrored on the receiver side by V_0[0] := u_canonical. The COT
        // relation V ⊕ W = u_canonical · α at bit 0 (where bit_0(α_0) = 1
        // is forced by Δ's LSB) then holds trivially: 0 ⊕ u_canonical =
        // u_canonical. The fold work for sub-VOLE 0 plane 0 above is wasted;
        // skipping it would split the sfvole API.
        std::memset(w_planes_chunk, 0, sizeof(block) * bs);
        // A window chunk leaves the planes below the window unwritten: zero
        // them (plane 0 among them, as above).
        if (lo > 0)
            std::memset(w_planes_chunk, 0,
                        sizeof(block) * softspoken::bit_offset<k>(lo) * bs);

        // Transpose 128 × (bs*128) bit-matrix → bs*128 output blocks.
        // w_planes_chunk's plane-major layout is exactly the row-major
        // byte layout sse_trans_n128 consumes.
        sse_trans_n128(out, w_planes_chunk, /*ncols=*/bs * 128);
    }

    if (malicious) {
        EMP_SS_PHASE(send, combine);
        plane_check_.fold(this->io, this->sid.value(), w_planes_chunk, bs);
    }

    EMP_SS_PHASE_OTS(send, bs * 128);
    cur_send_b0_ += bs;
}

template <int k, int kChunkBlocks>
void SoftSpoken<k, kChunkBlocks>::recv_begin_() {
    if (!setup_done) bootstrap_recv_();
    cur_recv_session_ = session_++;
    cur_recv_b0_ = 0;
    if (malicious) plane_check_.reset();
    EMP_SS_PHASE_RESET(recv);
}

template <int k, int kChunkBlocks>
void SoftSpoken<k, kChunkBlocks>::recv_end_() {
    if (malicious) {
        // Mirror the sender's sacrificial chunk at bs=1, then send Ũ and
        // the digest. Must run before the io->flush() below so the check
        // bytes go out with the sacrificial chunk's corrections (above
        // k = 8 those are flushed on their own just before).
        block scratch[128];
        recv_chunk_pipeline(scratch, /*bs=*/1);
        plane_check_.send(this->io, this->sid.value());
    }
    // Flush any d_buf bytes still buffered in NetIO so the peer's
    // matching recv_next_ can complete.
    this->io->flush();
    this->stream_flushed_();
    EMP_SS_PHASE_REPORT(recv);
}

template <int k, int kChunkBlocks>
void SoftSpoken<k, kChunkBlocks>::recv_next_(block* out) {
    recv_chunk_pipeline(out, /*bs=*/kChunkBlocks);
}

template <int k, int kChunkBlocks>
void SoftSpoken<k, kChunkBlocks>::recv_chunk_pipeline(block* out, int64_t bs) {
    const int64_t b0 = cur_recv_b0_;
    // The chunks this stream extends: all n, or a window stream's.
    const int lo = first_chunk_;

    ensure_chunk_scratch_();
    block* v_planes_chunk = planes_chunk_.data();
    block* d_bufs = d_bufs_chunk_.data();

    // u_canonical / u_temp stay on the stack — kChunkBlocks blocks each
    // (16 KB at kChunkBlocks=1024). Default 8 MB main-thread stack and
    // typical thread stacks (256 KB+) handle the 32 KB pair comfortably;
    // the inner loop benefits from the buffers being reliably hot.
    block u_canonical[kChunkBlocks];   // the stream's first chunk's u
    block u_temp[kChunkBlocks];        // each later chunk's

    // One session AES key, scheduled once per chunk and shared across every
    // sub-VOLE's butterfly (the session is constant within a chunk); see
    // session_key_.
    AES_KEY session_K;
    AES_set_encrypt_key(session_key_(cur_recv_session_), &session_K);

    // The stream's first chunk (chunk 0, or a window's first) produces
    // u_canonical and has no d_buf. The loop over the later ones
    // interleaves each butterfly with its d_buf_i = u_canonical ⊕ u_temp
    // build; the phase timer bills both to `butterfly` (the XOR is a small
    // fraction of the loop; the standalone kernel bench separates them if
    // needed).
    {
        EMP_SS_PHASE(recv, butterfly);
        const block* leaves = leaves_->data();
        softspoken::with_width<k>(lo, [&](auto w) {
            softspoken::sfvole_sender_butterfly<decltype(w)::value>(
                leaves + softspoken::leaf_offset<k>(lo), &session_K, b0, bs,
                u_canonical,
                v_planes_chunk + softspoken::bit_offset<k>(lo) * bs);
        });

        // For each later i: produce u_temp and v_i, then
        // d_buf_i = u_canonical ⊕ u_temp.
        for (int i = lo + 1; i < n; ++i) {
            block* v_i = v_planes_chunk + softspoken::bit_offset<k>(i) * bs;
            const block* leaves_i = leaves + softspoken::leaf_offset<k>(i);
            softspoken::with_width<k>(i, [&](auto w) {
                softspoken::sfvole_sender_butterfly<decltype(w)::value>(
                    leaves_i, &session_K, b0, bs, u_temp, v_i);
            });
            block* d_i = d_bufs + (i - lo - 1) * bs;
            xorBlocks_arr(d_i, u_canonical, u_temp, bs);
        }
    }

    // One batched send: bs blocks per chunk after the stream's first.
    if (n - lo > 1) {
        const int64_t total_d_blocks = (int64_t)(n - lo - 1) * bs;
        // send_block → send_data absorbs d_bufs into the IOChannel FS
        // transcript; the matching OT-sender's recv_block does the same,
        // so both sides' PlaneCheck::fold draws the same challenges.
        EMP_SS_PHASE(recv, io);
        this->io->send_block(d_bufs, total_d_blocks);
        // Above k = 8 a chunk takes many PRG blocks per byte it sends, so
        // the byte cadence of stream_sent_ would hold several chunks back
        // while the peer, which needs them to go on, idles. Flush every
        // chunk there instead.
        if constexpr (k > 8) {
            this->io->flush();
            this->stream_flushed_();
        } else {
            this->stream_sent_(total_d_blocks * (int64_t)sizeof(block));
        }
    }

    {
        EMP_SS_PHASE(recv, transpose);
        // LSB convention (IKNP-style construction): pin sub-VOLE 0's plane
        // 0 to u_canonical, so after Conv bit_0(out[j]) = bit_j(u_canonical)
        // = receiver's intrinsic choice bit. Mirrored on the sender side
        // by W_0[0] := 0. The fold work for sub-VOLE 0 plane 0 above is
        // wasted; skipping it would split the sfvole API. A window chunk
        // leaves the planes below the window unwritten: zero them first.
        if (lo > 0)
            std::memset(v_planes_chunk, 0,
                        sizeof(block) * softspoken::bit_offset<k>(lo) * bs);
        std::memcpy(v_planes_chunk, u_canonical, sizeof(block) * bs);

        // Transpose 128 × (bs*128) bit-matrix → bs*128 output blocks.
        sse_trans_n128(out, v_planes_chunk, /*ncols=*/bs * 128);
    }

    if (malicious) {
        EMP_SS_PHASE(recv, combine);
        plane_check_.fold(this->io, this->sid.value(), v_planes_chunk, bs);
    }

    EMP_SS_PHASE_OTS(recv, bs * 128);
    cur_recv_b0_ += bs;
}

template class SoftSpoken<2>;
template class SoftSpoken<4>;
template class SoftSpoken<8>;
template class SoftSpoken<10>;
template class SoftSpoken<12>;
template class SoftSpoken<14>;
template class SoftSpoken<16>;
// Bootstrap-sized chunk variant for Ferret::bootstrap_.
template class SoftSpoken<8, emp::tuning::softspoken_ferret_bootstrap_chunk_blocks>;

} // namespace emp
