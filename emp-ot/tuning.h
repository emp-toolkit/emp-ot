#ifndef EMP_OT_TUNING_H__
#define EMP_OT_TUNING_H__

#include "emp-tool/emp-tool.h"
#include <limits>

// Single source of truth for emp-ot's tunable performance parameters
// and LPN security parameters. Every consumer (IKNP, SoftSpoken,
// Ferret, cGGM, Lpn, COT chosen-input wrapper) reads its knob
// from here.
//
// LPN security parameters live here too — they're not pure perf, but
// they're the most-tuned knobs in the codebase, and keeping them next
// to the perf knobs makes "what changes if I bump this" easier to see.
//
// ===== Per-build-directory overrides (the `tune` target) =====
//
// LOCAL-class knobs — scheduling/layout only, output- and wire-invariant,
// so parties may differ freely (see docs/performance-tuning.md for the
// LOCAL / AGREEMENT / SECURITY classification) — are macro-guarded when
// managed by the auto-tuner, and may then be overridden by a generated
// tuning_local.h. Fixed LOCAL policies are plain constexpr with an
// explicit rationale. The override header lives in the BUILD directory
// (<build>/tuning-include/emp-ot/tuning_local.h): CMake creates a canonical
// marked stub at configure time; the `tune` tool overwrites it with
// provenance comments, `tune-clean` restores the stub, and `install` ships the file
// the library objects were compiled with. Every build directory owns its
// tuning state; a source-tree tuning_local.h is not read by CMake
// builds. AGREEMENT and SECURITY knobs are plain
// constexpr, with no macro guard: tuning_local.h has no channel to reach
// them. test_tuning_invariance asserts the output-invariance of every
// guarded knob at its extreme candidate values.
#if __has_include("emp-ot/tuning_local.h")
#include "emp-ot/tuning_local.h"
#endif

namespace emp {

// Number of base COTs consumed by Ferret's malicious chi-fold
// consistency check. Fixed at 128 because the chi-fold packs into
// one F_{2^128} block. Structural, not tunable, but lives here
// because PrimalLPNParameter's constexpr ctor folds it into M.
inline constexpr int kConsistCheckCotNum = 128;

// Ferret LPN-parameter bundle. Pre-computed `k`, `M`, and
// `refill_trees` are derived from (t, logk, tree_depth) so the
// hot-path code doesn't recompute them.
class PrimalLPNParameter { public:
    int64_t t = 0, logk = 0, tree_depth = 0;
    int64_t k = 0;            // = 1 << logk (power of 2 by construction;
                              // Lpn samples `(*r) & (k-1)` with no fold).
    int64_t M = 0;            // base COTs per round = k + t*tree_depth + 128
    int64_t refill_trees = 0; // = ceil(M / 2^tree_depth); the round's last
                              // refill_trees trees write next round's bases.
    constexpr PrimalLPNParameter() = default;
    constexpr PrimalLPNParameter(int64_t t_, int64_t logk_, int64_t tree_depth_)
        : t(t_), logk(logk_), tree_depth(tree_depth_) {
        // Guard every derived-value operation before evaluating it. Calls to
        // expecting(false, ...) are skipped for valid constant evaluation, so
        // the shipped presets remain constexpr while malformed runtime input
        // fails before a shift or signed multiplication can be undefined.
        if (t <= 0)
            expecting(false, "PrimalLPNParameter: t must be positive");
        if (logk < 0 || logk > 30)
            expecting(false,
                      "PrimalLPNParameter: logk must be in [0, 30]");
        // Depth >= 2: see validate_primal_lpn_parameter.
        if (tree_depth < 2 || tree_depth > 30)
            expecting(false,
                      "PrimalLPNParameter: tree_depth must be in [2, 30]");

        constexpr int64_t max_i64 = std::numeric_limits<int64_t>::max();
        k = int64_t{1} << logk;
        const int64_t m_fixed = k + kConsistCheckCotNum;
        if (t > (max_i64 - m_fixed) / tree_depth)
            expecting(false, "PrimalLPNParameter: M overflows int64_t");
        M = m_fixed + t * tree_depth;

        const int64_t chunk = int64_t{1} << tree_depth;
        if (M > max_i64 - (chunk - 1))
            expecting(false,
                      "PrimalLPNParameter: refill rounding overflows int64_t");
        refill_trees = (M + chunk - 1) / chunk;
        if (refill_trees <= 0 || refill_trees >= t)
            expecting(false,
                      "PrimalLPNParameter: no user-output trees per round");
        if (t > max_i64 / chunk)
            expecting(false,
                      "PrimalLPNParameter: round output size overflows int64_t");
    }
};

// Runtime validation for user-supplied parameter bundles. The constexpr
// constructor keeps the shipped presets usable at compile time; protocol
// constructors call this before allocating, shifting, or narrowing `k` to the
// LPN kernel's int mask.
inline void validate_primal_lpn_parameter(const PrimalLPNParameter &p) {
    constexpr int64_t max_i64 = std::numeric_limits<int64_t>::max();
    expecting(p.t > 0, "PrimalLPNParameter: t must be positive");
    expecting(p.logk >= 0 && p.logk <= 30,
              "PrimalLPNParameter: logk must be in [0, 30]");
    const int64_t expected_k = int64_t{1} << p.logk;
    expecting(p.k == expected_k,
              "PrimalLPNParameter: inconsistent k/logk");
    // The cGGM applies its leaf-LSB mask (the COT choice-bit convention)
    // only from depth 2 on, so a depth-1 tree would break that convention.
    expecting(p.tree_depth >= 2 && p.tree_depth <= 30,
              "PrimalLPNParameter: tree_depth must be in [2, 30]");
    const int64_t chunk = int64_t{1} << p.tree_depth;
    const int64_t m_fixed = p.k + kConsistCheckCotNum;
    expecting(p.t <= (max_i64 - m_fixed) / p.tree_depth,
              "PrimalLPNParameter: M overflows int64_t");
    const int64_t expected_M =
        m_fixed + p.t * p.tree_depth;
    expecting(p.M == expected_M,
              "PrimalLPNParameter: inconsistent M");
    expecting(p.M <= max_i64 - (chunk - 1),
              "PrimalLPNParameter: refill rounding overflows int64_t");
    const int64_t expected_refill = (p.M + chunk - 1) / chunk;
    expecting(p.refill_trees == expected_refill,
              "PrimalLPNParameter: inconsistent refill_trees");
    expecting(p.refill_trees > 0 && p.refill_trees < p.t,
              "PrimalLPNParameter: no user-output trees per round");
    expecting(p.t <= max_i64 / chunk,
              "PrimalLPNParameter: round output size overflows int64_t");
}

namespace tuning {

// ===== Streaming OT extensions (IKNP, SoftSpoken) =====
// LOCAL scheduling policy (fixed, not auto-tuned): bytes of per-chunk
// correction an IKNP / SoftSpoken OT-receiver sends from next() before it
// flushes. Its next() ends in sends but does not flush, and NetIO holds those
// bytes until its 1 MiB stream buffer fills, so the OT-sender's next() would
// wait for that much production. A flush at this threshold bounds the wait at
// one socket write per threshold. It changes only flush timing, not
// transcript order or bytes. SoftSpoken above k = 8 flushes every chunk
// instead: a chunk there takes long for the few bytes it sends.
inline constexpr int64_t ot_extension_stream_flush_bytes = 128 * 1024;

// ===== IKNP =====
// Chunk size in OTs per IKNP::next() call. Must be a multiple of
// 128 (one IKNP matrix row's worth) and a multiple of the F_{2^128}
// gadget packing (128 OTs → one packed element).
inline constexpr int64_t iknp_chunk_ots = 2048;

// ===== COT chosen-input wrapper (emp-ot/ot.h) =====
// LOCAL (pinned, not tuner-managed): MITCCRH tile size — this many OT
// outputs hashed per MITCCRH call inside COT::send / COT::recv / send_rot /
// recv_rot (hash_pair on the sender, hash on the receiver). 8 keeps round-keys +
// plaintexts register-resident on x86 AVX-512 and aarch64 NEON. LOCAL
// because MITCCRH keys derive from the running gid (bucketed by
// ReuseShift), so the OT-index -> key map and the pad byte stream are
// identical for every power-of-two tile; only the call granularity changes
// (test_tuning_invariance asserts this). A MITCCRH call runs under one
// key, so the tile is at most 2^ReuseShift = 8. Pinned: no measured host
// has beaten the default beyond noise (the `tune` target still sweeps it for
// the record).
inline constexpr int64_t cot_chosen_input_tile = 8;

// ===== cGGM tree expand (emp-ot/common/cggm.h) =====
// LOCAL (tunable). In-register tile for the children-from-parents step.
// Consumers read cggm_tile(); the per-arch selection AND any per-machine
// override resolve here, invisibly to them.
// VAES-512: 32 lands two CCRH::H tiles on the AES interleaved path (relies on
// aes.hpp's apply_grouped emitting <=4-tile groups); a sweep on Intel Granite
// Rapids and AMD Zen 5 picks 32 over 16 at production depths d>=12. Larger
// tiles help Zen 5 further but regress Granite Rapids, so 32 is the cross-x86
// optimum. aarch64 is flat across 4..64 (within noise), so it uses 4.
#ifndef EMP_TUNE_CGGM_TILE
#define EMP_TUNE_CGGM_TILE 0   // 0 = use the per-arch default
#endif
// Shipped per-arch defaults (the tuner compares candidates against this).
constexpr int cggm_tile_arch_default() {
#if EMP_HAS_VAES512
    return 32;
#elif EMP_HAS_VAES256
    return 32;
#else
    return 4;
#endif
}
// The knob consumers read.
constexpr int cggm_tile() {
    return (EMP_TUNE_CGGM_TILE > 0) ? EMP_TUNE_CGGM_TILE
                                    : cggm_tile_arch_default();
}

// ===== Multi-point gadget preparation (emp-ot/common/mp_gadget.h) =====
// LOCAL scheduling policy (fixed, not auto-tuned): maximum trees whose
// malicious-mode corrections may be buffered between flushes. The useful
// value depends on two-party transport buffering and latency, which the
// single-process tuner cannot model; keep one conservative cross-platform
// policy here. It changes only flush timing, not transcript order or bytes.
inline constexpr int64_t mp_gadget_flush_trees = 128;

// ===== SoftSpoken =====
// LOCAL (tunable): sfvole butterfly tile T — the j-axis (PRG counter)
// width each fuse call keeps in registers. Larger T = more independent
// AES streams in flight (covers aesenc latency on multi-pipe parts) but
// a bigger basic block + register working set. Measured optima diverge
// by vendor AND by k — hence per-machine, per-k knobs, never a default
// change. NOTE: the `tune` target emits only the k=8 and wide knobs; at
// k<=4 the e2e optimum is dominated by two-party chunk scheduling that no
// single-process sweep can rank (verified misses in both directions),
// so K2/K4 are manual-only — see docs/performance-tuning.md.
// Candidates must keep T % AesLane width == 0 (8/16/32 are safe on
// every tier).
#ifndef EMP_TUNE_SFVOLE_TILE_K2
#define EMP_TUNE_SFVOLE_TILE_K2 8
#endif
#ifndef EMP_TUNE_SFVOLE_TILE_K4
#define EMP_TUNE_SFVOLE_TILE_K4 8
#endif
#ifndef EMP_TUNE_SFVOLE_TILE_K8
#define EMP_TUNE_SFVOLE_TILE_K8 8
#endif
// Sub-VOLEs wider than 8 bits (SoftSpoken<k> for k >= 10) run the grouped
// kernel, which repeats the k = 8 tile over groups of 256 leaves; the
// `tune` target scores its tile on SoftSpoken<12>'s chunks.
#ifndef EMP_TUNE_SFVOLE_TILE_WIDE
#define EMP_TUNE_SFVOLE_TILE_WIDE 8
#endif
template <int k>
constexpr int sfvole_tile() {
    if constexpr (k <= 2)      return EMP_TUNE_SFVOLE_TILE_K2;
    else if constexpr (k <= 4) return EMP_TUNE_SFVOLE_TILE_K4;
    else if constexpr (k <= 8) return EMP_TUNE_SFVOLE_TILE_K8;
    else                       return EMP_TUNE_SFVOLE_TILE_WIDE;
}

// AGREEMENT (not tunable): per-chunk size in 128-block units;
// chunk_ots = N * 128.
// Larger N = more in-register AES pipeline depth, but more L1
// pressure on the plane buffer.
// kChunkBlocks: per-chunk plane buffer is `128 * kChunkBlocks * 16 B`
// (128 KB at kcb=64, 256 KB at kcb=128, ..., 2 MB at kcb=1024). The sweet
// spot keeps the plane L1/L2-resident while still amortizing per-chunk
// setup (FS digest, malicious VW, butterfly key schedule). Values below
// are selected from local aarch64 and AWS x86_64 sweeps across k x mode.
template <int k>
constexpr int softspoken_chunk_blocks() {
    if constexpr (k <= 2)      return  64;
    else if constexpr (k <= 4) return  64;
    else                       return 128;
}
// Compile-time cap for the chunk-blocks template parameter. Sizes
// scratch buffers that get reused across chunks.
inline constexpr int softspoken_chunk_blocks_max = 1024;
// When SoftSpoken is nested inside Ferret's bootstrap it serves the
// smallest set's base-COT request (ferret_b9.M). The default chunk would
// overshoot that request by most of a chunk and ship unused PPRF planes,
// so the bootstrap uses its own chunk size, defined below after the
// parameter sets (softspoken_ferret_bootstrap_chunk_blocks).

// ===== Ferret =====
// Bootstrap nesting threshold: if param.M > this * ferret_b9.M, supply
// the round via a nested ferret_b9 instance (which itself runs
// SoftSpoken against its own small M) instead of running SoftSpoken
// directly against the larger param.M.
inline constexpr int ferret_bootstrap_nest_factor = 2;

// ===== Ferret LPN parameters =====
// SECURITY (not tunable). PrimalLPNParameter(t, logk, tree_depth) fixes
// a primal regular-LPN instance per round: dimension k = 2^logk (the LPN
// table, 16·k bytes), N = t·2^tree_depth samples, noise weight t with one
// noisy coordinate per block of 2^tree_depth. Estimates for every counted
// attack in docs/lpn-security.md — the lpnestimator.com routines, the XFL
// and WXL algorithms of Furue–Aikawa (eprint 2026/2470), WXL over the sparse
// rows of this 10-local matrix, and elimination on the samples inside a
// peeled coordinate subset — exceed the 128-bit target in both the binary
// instance (Ferret / SilentFerret) and the large-field instances (FpVOLE,
// and F2kVOLE with its per-entry GF(2^128) coefficients). A mixed-row
// The mixed-row Sparse WXL estimate keeps b12 and b13 above the nominal
// 141-bit selection margin; see docs/lpn-security.md before changing these
// sets.
// The family keeps logk − tree_depth = 7. Correction traffic is tree_depth·128 /
// 2^tree_depth bits per LPN output, slightly more per user COT because
// the refill trees are not user-visible; t mainly sets the round size. The
// family stops at the 16 MiB table: a 32 MiB table falls off the
// 32 MiB-per-CCX L3 of Zen 5. Derivation and attack costs: README "LPN
// security" and docs/lpn-security.md. Both parties must use the same set —
// it shapes the transcript.
//                                                                 table     N per round
inline constexpr PrimalLPNParameter ferret_b13 = PrimalLPNParameter(4400, 20, 13); // 16 MiB  36,044,800
inline constexpr PrimalLPNParameter ferret_b12 = PrimalLPNParameter(4100, 19, 12); //  8 MiB  16,793,600 (default)
inline constexpr PrimalLPNParameter ferret_b11 = PrimalLPNParameter(3800, 18, 11); //  4 MiB   7,782,400
inline constexpr PrimalLPNParameter ferret_b10 = PrimalLPNParameter(2800, 17, 10); //  2 MiB   2,867,200
inline constexpr PrimalLPNParameter ferret_b9  = PrimalLPNParameter(2400, 16,  9); //  1 MiB   1,228,800

// AGREEMENT (not tunable): SoftSpoken chunk for Ferret's direct
// bootstrap, in 128-OT blocks — the smallest set's base-COT request
// rounded up to whole blocks, so ferret_b9 bootstraps in one chunk with
// under one block to spare (ferret_b10, the other set below the nesting
// threshold, takes two).
inline constexpr int softspoken_ferret_bootstrap_chunk_blocks =
    static_cast<int>((ferret_b9.M + 127) / 128);
static_assert(softspoken_ferret_bootstrap_chunk_blocks <= softspoken_chunk_blocks_max);

// ===== LPN encoder (Lpn) =====
// SECURITY (not tunable): XOR positions per LPN output (the "d" of
// LPN(n, k, d)).
inline constexpr int lpn_d = 10;
// LOCAL (tunable, with a divisibility contract): compute_slice batch
// size — outputs produced per AES-PRG inner batch. Larger = more
// in-flight kk loads pipelined, but pushes kk farther from the
// load-queue sweet spot. Output-identical across values ONLY when the
// batch divides every production fold length (Ferret/sVOLE lengths are
// 2^tree_depth, so powers of two <= 2^9 are safe; the candidate set
// {16, 32, 64} also keeps M*d divisible by 4, i.e. no per-batch
// randomness waste). test_tuning_invariance enforces both properties.
#ifndef EMP_TUNE_LPN_BATCH_M
#define EMP_TUNE_LPN_BATCH_M 32
#endif
inline constexpr int lpn_batch_m = EMP_TUNE_LPN_BATCH_M;
// The contract, checked: any power of two in [4, 512] folds the same matrix,
// so parties built with different values still agree.
static_assert(lpn_batch_m >= 4 && lpn_batch_m <= 512 &&
                  (lpn_batch_m & (lpn_batch_m - 1)) == 0,
              "EMP_TUNE_LPN_BATCH_M must be a power of two in [4, 512]");

}  // namespace tuning
}  // namespace emp

#endif  // EMP_OT_TUNING_H__
