// Output-invariance of every LOCAL-class knob that the `tune` target sweeps
// (see tuning.h "Per-build-directory overrides"). For each knob, run
// the same computation at the extreme candidate values and assert
// bit-identical results — a knob that shapes outputs (and therefore
// the transcript) is AGREEMENT/SECURITY-class and must never be in the
// tuner's registry; this test is the mechanical guard on that boundary.
//
// Knobs covered:
//   1. sfvole butterfly tile T          (T in {8, 16, 32})
//   2. cGGM expand tile                 (Tile in {4, 8, 64}, both LSB modes)
//   3. LPN batch M                      (M in {16, 32, 64}; unit-entry and
//                                        GF(2^128)-coefficient carriers)
//   4. COT chosen-input MITCCRH tile    (tile in {1, 2, 4, 8})
//
// Single-process (no IO / no `run`).
#include "emp-ot/emp-ot.h"
#include "emp-ot/ot_extension/softspoken/sfvole_butterfly.h"
#include "emp-ot/common/cggm.h"
#include "emp-ot/common/lpn.h"
#include <cstring>
#include <iostream>
#include <vector>
using namespace emp;
using namespace std;

static int failures = 0;

static void check(const char* tag, bool ok) {
	cout << (ok ? "[OK]   " : "[FAIL] ") << tag << "\n";
	if (!ok) ++failures;
}

static bool blocks_equal(const block* a, const block* b, int64_t n) {
	return memcmp(a, b, sizeof(block) * (size_t)n) == 0;
}

// ---- 1. sfvole butterfly tile -------------------------------------
// Sender and receiver kernels at T in {8,16,32} over the same leaves /
// session key / counter window, at a tile-aligned bs and a ragged one
// (exercises the n_valid tail path).
template <int k, int T>
static void run_sfvole(const block* leaves, const AES_KEY* K, int64_t bs,
                       block* u, block* v_planes, block* w_planes) {
	softspoken::sfvole_sender_butterfly<k, T>(leaves, K, /*b0=*/7, bs, u, v_planes);
	// The receiver's kernel over the same array, read as a tree permuted by α.
	softspoken::sfvole_receiver_butterfly<k, T>(leaves, K, /*b0=*/7, bs,
	                                            w_planes);
}

template <int k>
static void test_sfvole_tiles() {
	constexpr int Q = 1 << k;
	PRG prg;
	BlockVec leaves(Q);
	prg.random_block(leaves.data(), Q);
	AES_KEY K;
	AES_set_encrypt_key(makeBlock(1, 2), &K);

	for (int64_t bs : {int64_t{64}, int64_t{52}}) {
		BlockVec u8(bs), v8(k * bs), w8(k * bs);
		BlockVec uT(bs), vT(k * bs), wT(k * bs);
		run_sfvole<k, 8>(leaves.data(), &K, bs, u8.data(), v8.data(), w8.data());

		bool ok = true;
		run_sfvole<k, 16>(leaves.data(), &K, bs, uT.data(), vT.data(), wT.data());
		ok = ok && blocks_equal(u8.data(), uT.data(), bs)
		        && blocks_equal(v8.data(), vT.data(), k * bs)
		        && blocks_equal(w8.data(), wT.data(), k * bs);
		run_sfvole<k, 32>(leaves.data(), &K, bs, uT.data(), vT.data(), wT.data());
		ok = ok && blocks_equal(u8.data(), uT.data(), bs)
		        && blocks_equal(v8.data(), vT.data(), k * bs)
		        && blocks_equal(w8.data(), wT.data(), k * bs);

		char tag[64];
		snprintf(tag, sizeof(tag), "sfvole tile T {8,16,32}: k=%d bs=%lld",
		         k, (long long)bs);
		check(tag, ok);
	}
}

// ---- 2. cGGM tile --------------------------------------------------
template <bool ClearLSB>
static void test_cggm_tiles(const char* mode) {
	constexpr int d = 13;
	constexpr int64_t Q = int64_t{1} << d;
	PRG prg;
	block Delta, root, key;
	prg.random_block(&Delta, 1);
	prg.random_block(&root, 1);
	prg.random_block(&key, 1);

	BlockVec leaves_a(Q), leaves_b(Q);
	block K0_a[d], K0_b[d];

	cggm::build_sender<8, ClearLSB>(d, Delta, root, leaves_a.data(), K0_a, key);
	bool ok = true;
	cggm::build_sender<4, ClearLSB>(d, Delta, root, leaves_b.data(), K0_b, key);
	ok = ok && blocks_equal(leaves_a.data(), leaves_b.data(), Q)
	        && blocks_equal(K0_a, K0_b, d);
	cggm::build_sender<64, ClearLSB>(d, Delta, root, leaves_b.data(), K0_b, key);
	ok = ok && blocks_equal(leaves_a.data(), leaves_b.data(), Q)
	        && blocks_equal(K0_a, K0_b, d);

	// Receiver eval at both tile extremes, K_recv derived from the build:
	// level i's correction is the alpha_bar_i-side sum (left = K0, right
	// = K0 ^ Delta).
	const int alpha = 0x0AB3 & (int)(Q - 1);
	block K_recv[d];
	for (int i = 1; i <= d; ++i) {
		const int alpha_i = (alpha >> (d - i)) & 1;
		K_recv[i - 1] = alpha_i ? K0_a[i - 1] : (K0_a[i - 1] ^ Delta);
	}
	BlockVec eval_a(Q), eval_b(Q);
	cggm::eval_receiver<4, ClearLSB>(d, alpha, K_recv, eval_a.data(), key);
	cggm::eval_receiver<64, ClearLSB>(d, alpha, K_recv, eval_b.data(), key);
	ok = ok && blocks_equal(eval_a.data(), eval_b.data(), Q);

	char tag[64];
	snprintf(tag, sizeof(tag), "cggm tile {4,8,64} build+eval: %s", mode);
	check(tag, ok);
}

// ---- 3. LPN batch M -------------------------------------------------
static void test_lpn_batches() {
	constexpr int logk = 17;                  // 2 MiB table
	constexpr int64_t kk = int64_t{1} << logk;
	constexpr int64_t n = 8192;               // production shape: 2^tree_depth
	PRG prg;
	vector<AuthValueFerret> pre(kk), base(n);
	prg.random_block(reinterpret_cast<block*>(pre.data()), kk);
	prg.random_block(reinterpret_cast<block*>(base.data()), n);
	block seed;
	prg.random_block(&seed, 1);

	Lpn<AuthValueFerret, 10> lpn((int)kk);

	auto fold = [&](auto m_tag, vector<AuthValueFerret>& out, block* sentinel) {
		out = base;
		PRG p(&seed);
		constexpr int M2 = decltype(m_tag)::value;
		lpn.compute_slice_as<M2>(p, out.data(), pre.data(), n);
		p.random_block(sentinel, 1);   // equal iff PRG consumption matched
	};

	vector<AuthValueFerret> ref, got;
	block sent_ref, sent_got;
	fold(integral_constant<int, 32>{}, ref, &sent_ref);

	bool ok = true;
	fold(integral_constant<int, 16>{}, got, &sent_got);
	ok = ok && blocks_equal(reinterpret_cast<block*>(ref.data()),
	                        reinterpret_cast<block*>(got.data()), n)
	        && cmpBlock(&sent_ref, &sent_got, 1);
	fold(integral_constant<int, 64>{}, got, &sent_got);
	ok = ok && blocks_equal(reinterpret_cast<block*>(ref.data()),
	                        reinterpret_cast<block*>(got.data()), n)
	        && cmpBlock(&sent_ref, &sent_got, 1);

	// The production sink path must expose the same finalized values in order
	// and consume exactly the same PRG range as the materializing fold.
	vector<AuthValueFerret> sink_out(n);
	PRG sink_prg(&seed);
	lpn.compute_slice_sink(
	    sink_prg, base.data(), pre.data(), n,
	    [&sink_out](int64_t position, const AuthValueFerret& value) {
		    sink_out[(size_t)position] = value;
	    });
	sink_prg.random_block(&sent_got, 1);
	ok = ok && blocks_equal(reinterpret_cast<block*>(ref.data()),
	                        reinterpret_cast<block*>(sink_out.data()), n)
	        && cmpBlock(&sent_ref, &sent_got, 1);

	// Exercise the sink's M-wide, 4-wide, and scalar tails and pin its callback
	// contract: exactly one ordered call per output, with no write to `initial`.
	const int64_t tail_n = tuning::lpn_batch_m + 5;
	vector<AuthValueFerret> tail_initial(base.begin(), base.begin() + tail_n);
	const vector<AuthValueFerret> tail_snapshot = tail_initial;
	vector<AuthValueFerret> tail_ref = tail_initial;
	vector<AuthValueFerret> tail_sink((size_t)tail_n);
	PRG tail_ref_prg(&seed), tail_sink_prg(&seed);
	lpn.compute_slice(tail_ref_prg, tail_ref.data(), pre.data(), tail_n);
	tail_ref_prg.random_block(&sent_ref, 1);
	int64_t sink_calls = 0;
	bool sink_ordered = true;
	lpn.compute_slice_sink(
	    tail_sink_prg, tail_initial.data(), pre.data(), tail_n,
	    [&](int64_t position, const AuthValueFerret& value) {
		    sink_ordered = sink_ordered && position == sink_calls;
		    if (sink_calls < tail_n) tail_sink[(size_t)sink_calls] = value;
		    ++sink_calls;
	    });
	tail_sink_prg.random_block(&sent_got, 1);
	ok = ok && sink_ordered && sink_calls == tail_n
	        && blocks_equal(reinterpret_cast<block*>(tail_ref.data()),
	                        reinterpret_cast<block*>(tail_sink.data()), tail_n)
	        && blocks_equal(reinterpret_cast<block*>(tail_initial.data()),
	                        reinterpret_cast<const block*>(tail_snapshot.data()),
	                        tail_n)
	        && cmpBlock(&sent_ref, &sent_got, 1);

	check("lpn batch M {16,32,64} + sink: fold + PRG cursor", ok);
}

// The GF(2^128) coefficient carrier draws its randomness per group of four
// rows, so every batch size gives the same outputs and PRG cursor, at the
// production length and at a ragged one, in both fold modes (val + mac, and
// the Δ-holder's mac only).
static void test_lpn_batches_f2k() {
	constexpr int logk = 17;
	constexpr int64_t kk = int64_t{1} << logk;
	PRG prg;
	vector<AuthValueF2k> pre(kk);
	prg.random_block(reinterpret_cast<block*>(pre.data()), 2 * kk);
	block seed;
	prg.random_block(&seed, 1);

	bool ok = true;
	for (int64_t n : {int64_t{8192}, int64_t{8192 + 6}}) {
		vector<AuthValueF2k> base(n);
		prg.random_block(reinterpret_cast<block*>(base.data()), 2 * n);
		for (bool mac_only : {false, true}) {
			Lpn<AuthValueF2k, 10> lpn((int)kk);
			if (mac_only) lpn.fold_mac_only();
			auto fold = [&](auto m_tag, vector<AuthValueF2k>& out, uint64_t* pos) {
				out = base;
				PRG p(&seed);
				constexpr int M2 = decltype(m_tag)::value;
				lpn.compute_slice_as<M2>(p, out.data(), pre.data(), n);
				*pos = p.position();
			};
			vector<AuthValueF2k> ref, got;
			uint64_t pos_ref, pos_got;
			fold(integral_constant<int, 32>{}, ref, &pos_ref);
			ok = ok && pos_ref == lpn.blocks_per_chunk(n);
			fold(integral_constant<int, 16>{}, got, &pos_got);
			ok = ok && blocks_equal(reinterpret_cast<block*>(ref.data()),
			                        reinterpret_cast<block*>(got.data()), 2 * n)
			        && pos_got == pos_ref;
			fold(integral_constant<int, 64>{}, got, &pos_got);
			ok = ok && blocks_equal(reinterpret_cast<block*>(ref.data()),
			                        reinterpret_cast<block*>(got.data()), 2 * n)
			        && pos_got == pos_ref;
			// Beyond 64 rows a draw is capped at 16 groups.
			fold(integral_constant<int, 512>{}, got, &pos_got);
			ok = ok && blocks_equal(reinterpret_cast<block*>(ref.data()),
			                        reinterpret_cast<block*>(got.data()), 2 * n)
			        && pos_got == pos_ref;
		}
	}
	check("lpn batch M {16,32,64,512}, f2k coefficients: fold + PRG cursor", ok);
}

// ---- 4. COT chosen-input MITCCRH tile -------------------------------
// Reproduce COT::send's hashing pattern (hash_pair: H(q) and H(q ^ Delta)
// per OT) and recv's (hash<B, 1>: H(q) per OT) at every tile a MITCCRH call
// can take -- the powers of two up to one 8-gid bucket -- over the same
// stream; the resulting pad sequences must be identical (each call takes the
// next run of gids, so the OT-index -> gid -> key map does not see the tile).
template <int B, bool Send>
static void run_mitccrh_pattern(block S, block Delta, const block* in,
                                int64_t n_ot, block* out) {
	MITCCRH<> m;
	m.setS(S);
	if constexpr (Send) m.set_delta(Delta);
	block q[B] = {}, h0[B], h1[B];
	for (int64_t i = 0; i < n_ot; i += B) {
		const int64_t take = std::min<int64_t>(B, n_ot - i);
		memcpy(q, in + i, sizeof(block) * (size_t)take);
		if constexpr (Send) {
			m.template hash_pair<B>(h0, h1, q);
			for (int64_t j = 0; j < take; ++j) {
				out[2 * (i + j)] = h0[j];
				out[2 * (i + j) + 1] = h1[j];
			}
		} else {
			m.template hash<B, 1>(q);
			memcpy(out + i, q, sizeof(block) * (size_t)take);
		}
	}
}

template <bool Send>
static void test_mitccrh_tiles(const char* mode) {
	constexpr int64_t n_ot = 100;   // not a multiple of 8: the last tile-8 call is partial
	constexpr int64_t n_out = (Send ? 2 : 1) * n_ot;
	PRG prg;
	BlockVec in(n_ot), ref(n_out), got(n_out);
	prg.random_block(in.data(), n_ot);
	block S, Delta;
	prg.random_block(&S, 1);
	prg.random_block(&Delta, 1);

	run_mitccrh_pattern<8, Send>(S, Delta, in.data(), n_ot, ref.data());
	bool ok = true;
	run_mitccrh_pattern<4, Send>(S, Delta, in.data(), n_ot, got.data());
	ok = ok && blocks_equal(ref.data(), got.data(), n_out);
	run_mitccrh_pattern<2, Send>(S, Delta, in.data(), n_ot, got.data());
	ok = ok && blocks_equal(ref.data(), got.data(), n_out);
	run_mitccrh_pattern<1, Send>(S, Delta, in.data(), n_ot, got.data());
	ok = ok && blocks_equal(ref.data(), got.data(), n_out);

	char tag[64];
	snprintf(tag, sizeof(tag), "mitccrh tile {1,2,4,8}: %s", mode);
	check(tag, ok);
}

int main() {
	test_sfvole_tiles<2>();
	test_sfvole_tiles<4>();
	test_sfvole_tiles<8>();
	test_sfvole_tiles<10>();   // the grouped kernel from here on
	test_sfvole_tiles<12>();
#ifdef NDEBUG
	// The widest trees take long unoptimized; Debug builds skip them.
	test_sfvole_tiles<14>();
	test_sfvole_tiles<16>();
#endif
	test_cggm_tiles<false>("softspoken flavor (keep LSB)");
	test_cggm_tiles<true>("ferret flavor (clear LSB)");
	test_lpn_batches();
	test_lpn_batches_f2k();
	test_mitccrh_tiles<true>("sender pattern (hash_pair)");
	test_mitccrh_tiles<false>("receiver pattern (hash)");
	if (failures) {
		cout << failures << " invariance check(s) FAILED\n";
		return 1;
	}
	cout << "all tuning knobs output-invariant\n";
	return 0;
}
