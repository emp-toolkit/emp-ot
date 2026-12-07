// Per-protocol wire-trace hash. One NetIO connection, the anchor, serves the
// whole run. Each OT / sVOLE protocol runs on a fresh sibling channel of it
// with Fiat-Shamir enabled, from a reset deterministic seed state and under
// one pinned session id, and ALICE prints the channel's send/recv digests. So
// each row depends only on that one protocol's wire bytes.
//
// Refactor verification, in a Release tree configured against an emp-tool
// built with -DEMP_DETERMINISTIC_MODE=ON (docs/wire-trace-hashes.md):
//   ./run ./build-det/trace_hash > before.txt
//   <apply refactor>
//   ./run ./build-det/trace_hash > after.txt
//   diff before.txt after.txt    # must be empty for wire-equivalence
//
// The runner script invokes the binary on both parties; each party's
// stdout is its own table. A reproducible-byte refactor leaves both
// tables byte-identical to the pre-refactor capture.

#include "emp-ot/emp-ot.h"
#include "emp-tool/emp-tool.h"
#include "test/test.h"
#include <iomanip>
#include <sstream>
using namespace emp;
using namespace std;

// Open a fresh sibling NetIO + FS off the anchor connection, run
// `body(io)`, snapshot per-direction digests, print (ALICE only — the
// BOB-side hashes are the inverse pair and would just produce a
// duplicate table). A sibling per protocol keeps every protocol's FS
// transcript independent, and the anchor's persistent listener avoids
// the same-port close/re-listen race of per-protocol reconnects.
template <typename Body>
static void measure(int party, NetIO* anchor, const string& name,
                    bool send_first, Body&& body) {
    // Start every protocol from the same deterministic seed state; with the
    // runners pinning kTraceSid (below), its trace hash is independent of
    // which protocols ran before it. The table is order-independent: a
    // protocol can be added or reordered without disturbing the others'
    // digests. (The seed reset has no effect outside a deterministic-mode
    // build.)
    reset_deterministic_seeds();
    auto io = anchor->make_sibling();
    io->enable_fs(send_first);
    body(io.get());
    io->flush();
    if (party == ALICE) {
        // First 8 B per direction — enough to spot any change, keeps the table tight.
        block sd = io->get_send_digest(), rd = io->get_recv_digest();
        cout << left << setw(22) << name
             << " send=" << to_hex(&sd, 8)
             << " recv=" << to_hex(&rd, 8) << "\n";
    }
}

// Every protocol runs under this one session id. Left to the default, an
// object would take its channel's next session id, and each row's sibling
// channel takes its root from the anchor's next one, so a row's digests would
// depend on how many rows ran before it.
static const block kTraceSid = makeBlock(0x74726163652d6861ULL, 0x73682d7369640000ULL);

// The seeded-choice rows' receiver choice seed and public LPN seed.
static constexpr block kTraceChoiceSeed =
    makeBlock(0x74726163652d6368ULL, 0x6f6963652d736565ULL);
static constexpr block kTraceLpnSeed =
    makeBlock(0x74726163652d6c70ULL, 0x6e2d736565640000ULL);

template <typename F>
static std::unique_ptr<F> seeded(std::unique_ptr<F> ot, int party) {
    ot->set_choice_seed(party == BOB ? &kTraceChoiceSeed : nullptr, kTraceLpnSeed);
    return ot;
}

// RCOT runner. Constructed inside body() so each protocol gets a
// fresh OT object too (just like a real caller would).
template <typename Make>
static void run_rcot(NetIO* io, int party, int64_t length, Make make,
                     bool malicious) {
    auto ot = make(io, malicious);
    ot->set_sid(kTraceSid);
    block* b = new block[length];
    ot->rcot(b, length);
    delete[] b;
}

// A SoftSpoken window stream: the parent bootstraps and draws and checks a
// 128-COT prefix, then a window stream of at least `min_bits` bits draws
// `length` COTs, after which both close.
template <int k>
static void run_window_rcot(NetIO* io, int party, int64_t length, int min_bits,
                            bool malicious) {
    SoftSpoken<k> parent(party, io, malicious);
    parent.set_sid(kTraceSid);
    BlockVec prefix(128);
    parent.begin();
    parent.next_n(prefix.data(), 128);
    parent.check();
    auto window = parent.clone_window(min_bits);
    BlockVec b(length);
    window->rcot(b.data(), length);
    parent.end();
}

// sVOLE runner: single-role run(). The caller may override the
// carrier-provided default Δ on the holder before bootstrap.
template <typename SVole, typename DeltaSetter>
static void run_svole(NetIO* io, int party, int64_t length,
                      bool malicious, DeltaSetter set_holder_delta,
                      PrimalLPNParameter param = tuning::ferret_b12) {
    SVole sv(party, io, malicious, param);
    sv.set_sid(kTraceSid);
    if (sv.is_delta_holder()) set_holder_delta(sv);
    using AV = typename SVole::AuthValue;
    AV* b = new AV[length];
    sv.run(b, length);
    delete[] b;
}

// Chosen-input send/recv with deterministic inputs.
template <typename OTType>
static void run_chosen(OTType& ot, int party, int64_t length) {
    if (party == ALICE) {
        std::vector<block> m0(length), m1(length);
        for (int64_t i = 0; i < length; ++i) {
            m0[i] = makeBlock(0, i);
            m1[i] = makeBlock(1, i);
        }
        ot.send(m0.data(), m1.data(), length);
    } else {
        std::vector<block> out(length);
        std::vector<unsigned char> ch_buf(length);
        for (int64_t i = 0; i < length; ++i) ch_buf[i] = (i & 1) ? 1 : 0;
        ot.recv(out.data(), reinterpret_cast<const bool*>(ch_buf.data()),
                length);
    }
}

template <typename BaseOT>
static void run_base_ot(NetIO* io, int party, int64_t length) {
    BaseOT ot(io);
    ot.set_sid(kTraceSid);
    run_chosen(ot, party, length);
}

// AESOPOT runs OTs 2p and 2p+1 as one 1-out-of-4 OT. Here choice bit 2p is
// bit 1 of p and choice bit 2p+1 is bit 0, so OT4 p's choice is p mod 4 and the
// row covers all four branches (run_chosen's alternating bits would give every
// OT4 the same choice).
template <typename BaseOT>
static void run_paired_base_ot(NetIO* io, int party, int64_t length) {
    BaseOT ot(io);
    ot.set_sid(kTraceSid);
    if (party == ALICE) {
        run_chosen(ot, party, length);
    } else {
        std::vector<block> out(length);
        std::vector<unsigned char> ch_buf(length);
        for (int64_t i = 0; i < length; ++i)
            ch_buf[i] = (i & 1) ? ((i >> 1) & 1) : ((i >> 2) & 1);
        ot.recv(out.data(), reinterpret_cast<const bool*>(ch_buf.data()),
                length);
    }
}

// Chosen messages over an OT extension's COT::send / recv: the sender's pads
// hash each COT string q and q ^ Delta with MITCCRH.
template <typename Make>
static void run_cot_chosen(NetIO* io, int party, int64_t length, Make make,
                           bool malicious) {
    auto ot = make(io, malicious);
    ot->set_sid(kTraceSid);
    run_chosen(*ot, party, length);
}

int main(int argc, char** argv) {
    int port, party;
    if (argc < 2) {
        cerr << "usage: trace_hash <party 1|2> <port>\n";
        return 1;
    }
    party = parse_party(argv);
    port = peer_port();
    if (!is_deterministic_mode())
        cerr << "trace_hash: not a deterministic-mode build "
                "(emp-tool -DEMP_DETERMINISTIC_MODE=ON); hashes will be non-deterministic\n";

    // One quiet anchor connection for the whole run; every measured
    // protocol gets a fresh sibling channel off its shared listener.
    // Complete one handshake on the primary before opening any siblings
    // so the two parties cannot pair the first sibling with the anchor.
    auto anchor = (party == ALICE) ? NetIO::listen(port, /*quiet=*/true)
                                   : NetIO::connect(peer_ip(), port,
                                                    /*quiet=*/true);
    anchor->sync();

    if (party == ALICE)
        cout << "# trace hashes (send / recv per protocol; alice view)\n";

    // Lengths: base OTs are slow per OT (public-key crypto), so 128
    // is plenty. RCOT stress is large enough to trigger Ferret's
    // per-round rollover (two b9 rounds, ~2.3M RCOTs) so the chi-fold path is
    // exercised; small enough that IKNP/SoftSpoken finish quickly.
    // Debug builds use ~16× smaller lengths so the suite finishes
    // in a reasonable CI window; wire-trace baseline in README.md is
    // Release-mode and won't match Debug-mode hashes.
    const int64_t base_len  = 128;
    const int64_t chosen_len = (1LL << 15) + 3;   // ends in a short MITCCRH tile
#ifdef NDEBUG
    const int64_t rcot_len  = (1LL << 22) + 101;
    const int64_t svole_len = 1 << 20;
#else
    const int64_t rcot_len  = (1LL << 18) + 101;
    const int64_t svole_len = 1 << 16;
#endif

    // Ferret and SilentFerret send byte-identical traffic only over a WHOLE
    // number of SilentFerret rounds: with a partial tail, SilentFerret
    // over-ships that round's corrections (a bounded effect, not a divergence).
    // Run both at a whole-rounds length so their rows match exactly -- the
    // table then *guards* the Ferret == SilentFerret communication equivalence
    // (a refactor that breaks it shows the two rows diverging). One round is
    // SilentFerret::cots_per_round() == (t - refill_trees) << tree_depth.
    const int64_t ferret_cpr =
        (tuning::ferret_b9.t - tuning::ferret_b9.refill_trees)
        << tuning::ferret_b9.tree_depth;
#ifdef NDEBUG
    const int64_t ferret_len = ferret_cpr * 2;   // 2 rounds → exercises rollover
#else
    const int64_t ferret_len = ferret_cpr;       // 1 round (smaller for CI)
#endif

    // An sVOLE round's LPN output first reaches the wire when the next
    // round's trees consume it, so the b9 sVOLE rows run two whole rounds
    // (an sVOLE round has the same (t - refill_trees) << tree_depth outputs).
    // The default-set rows run part of one round. The b9 rows feed only the
    // Release baseline, so Debug skips them: there they would mostly re-run
    // the bootstraps above at several times the cost.
#ifdef NDEBUG
    const int64_t svole_b9_len = ferret_cpr * 2;
#endif

    // FS send_first conventions per protocol family:
    //   RCOT extensions: is_ot_sender() = (party == ALICE).
    //   F2kVOLE: is_delta_holder() = (party == BOB).
    //   FpVOLE : is_delta_holder() = (party == ALICE).
    //   Base OTs: don't use FS internally; ALICE=true is arbitrary
    //             but agreed between parties.
    const bool rcot_sf = (party == ALICE);
    const bool f2k_sf  = (party == BOB);
    const bool fp_sf   = (party == ALICE);
    const bool base_sf = (party == ALICE);

    // Base OTs.
    measure(party, anchor.get(), "CO",       base_sf, [&](NetIO* io){ run_base_ot<CO>      (io, party, base_len); });
    measure(party, anchor.get(), "CSW",      base_sf, [&](NetIO* io){ run_base_ot<CSW>     (io, party, base_len); });
    measure(party, anchor.get(), "PVW",      base_sf, [&](NetIO* io){ run_base_ot<PVW>     (io, party, base_len); });
    measure(party, anchor.get(), "BMM",      base_sf, [&](NetIO* io){ run_base_ot<BMM>     (io, party, base_len); });
    measure(party, anchor.get(), "BMM768",   base_sf, [&](NetIO* io){ run_base_ot<BMM768>  (io, party, base_len); });
    measure(party, anchor.get(), "BMM1024",  base_sf, [&](NetIO* io){ run_base_ot<BMM1024> (io, party, base_len); });
    measure(party, anchor.get(), "BMMFrodo640",  base_sf, [&](NetIO* io){ run_base_ot<BMMFrodo640> (io, party, base_len); });
    measure(party, anchor.get(), "BMMFrodo976",  base_sf, [&](NetIO* io){ run_base_ot<BMMFrodo976> (io, party, base_len); });
    measure(party, anchor.get(), "BMMFrodo1344", base_sf, [&](NetIO* io){ run_base_ot<BMMFrodo1344>(io, party, base_len); });
    measure(party, anchor.get(), "AESOPOT",      base_sf, [&](NetIO* io){ run_paired_base_ot<AESOPOT>     (io, party, base_len); });
    measure(party, anchor.get(), "AESOPOT768",   base_sf, [&](NetIO* io){ run_paired_base_ot<AESOPOT768>  (io, party, base_len); });
    measure(party, anchor.get(), "AESOPOT1024",  base_sf, [&](NetIO* io){ run_paired_base_ot<AESOPOT1024> (io, party, base_len); });

    for (bool mali : {false, true}) {
        const string mode = mali ? "mali" : "semi";

        measure(party, anchor.get(), "IKNP " + mode, rcot_sf, [&](NetIO* io){
            run_rcot(io, party, rcot_len,
                [&](IOChannel* x, bool m) {
                    return std::unique_ptr<IKNP>(new IKNP(party, x, m));
                }, mali);
        });
        // The chosen-message wrapper is shared by every extension; one row per
        // mode covers its MITCCRH pads.
        measure(party, anchor.get(), "IKNP chosen " + mode, rcot_sf, [&](NetIO* io){
            run_cot_chosen(io, party, chosen_len,
                [&](IOChannel* x, bool m) {
                    return std::unique_ptr<IKNP>(new IKNP(party, x, m));
                }, mali);
        });
        measure(party, anchor.get(), "SoftSpoken<2> " + mode, rcot_sf, [&](NetIO* io){
            run_rcot(io, party, rcot_len,
                [&](IOChannel* x, bool m) {
                    return std::unique_ptr<SoftSpoken<2>>(
                        new SoftSpoken<2>(party, x, m));
                }, mali);
        });
        measure(party, anchor.get(), "SoftSpoken<8> " + mode, rcot_sf, [&](NetIO* io){
            run_rcot(io, party, rcot_len,
                [&](IOChannel* x, bool m) {
                    return std::unique_ptr<SoftSpoken<8>>(
                        new SoftSpoken<8>(party, x, m));
                }, mali);
        });
        // Chunks of two widths: one of 8 bits, then twelve of 10.
        measure(party, anchor.get(), "SoftSpoken<10> " + mode, rcot_sf, [&](NetIO* io){
            run_rcot(io, party, rcot_len,
                [&](IOChannel* x, bool m) {
                    return std::unique_ptr<SoftSpoken<10>>(
                        new SoftSpoken<10>(party, x, m));
                }, mali);
        });
        measure(party, anchor.get(), "SoftSpoken<8> window " + mode, rcot_sf, [&](NetIO* io){
            run_window_rcot<8>(io, party, rcot_len, /*min_bits=*/42, mali);
        });
        measure(party, anchor.get(), "Ferret(b9) " + mode, rcot_sf, [&](NetIO* io){
            run_rcot(io, party, ferret_len,
                [&](IOChannel* x, bool m) {
                    return std::unique_ptr<Ferret>(
                        new Ferret(party, x, m, nullptr, tuning::ferret_b9));
                }, mali);
        });
        measure(party, anchor.get(), "SilentFerret(b9) " + mode, rcot_sf, [&](NetIO* io){
            run_rcot(io, party, ferret_len,
                [&](IOChannel* x, bool m) {
                    return std::unique_ptr<SilentFerret>(
                        new SilentFerret(party, x, m, tuning::ferret_b9));
                }, mali);
        });
        // Seeded choices: the b9 rows bootstrap directly from SoftSpoken and,
        // like the rows above, match over whole rounds; the b11 row bootstraps
        // through a nested ferret_b9.
        measure(party, anchor.get(), "Ferret(b9) seeded " + mode, rcot_sf, [&](NetIO* io){
            run_rcot(io, party, ferret_len,
                [&](IOChannel* x, bool m) {
                    return seeded(std::make_unique<Ferret>(
                        party, x, m, nullptr, tuning::ferret_b9), party);
                }, mali);
        });
        measure(party, anchor.get(), "SilentFerret(b9) seeded " + mode, rcot_sf, [&](NetIO* io){
            run_rcot(io, party, ferret_len,
                [&](IOChannel* x, bool m) {
                    return seeded(std::make_unique<SilentFerret>(
                        party, x, m, tuning::ferret_b9), party);
                }, mali);
        });
#ifdef NDEBUG
        measure(party, anchor.get(), "Ferret(b11) seeded " + mode, rcot_sf, [&](NetIO* io){
            run_rcot(io, party, rcot_len,
                [&](IOChannel* x, bool m) {
                    return seeded(std::make_unique<Ferret>(
                        party, x, m, nullptr, tuning::ferret_b11), party);
                }, mali);
        });
#endif
        measure(party, anchor.get(), "F2kVOLE " + mode, f2k_sf, [&](NetIO* io){
            // F2k: use Ferret's auto-sampled Δ (no set_delta call).
            run_svole<F2kVOLE<>>(io, party, svole_len, mali,
                [](auto&){ /* no-op: keep auto Δ */ });
        });
        measure(party, anchor.get(), "FpVOLE " + mode, fp_sf, [&](NetIO* io){
            // Fp: keep the carrier's auto-sampled canonical nonzero Δ.
            run_svole<FpVOLE<>>(io, party, svole_len, mali,
                [](auto&){ /* no-op: keep auto Δ */ });
        });
#ifdef NDEBUG
        measure(party, anchor.get(), "F2kVOLE(b9) " + mode, f2k_sf, [&](NetIO* io){
            run_svole<F2kVOLE<>>(io, party, svole_b9_len, mali,
                [](auto&){ /* no-op: keep auto Δ */ }, tuning::ferret_b9);
        });
        measure(party, anchor.get(), "FpVOLE(b9) " + mode, fp_sf, [&](NetIO* io){
            run_svole<FpVOLE<>>(io, party, svole_b9_len, mali,
                [](auto&){ /* no-op: keep auto Δ */ }, tuning::ferret_b9);
        });
#endif
    }
    return 0;
}
