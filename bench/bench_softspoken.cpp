// SoftSpoken<k> RCOT throughput bench, every supported k, semi + malicious.
// Two-party via `run`. Each row first bootstraps and draws one chunk (base
// OTs, the trees and, in malicious mode, their check), reported as `setup`,
// then times one begin / next / end session of whole chunks and reports
// MOT/s and B/COT for it. Default length is sized for tighter timing under a
// release build; a row at k > 8 runs 2^(k - 8) times fewer COTs, as each
// costs about that much more PRG work, but at least one chunk.
#include "bench/bench.h"
#include <algorithm>
using namespace std;

template <int k>
void run_k(NetIO* anchor, int party, int64_t length) {
    const int64_t want = k > 8 ? (length >> (k - 8)) : length;
    auto bench = [&](const char* mode_name, bool malicious) {
        // Fiat-Shamir state belongs to the IOChannel. A fresh connection per
        // row keeps a malicious run from enabling transcript hashing for the
        // semi-honest row that follows it.
        auto io = anchor->make_sibling();
        SoftSpoken<k> ot(party, io.get(), malicious);
        // Bootstrap with one chunk drawn through begin / next / end, so the
        // timed session starts on a bootstrapped instance.
        BlockVec warm(ot.chunk_size());
        io->sync();
        const uint64_t s0 = io->send_counter, r0 = io->recv_counter;
        auto start = clock_start();
        ot.begin();
        ot.next(warm.data());
        ot.end();
        io->flush();
        const double setup_us = time_from(start);
        const uint64_t setup_s = io->send_counter - s0;
        const uint64_t setup_r = io->recv_counter - r0;
        const int64_t chunk = ot.chunk_size();
        int64_t n = 0;
        uint64_t ds = 0, dr = 0;
        double us = time_rcot_streaming<SoftSpoken<k>>(
            &ot, io.get(), party, std::max(want, chunk), &n, &ds, &dr);
        cout << "SoftSpoken<" << k << "> " << mode_name << " RCOT\t"
             << double(n) / us << " MOTps  "
             << "send=" << double(ds) / n << " B/COT  "
             << "recv=" << double(dr) / n << " B/COT  "
             << "n=" << n << "  setup=" << setup_us / 1000 << " ms, "
             << setup_s << " B sent, " << setup_r << " B received" << endl;
    };
    bench("semi", /*malicious=*/false);
    bench("mali", /*malicious=*/true);
}

int main(int argc, char** argv) {
    int port, party;
    int64_t length;
#ifdef NDEBUG
    constexpr int default_length_log = 24;
#else
    constexpr int default_length_log = 12;
#endif
    if (argc <= 2) length = (int64_t{1} << default_length_log) + 101;
    else           length = (int64_t{1} << atoi(argv[2])) + 101;

    party = parse_party(argv);
    port = peer_port();
    // Keep the listener alive while each benchmark row uses an independent
    // sibling channel. This avoids both shared transcript state and same-port
    // close/reconnect races between parties.
    auto anchor = (party == ALICE) ? NetIO::listen(port, /*quiet=*/true)
                                   : NetIO::connect(peer_ip(), port,
                                                    /*quiet=*/true);
    // Ensure the server has accepted the primary connection before the client
    // opens its first sibling; otherwise the accept queue can reverse them.
    anchor->sync();

    cout << "# bench_softspoken: length=" << length << endl;
    run_k<2>(anchor.get(), party, length);
    run_k<4>(anchor.get(), party, length);
    run_k<8>(anchor.get(), party, length);
    run_k<10>(anchor.get(), party, length);
    run_k<12>(anchor.get(), party, length);
    run_k<14>(anchor.get(), party, length);
    run_k<16>(anchor.get(), party, length);

    return 0;
}
