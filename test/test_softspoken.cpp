// SoftSpoken<k> RCOT correctness test, every supported k (2, 4, 8, 10, 12,
// 14, 16; at 10, 12 and 14 the chunks have two widths), semi + malicious, then
// COT's chosen-message and random-OT wrappers on a malicious SoftSpoken<2>.
// Two-party via `run` (loopback). Small fixed length so CI stays fast; the
// generated RCOT outputs are asserted via check_rcot.
#include "test/test.h"
using namespace std;

template <int k>
void run_k(NetIO* io, int party, int64_t length) {
    {
        SoftSpoken<k>* ot = new SoftSpoken<k>(party, io, /*malicious=*/false);
        check_rcot<SoftSpoken<k>>(ot, io, party, length);
        delete ot;
    }
    {
        SoftSpoken<k>* ot = new SoftSpoken<k>(party, io, /*malicious=*/true);
        check_rcot<SoftSpoken<k>>(ot, io, party, length);
        delete ot;
    }
}

int main(int argc, char** argv) {
    int port, party;
    int64_t length = (int64_t{1} << 12) + 101;

    party = parse_party(argv);
    port = peer_port();
    auto io = (party == ALICE) ? NetIO::listen(port) : NetIO::connect(peer_ip(), port);

    cout << "# test_softspoken: length=" << length << endl;
    run_k<2>(io.get(), party, length);
    run_k<4>(io.get(), party, length);
    run_k<8>(io.get(), party, length);
    run_k<10>(io.get(), party, length);
    run_k<12>(io.get(), party, length);
#ifdef NDEBUG
    // The widest trees take long unoptimized; Debug builds skip them.
    run_k<14>(io.get(), party, length);
    run_k<16>(io.get(), party, length);
#endif
    cout << endl;
    {
        auto ot = std::make_unique<SoftSpoken<2>>(party, io.get(), /*malicious=*/true);
        check_cot_wrappers(ot.get(), io.get(), party, "SoftSpoken<2> mali");
    }

    return 0;
}
