// Base-OT correctness test. Sweeps the base-OT protocols BMM / BMMFrodo /
// AESOPOT and, for each, runs the protocol and asserts the receiver's outputs
// via check_ot (which calls expecting() on mismatch). Correctness-only;
// throughput lives in bench/bench_base_ot.cpp. Two-party via the `run` script
// (loopback 127.0.0.1).
#include "test/test.h"
#include <string>
using namespace std;

// Per-protocol correctness check via the assert-only check_ot helper.
template <typename T>
void run_one(const char *name, T *ot, NetIO *io, int party, int64_t length) {
	cout << name << "\t";
	check_ot<T>(ot, io, party, length);
}

int main(int argc, char **argv) {
	int port, party;
	party = parse_party(argv);
	port = peer_port();
	auto io = (party == ALICE) ? NetIO::listen(port) : NetIO::connect(peer_ip(), port);

	// Base OTs are the security-parameter-fixed bootstrap (128 of them);
	// keep the test at that natural size — small and fast in CI regardless
	// of NDEBUG.
	constexpr int64_t length = 128;
	cout << (party == ALICE ? "Alice" : "Bob")
	     << " — verifying " << length << " base OTs:\n";

	{
		// Every base OT here runs under a sid set with set_sid();
		// test_session_id covers the channel's next session id.
		block sid = makeBlock(0xCAFEBABE12345678ULL, 0x0BADC0DE0DEFACE0ULL);
		BMM bmm(io.get());
		bmm.set_sid(sid);
		run_one("BMM", &bmm, io.get(), party, length);
	}
	{
		block sid = makeBlock(0xCAFEBABE12345678ULL, 0x0BADC0DE0DEFACE1ULL);
		BMM768 bmm(io.get());
		bmm.set_sid(sid);
		run_one("BMM768", &bmm, io.get(), party, length);
	}
	{
		block sid = makeBlock(0xCAFEBABE12345678ULL, 0x0BADC0DE0DEFACE2ULL);
		BMM1024 bmm(io.get());
		bmm.set_sid(sid);
		run_one("BMM1024", &bmm, io.get(), party, length);
	}
	{
		block sid = makeBlock(0xCAFEBABE12345678ULL, 0x0BADC0DE0DEFACE3ULL);
		BMMFrodo640 bmm(io.get());
		bmm.set_sid(sid);
		run_one("BMMFrodo640", &bmm, io.get(), party, length);
	}
	{
		block sid = makeBlock(0xCAFEBABE12345678ULL, 0x0BADC0DE0DEFACE4ULL);
		BMMFrodo976 bmm(io.get());
		bmm.set_sid(sid);
		run_one("BMMFrodo976", &bmm, io.get(), party, length);
	}
	{
		block sid = makeBlock(0xCAFEBABE12345678ULL, 0x0BADC0DE0DEFACE5ULL);
		BMMFrodo1344 bmm(io.get());
		bmm.set_sid(sid);
		run_one("BMMFrodo1344", &bmm, io.get(), party, length);
	}
	{
		// One call per AESOPOT object.
		block sid = makeBlock(0xCAFEBABE12345678ULL, 0x0BADC0DE0DEFACE6ULL);
		AESOPOT ot(io.get());
		ot.set_sid(sid);
		run_one("AESOPOT", &ot, io.get(), party, length);
	}
	{
		block sid = makeBlock(0xCAFEBABE12345678ULL, 0x0BADC0DE0DEFACE7ULL);
		AESOPOT768 ot(io.get());
		ot.set_sid(sid);
		run_one("AESOPOT768", &ot, io.get(), party, length);
	}
	{
		block sid = makeBlock(0xCAFEBABE12345678ULL, 0x0BADC0DE0DEFACE8ULL);
		AESOPOT1024 ot(io.get());
		ot.set_sid(sid);
		run_one("AESOPOT1024", &ot, io.get(), party, length);
	}
	// BMMFrodo runs its OTs in chunks of 128: lengths around one chunk, a
	// one-OT trailing chunk at every level, and three chunks, the last one
	// partial.
	{
		const int64_t lengths[] = {1, 127, 129, 300};
		uint64_t tag = 0x0BADC0DE0DEFAC00ULL;
		for (int64_t n : lengths) {
			BMMFrodo640 bmm(io.get());
			bmm.set_sid(makeBlock(0xCAFEBABE12345678ULL, tag++));
			const string name = "BMMFrodo640 x" + to_string(n);
			run_one(name.c_str(), &bmm, io.get(), party, n);
		}
		BMMFrodo976 bmm976(io.get());
		bmm976.set_sid(makeBlock(0xCAFEBABE12345678ULL, tag++));
		run_one("BMMFrodo976 x129", &bmm976, io.get(), party, 129);
		BMMFrodo1344 bmm1344(io.get());
		bmm1344.set_sid(makeBlock(0xCAFEBABE12345678ULL, tag++));
		run_one("BMMFrodo1344 x129", &bmm1344, io.get(), party, 129);
	}
	cout << "\n";

	return 0;
}
