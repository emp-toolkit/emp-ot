// FrodoPKE (emp-ot/base_ot/frodo/frodo.h), the PKE under BMMFrodo, and the
// BMM layer around it.
//
// Known answers. Counts 0 and 1 of Microsoft's FrodoKEM known-answer files,
// FrodoKEM/KAT/PQCkemKAT_{19888,31296,43088}.rsp (FrodoKEM-640/976/1344-AES)
// in PQCrypto-LWEKE at the vendored commit. FrodoKEM wraps FrodoPKE: KeyGen
// draws (s, seed_SE, z) and sets seed_A = SHAKE(z); Encaps draws (mu, salt),
// sets seed_SE' || k = SHAKE(SHAKE(pk) || mu || salt), and its ciphertext is
// FrodoPKE.Enc(pk, mu; seed_SE') followed by the salt. With those seeds,
// FrodoPKE must reproduce each vector's pk, the S part of its sk, and its ct,
// and decrypt the ct to mu. The table holds, per vector:
//   - z, seed_SE, mu and salt: the KAT generator's two randombytes() calls
//     (s || seed_SE || z, then mu || salt), from the NIST DRBG seeded with
//     the count's seed;
//   - SHA-256 of three fields of the .rsp file: pk; bytes
//     [CRYPTO_BYTES + PK_BYTES, + 2*n*8) of sk, which are S; and ct.
// SHAKE and SHA-256 here are OpenSSL's, not the vendored code.
//
// The BMM layer. Hhat is checked against its definition, recomputed here with
// OpenSSL's SHAKE and a separate packer: with r = 0 the sender's keys are
// Hhat itself, and the receiver's r is its key minus Hhat. The protocol
// objects run against scripted peer bytes: any r is accepted, any reply is
// decrypted, and zero OTs move no bytes. Level 1344 also runs on a thread
// with a 128 KiB stack.
//
// Single-process (no IO / no `run`).
#include "emp-ot/emp-ot.h"
#include "emp-ot/base_ot/frodo/frodo.h"
#include <openssl/evp.h>
#include <pthread.h>
#include <cstring>
#include <iostream>
#include <string>
#include <utility>
#include <vector>
using namespace emp;
using namespace std;

static int failures = 0;

static void check(const string &tag, bool ok) {
	cout << (ok ? "[OK]   " : "[FAIL] ") << tag << "\n";
	if (!ok) ++failures;
}

static vector<uint8_t> unhex(const char *s) {
	vector<uint8_t> out(strlen(s) / 2);
	for (size_t i = 0; i < out.size(); ++i)
		out[i] = (uint8_t)stoi(string(s + 2 * i, 2), nullptr, 16);
	return out;
}

static vector<uint8_t> xof(bool shake256, const vector<uint8_t> &in, size_t outlen) {
	vector<uint8_t> out(outlen);
	EVP_MD_CTX *ctx = EVP_MD_CTX_new();
	bool ok = ctx != nullptr
	       && EVP_DigestInit_ex(ctx, shake256 ? EVP_shake256() : EVP_shake128(), nullptr) == 1
	       && EVP_DigestUpdate(ctx, in.data(), in.size()) == 1
	       && EVP_DigestFinalXOF(ctx, out.data(), out.size()) == 1;
	EVP_MD_CTX_free(ctx);
	expecting(ok, "test_frodo_pke: OpenSSL SHAKE failed");
	return out;
}

static vector<uint8_t> sha256(const vector<uint8_t> &in) {
	vector<uint8_t> out(32);
	unsigned int len = 0;
	expecting(EVP_Digest(in.data(), in.size(), out.data(), &len, EVP_sha256(), nullptr) == 1
	              && len == 32,
	          "test_frodo_pke: OpenSSL SHA-256 failed");
	return out;
}

// FrodoKEM's Pack / Unpack: each entry's low `bits` bits, most significant
// first, into consecutive bytes, most significant bit first.
static vector<uint8_t> pack(const vector<uint16_t> &v, int bits) {
	vector<uint8_t> out((v.size() * bits + 7) / 8, 0);
	size_t at = 0;
	for (uint16_t x : v)
		for (int k = bits - 1; k >= 0; --k, ++at)
			if ((x >> k) & 1) out[at / 8] |= (uint8_t)(0x80u >> (at % 8));
	return out;
}

static vector<uint16_t> unpack(const uint8_t *in, size_t n, int bits) {
	vector<uint16_t> v(n, 0);
	size_t at = 0;
	for (size_t i = 0; i < n; ++i)
		for (int k = bits - 1; k >= 0; --k, ++at)
			if ((in[at / 8] >> (7 - at % 8)) & 1) v[i] |= (uint16_t)(1u << k);
	return v;
}

struct Kat {
	int level, count;
	const char *z, *seed_se, *mu, *salt;   // the KAT generator's draws
	const char *sha_pk, *sha_s, *sha_ct;   // SHA-256 of the .rsp's pk, S, ct
};

static const Kat kKats[] = {
	{640, 0, "92f267aafa3f87ca60d01cb54f29202a",
	 "2fd81a25ccb148032dcd739936737f2db505d7cfad1b497499323c8686325e47",
	 "eb4a7c66ef4eba2ddb38c88d8bc706b1",
	 "d639002198172a7b1942eca8f6c001ba26202bee59ac275484ea767d41d8d357",
	 "4419f4f14c3363551186b99382bf3e62ac2382b7b5d4ca70392dda5869c8bda1",
	 "50b035e87a27125de7d83b3db18a0b470f06e84d3eed843bb12f9a6bc9f94377",
	 "56d2bdd0c6e92bc365f286be757e46a0e040c875ef5020bbbfabee002852e7e4"},
	{640, 1, "93af42dc28409f4f7572ada538b52c1f",
	 "406cee8110a93f170e7a78658af326d9588522d326e7f105f11c4e8d97e119e1",
	 "46401015603c5e2174cb94ac742e836b",
	 "516e2d570f15de0b9d0204d79ac64ba3a45b83678c69cdaf9d6684f30941fbc8",
	 "7b696affcd58c724a01f84c70535bbfca70a079e04f3adeeb230a5e34ef7651f",
	 "927b4707316a3ce1089105424fc8c55cb113aa3ae2a750804280d53e34c46314",
	 "62852952468e1b27e5857c95fdb1bc758287675de467a49c07b1e8166fc9fddb"},
	{976, 0, "45542b7f6af778742e0f4479175084aa",
	 "2dcd739936737f2db505d7cfad1b497499323c8686325e4792f267aafa3f87ca"
	 "60d01cb54f29202a3e784ccb7ebcdcfd",
	 "ee716762c15e3b72aa7650a63b9a510040b03c0fe70475c0",
	 "463bbc45a0ba5b7980dd46eef82fb062035077d042f306bb6391040e0dd965f1"
	 "fda9d183ca9fccb48fc010b184ab0033",
	 "477d38490e9cf967dd038af6b934d075127c0d05159de04fc937b6165b3df21d",
	 "4e7aa6f7e4e44235c5359c9e9a0b4848a6f512995e03c2b656361ae5b79a3aca",
	 "641fa30089d397828ca9d1c0f2807bebe870a3bdc7dc5ba8866c543ebf47bc98"},
	{976, 1, "180b888e06209ca3d0117516617f46b3",
	 "0e7a78658af326d9588522d326e7f105f11c4e8d97e119e193af42dc28409f4f"
	 "7572ada538b52c1f3d5002e4ee109bf1",
	 "1b173c1d5cd430851e4e35b198537f51b3fd7ae44ebea860",
	 "f024d6ad7d4cd4ccfd202fe068b9326f0cff10230dd79662547f323ecd60b0bd"
	 "38719903747a73609652a98ce7e84973",
	 "e962c6ec950b14fd5b4739e422207e84f35d856a084ba22ed39e9e4c68e8ec67",
	 "1921883a864250b515d0e6467d32c9f5b6aa28a414da33b0bed5f36cbd382a42",
	 "af3731a85637dc2ac11e6641cd3f7b4c24c681b542897e8366e14353c3c9a2f4"},
	{1344, 0, "38e22e9628b0a161fdeb0bd252173b9c",
	 "b505d7cfad1b497499323c8686325e4792f267aafa3f87ca60d01cb54f29202a"
	 "3e784ccb7ebcdcfd45542b7f6af778742e0f4479175084aa488b3b74340678aa",
	 "9f08587687ff66765c671de73e918d2823ca573ff4e7a31a9160324026e540ea",
	 "cb3a04e0d54c75deb9705bfdfbdf935a7528802ee6e5b0c6a73b2b761d9bd084"
	 "8a6e4cf3fc4ca84f14e0331af35bfef41e42b13a6dae6df937f738c1857ba1ca",
	 "e283bfd59bcca4da5380bca9e43c0dfcc3b3b2b4d3f3a02c642e0d439203ee81",
	 "9ecf4ac1f463177e01bb3e888eb328be92858806b945e8e7db4d776035143ba1",
	 "4a377dba12e378eb9a82320281c9e86108d831b2debae1e19cc5195fe86d7320"},
	{1344, 1, "3a996ee3a93868a99aab752daad14897",
	 "588522d326e7f105f11c4e8d97e119e193af42dc28409f4f7572ada538b52c1f"
	 "3d5002e4ee109bf1180b888e06209ca3d0117516617f46b37ee431ff876fca96",
	 "cc0461fd4e5c0eb4e2931b1b9cb37fe7b348d6769d7779b8675cb50989dfa005",
	 "198097fa5ef8cac8f2e7ef6a28105b3539a4403ee4fbed7b23210b6c7a7378d2"
	 "affd7d0ee35fcbb4ed0ffd912f0961b71f4c8cab4be12f3b031e6d2b789d8d43",
	 "14732075b4590b9334fe5718973938959a2a4c3fc5031e4065bc55062a3b970a",
	 "5120e6f3bc4d41435ce8403f3bc3b9533c3cd0f21f75a75db6ae108610c2ad2d",
	 "d509e7e9c95d610ae213ef7fc8b6f6e4e82ce52805ccbe8eb876e62872317b9d"},
};

// One level's sizes, parameters, SHAKE and operations (frodo.h).
template <int N> struct Level;
#define EMP_TEST_FRODO_LEVEL(N, LOGQ, SHAKE256, CRYPTO_BYTES)                   \
	template <> struct Level<N> {                                               \
		static constexpr size_t kN = N;                                         \
		static constexpr int kLogQ = LOGQ;                                      \
		static constexpr size_t kPk = EMP_FRODO##N##_PKBYTES;                   \
		static constexpr size_t kSk = EMP_FRODO##N##_SKBYTES;                   \
		static constexpr size_t kCt = EMP_FRODO##N##_CTBYTES;                   \
		static constexpr size_t kMsg = EMP_FRODO##N##_MSGBYTES;                 \
		static constexpr size_t kKeygenCoins = EMP_FRODO##N##_KEYGEN_COINBYTES; \
		static constexpr size_t kEncCoins = EMP_FRODO##N##_ENC_COINBYTES;       \
		static constexpr size_t kCryptoBytes = CRYPTO_BYTES;                    \
		static constexpr bool kShake256 = SHAKE256;                             \
		static constexpr auto keygen = &emp_frodo##N##_keygen;                  \
		static constexpr auto receiver_key = &emp_frodo##N##_bmm_receiver_key;  \
		static constexpr auto sender_keys = &emp_frodo##N##_bmm_sender_keys;    \
		static constexpr auto encrypt = &emp_frodo##N##_encrypt;                \
		static constexpr auto decrypt = &emp_frodo##N##_decrypt;                \
	};
EMP_TEST_FRODO_LEVEL(640, 15, false, 16)
EMP_TEST_FRODO_LEVEL(976, 16, true, 24)
EMP_TEST_FRODO_LEVEL(1344, 16, true, 32)
#undef EMP_TEST_FRODO_LEVEL

template <int N>
static void test_known_answers() {
	using L = Level<N>;
	for (const Kat &kat : kKats) {
		if (kat.level != N) continue;
		const string name = "FrodoPKE-" + to_string(N) + " count " + to_string(kat.count) + " ";
		const vector<uint8_t> z = unhex(kat.z), seed_se = unhex(kat.seed_se);
		const vector<uint8_t> mu = unhex(kat.mu), salt = unhex(kat.salt);
		expecting(seed_se.size() == L::kEncCoins && mu.size() == L::kMsg,
		          "test_frodo_pke: vector sizes");

		// KeyGen: seed_A = SHAKE(z), seed_SE as drawn.
		vector<uint8_t> coins = xof(L::kShake256, z, 16);
		coins.insert(coins.end(), seed_se.begin(), seed_se.end());
		vector<uint8_t> pk(L::kPk), sk(L::kSk);
		expecting(L::keygen(pk.data(), sk.data(), coins.data()) == 0, "keygen failed");
		check(name + "KeyGen pk", sha256(pk) == unhex(kat.sha_pk));
		check(name + "KeyGen S", sha256(sk) == unhex(kat.sha_s));

		// Enc: seed_SE' is the first part of SHAKE(SHAKE(pk) || mu || salt).
		vector<uint8_t> g2in = xof(L::kShake256, pk, L::kCryptoBytes);
		g2in.insert(g2in.end(), mu.begin(), mu.end());
		g2in.insert(g2in.end(), salt.begin(), salt.end());
		const vector<uint8_t> g2out = xof(L::kShake256, g2in, L::kEncCoins + L::kCryptoBytes);
		vector<uint8_t> ct(L::kCt);
		expecting(L::encrypt(ct.data(), mu.data(), pk.data(), g2out.data()) == 0, "encrypt failed");
		vector<uint8_t> ct_salt = ct;
		ct_salt.insert(ct_salt.end(), salt.begin(), salt.end());
		check(name + "Enc ct", sha256(ct_salt) == unhex(kat.sha_ct));

		vector<uint8_t> m(L::kMsg);
		expecting(L::decrypt(m.data(), ct.data(), sk.data()) == 0, "decrypt failed");
		check(name + "Dec", m == mu);
	}
}

// Hhat(h_in) by its definition (frodo.h): the seed part, then each 16-bit
// little-endian word of SHAKE(h_in) reduced mod q, encoded as a public key.
template <int N>
static vector<uint8_t> hhat_by_definition(const vector<uint8_t> &h_in) {
	using L = Level<N>;
	const vector<uint8_t> out = xof(L::kShake256, h_in, 16 + 2 * L::kN * 8);
	vector<uint16_t> h(L::kN * 8);
	for (size_t i = 0; i < h.size(); ++i)
		h[i] = (uint16_t)((out[16 + 2 * i] | (out[16 + 2 * i + 1] << 8)) & ((1u << L::kLogQ) - 1));
	vector<uint8_t> enc(out.begin(), out.begin() + 16);
	const vector<uint8_t> packed = pack(h, L::kLogQ);
	enc.insert(enc.end(), packed.begin(), packed.end());
	return enc;
}

template <int N>
static void test_bmm_keys() {
	using L = Level<N>;
	const string name = "FrodoPKE-" + to_string(N) + " ";
	PRG prg;
	vector<uint8_t> coins(L::kKeygenCoins), h_mine(81), h_other(81), m(L::kMsg),
	    enc_coins(L::kEncCoins);
	prg.random_data_unaligned(coins.data(), (int64_t)coins.size());
	prg.random_data_unaligned(h_mine.data(), (int64_t)h_mine.size());
	prg.random_data_unaligned(h_other.data(), (int64_t)h_other.size());
	prg.random_data_unaligned(m.data(), (int64_t)m.size());
	prg.random_data_unaligned(enc_coins.data(), (int64_t)enc_coins.size());

	// With r = 0, the sender's keys are Hhat of its two inputs.
	vector<uint8_t> zero(L::kPk, 0), pk0(L::kPk), pk1(L::kPk);
	expecting(L::sender_keys(pk0.data(), pk1.data(), zero.data(), h_mine.data(),
	                         h_other.data(), h_mine.size()) == 0, "sender_keys failed");
	check(name + "Hhat matches its definition",
	      pk0 == hhat_by_definition<N>(h_mine) && pk1 == hhat_by_definition<N>(h_other));

	// The receiver's r is its key minus Hhat: XOR on the seed, minus mod q on B.
	vector<uint8_t> pk(L::kPk), sk(L::kSk), r(L::kPk), sk_r(L::kSk);
	expecting(L::keygen(pk.data(), sk.data(), coins.data()) == 0, "keygen failed");
	expecting(L::receiver_key(r.data(), sk_r.data(), coins.data(), h_mine.data(),
	                          h_mine.size()) == 0, "receiver_key failed");
	const vector<uint8_t> h = hhat_by_definition<N>(h_mine);
	vector<uint16_t> pb = unpack(pk.data() + 16, L::kN * 8, L::kLogQ);
	const vector<uint16_t> hb = unpack(h.data() + 16, L::kN * 8, L::kLogQ);
	for (size_t i = 0; i < pb.size(); ++i)
		pb[i] = (uint16_t)((pb[i] - hb[i]) & ((1u << L::kLogQ) - 1));
	vector<uint8_t> want(16);
	for (int i = 0; i < 16; ++i) want[i] = pk[i] ^ h[i];
	const vector<uint8_t> packed = pack(pb, L::kLogQ);
	want.insert(want.end(), packed.begin(), packed.end());
	check(name + "receiver's r is pk - Hhat", r == want && sk_r == sk);

	// The receiver's branch in either position gets back pk.
	expecting(L::sender_keys(pk0.data(), pk1.data(), r.data(), h_mine.data(),
	                         h_other.data(), h_mine.size()) == 0, "sender_keys failed");
	check(name + "r + Hhat cancels (branch 0)", pk0 == pk && pk1 != pk);
	expecting(L::sender_keys(pk0.data(), pk1.data(), r.data(), h_other.data(),
	                         h_mine.data(), h_mine.size()) == 0, "sender_keys failed");
	check(name + "r + Hhat cancels (branch 1)", pk1 == pk && pk0 != pk);
	check(name + "the other key has its own matrix seed",
	      memcmp(pk0.data(), pk.data(), 16) != 0);

	vector<uint8_t> ct(L::kCt), m2(L::kMsg);
	expecting(L::encrypt(ct.data(), m.data(), pk1.data(), enc_coins.data()) == 0, "encrypt failed");
	expecting(L::decrypt(m2.data(), ct.data(), sk_r.data()) == 0, "decrypt failed");
	check(name + "Enc under the sender's key, Dec with the receiver's", m2 == m);
}

// Feeds a protocol a fixed byte string as everything it receives, and counts
// what it sends.
class ScriptedIO final : public IOChannel {
public:
	explicit ScriptedIO(vector<uint8_t> input) : input_(std::move(input)) {}
	int64_t sent = 0, read = 0;
	void send_data_internal(const void *, int64_t nbyte) override { sent += nbyte; }
	void recv_data_internal(void *out, int64_t nbyte) override {
		expecting(nbyte >= 0 && read + nbyte <= (int64_t)input_.size(),
		          "ScriptedIO: input exhausted");
		memcpy(out, input_.data() + read, (size_t)nbyte);
		read += nbyte;
	}

private:
	vector<uint8_t> input_;
};

template <int N>
static void test_peer_bytes() {
	using L = Level<N>;
	const string name = "BMMFrodo" + to_string(N) + " ";
	const block sid = makeBlock(0x5157C0DEULL, (uint64_t)N);
	const int64_t first = (int64_t)L::kPk + 64, reply = 2 * (int64_t)L::kCt;
	{
		// Every byte string is an element of G, so any r is a valid message.
		ScriptedIO io(vector<uint8_t>((size_t)first, 0xFF));
		BMMFrodo_T<N> ot(&io);
		ot.set_sid(sid);
		block d0 = makeBlock(1, 2), d1 = makeBlock(3, 4);
		ot.send(&d0, &d1, 1);
		check(name + "sender accepts any r", io.read == first && io.sent == reply);
	}
	{
		// Any reply decrypts to some string.
		ScriptedIO io(vector<uint8_t>((size_t)reply, 0xFF));
		BMMFrodo_T<N> ot(&io);
		ot.set_sid(sid);
		bool b = true;
		block out;
		ot.recv(&out, &b, 1);
		check(name + "receiver decrypts any reply", io.sent == first && io.read == reply);
	}
	{
		ScriptedIO io({});
		BMMFrodo_T<N> ot(&io);
		ot.set_sid(sid);
		block d = zero_block;
		bool b = false;
		ot.send(&d, &d, 0);
		ot.recv(&d, &b, 0);
		check(name + "zero OTs move no bytes", io.sent == 0 && io.read == 0);
	}
}

// Level 1344's calls on a thread with a 128 KiB stack, musl's default for
// the threads it creates: their large arrays live on the heap. ASan's
// redzones enlarge every frame, so under ASan the stack is 1 MiB.
#if defined(__SANITIZE_ADDRESS__)
#define EMP_TEST_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define EMP_TEST_ASAN 1
#endif
#endif

static void *run_1344(void *) {
	// A spawned thread draws from its own deterministic lane.
	emp::deterministic_lane_scope lane(0x1344);
	test_bmm_keys<1344>();
	return nullptr;
}

static void test_small_stack() {
#if defined(EMP_TEST_ASAN)
	const size_t stack = 1 << 20;
#else
	const size_t stack = 128 * 1024;
#endif
	pthread_attr_t attr;
	pthread_attr_init(&attr);
	pthread_attr_setstacksize(&attr, stack);
	pthread_t t;
	const bool ok = pthread_create(&t, &attr, run_1344, nullptr) == 0
	             && pthread_join(t, nullptr) == 0;
	pthread_attr_destroy(&attr);
	check("FrodoPKE-1344 on a " + to_string(stack / 1024) + " KiB thread stack", ok);
}

int main() {
	test_known_answers<640>();
	test_known_answers<976>();
	test_known_answers<1344>();
	test_bmm_keys<640>();
	test_bmm_keys<976>();
	test_bmm_keys<1344>();
	test_peer_bytes<640>();
	test_peer_bytes<976>();
	test_peer_bytes<1344>();
	test_small_stack();
	if (failures) {
		cout << failures << " check(s) failed\n";
		return 1;
	}
	cout << "all checks passed\n";
	return 0;
}
