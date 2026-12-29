#include "emp-ot/emp-ot.h"
#include "emp-tool/emp-tool.h"

using namespace emp;
using namespace std;

int party, port;

// Oracle check for an f2k VOLE triple: BOB ships its delta and the y (= mac)
// blocks; ALICE re-derives gfmul(delta, x) ^ k and compares against y.
void check_triple(const block delta,
                  const block *x,
                  const block *y,
                  int64_t size,
                  NetIO *io) {
  if (party == BOB) {
    // BOB holds Δ, so its val half is zero (its LPN folds mac only).
    for (int64_t i = 0; i < size; ++i) {
      if (memcmp(&x[i], &zero_block, sizeof(block)) != 0) {
        std::cout << "Δ-holder val nonzero at index: " << i << std::endl;
        abort();
      }
    }
    io->send_data(&delta, sizeof(block));
    io->send_data(y, size * sizeof(block));
    io->flush();
  } else {
    block delta_;
    block *k = new block[size];
    io->recv_data(&delta_, sizeof(block));
    io->recv_data(k, size * sizeof(block));
    for (int64_t i = 0; i < size; ++i) {
      block tmp;
      gfmul(delta_, x[i], &tmp);
      tmp = tmp ^ k[i];
      if ((memcmp(&tmp, &y[i], sizeof(block))) != 0) {
        std::cout << "triple error at index: " << i << std::endl;
        abort();
      }
    }
    delete[] k;
  }
}

// CI uses a smaller Ferret parameter set and few iterations so the suite
// finishes fast regardless of build mode.
static constexpr auto kSvoleParam   = tuning::ferret_b9;
static constexpr int  kOneshotIters = 2;

// Differential check for the carrier's strided chi·mac fold. The reference
// reduces every product independently; accumulate_VW must return the identical
// field element while deferring reduction until the end.
bool test_accumulate_vw() {
  const block seed = makeBlock(0x6d61632d666f6c64ULL,
                               0x6465666572726564ULL);
  PRG prg(&seed);
  constexpr int64_t sizes[] = {0, 1, 2, 3, 4, 5, 7, 16, 127, 128, 1024};

  for (int64_t size : sizes) {
    std::vector<block> chi(size);
    std::vector<AuthValueF2k> leaves(size);
    if (size > 0) prg.random_block(chi.data(), size);
    for (int64_t i = 0; i < size; ++i) {
      prg.random_block(&leaves[i].val, 1);
      prg.random_block(&leaves[i].mac, 1);
    }

    block expected = zero_block;
    for (int64_t i = 0; i < size; ++i) {
      block product;
      gfmul(chi[i], leaves[i].mac, &product);
      expected = expected ^ product;
    }

    block actual = all_one_block;
    AuthValueF2k::accumulate_VW(actual, chi.data(), leaves.data(), size);
    if (!cmpBlock(&actual, &expected, 1)) {
      std::cerr << "AuthValueF2k::accumulate_VW mismatch at size "
                << size << std::endl;
      return false;
    }
  }
  return true;
}

// Streaming-path exercise: begin -> many next -> end.
// Walks chunk-by-chunk through two rounds of outputs, verifying each.
void test_streaming(NetIO *io, int svole_party) {
  F2kVOLE<AuthValueF2k> vtriple(svole_party, io,
                                /*malicious=*/true, kSvoleParam);
  const block Delta = (svole_party == BOB) ? vtriple.delta() : zero_block;

  const int64_t chunk = vtriple.chunk_size();
  const int64_t per_round = vtriple.chunk_aligned_buf_sz();
  std::vector<AuthValueF2k> buf(chunk);
  std::vector<block> buf_x(chunk), buf_yz(chunk);

  // Two rounds via the streaming API. setup_done flips inside the first
  // begin (lazy bootstrap).
  vtriple.begin();

  const int64_t total_chunks = (per_round / chunk) * 2;
  for (int64_t i = 0; i < total_chunks; ++i) {
    vtriple.next(buf.data());
    for (int64_t k = 0; k < chunk; ++k) {
      buf_x[k]  = buf[k].val;
      buf_yz[k] = buf[k].mac;
    }
    check_triple(Delta, buf_x.data(), buf_yz.data(), chunk, io);
  }
  vtriple.end();
}

// The public LPN matrix is seeded with RO(domain, sid) of the sid set
// before bootstrap (svole.h).
static void check_lpn_seed(block key, const char *domain, block sid) {
  const block want = svole_lpn_seed(domain, sid);
  if (!cmpBlock(&key, &want, 1)) {
    std::cout << "LPN seed is not RO(domain, sid)" << std::endl;
    abort();
  }
}

// One-shot path: run(out, num) with chunk-aligned num
// (`num = chunk_aligned_buf_sz()`). Runs under a non-default session id.
void test_oneshot(NetIO *io, int svole_party) {
  F2kVOLE<AuthValueF2k> vtriple(svole_party, io,
                                /*malicious=*/true, kSvoleParam);
  const block sid = makeBlock(0x66326b766f6c652dULL, 0x6f6e6573686f742dULL);
  vtriple.set_sid(SessionID(sid));
  const block Delta = (svole_party == BOB) ? vtriple.delta() : zero_block;

  const int64_t per_round = vtriple.chunk_aligned_buf_sz();
  std::vector<AuthValueF2k> buf(per_round);
  std::vector<block> buf_x(per_round), buf_yz(per_round);

  for (int i = 0; i < kOneshotIters; ++i) {
    vtriple.run(buf.data(), per_round);
    for (int64_t k = 0; k < per_round; ++k) {
      buf_x[k]  = buf[k].val;
      buf_yz[k] = buf[k].mac;
    }
    check_triple(Delta, buf_x.data(), buf_yz.data(), per_round, io);
  }
  check_lpn_seed(vtriple.lpn_->prg_key(), AuthValueF2k::kLpnSeedDomain, sid);
}

// An F2kVOLE over the caller's Ferret. Every raw COT comes from the session
// the caller holds open, so the values must verify under that Ferret's Δ, and
// the COTs the caller draws between two runs must still verify under it. Each
// run draws a whole round, or, with `trees` > 0, that many trees and a
// partial one.
void test_given_ferret(NetIO *io, int svole_party, PrimalLPNParameter param,
                       int64_t trees) {
  SilentFerret ferret(svole_party == BOB ? ALICE : BOB, io,
                      /*malicious=*/true);
  ferret.begin();
  {
    F2kVOLE<AuthValueF2k> vtriple(svole_party, io, /*malicious=*/true, param,
                                  &ferret);
    expecting(!vtriple.owns_ferret(), "the sVOLE built a Ferret of its own");
    const block Delta = (svole_party == BOB) ? ferret.Delta : zero_block;
    if (svole_party == BOB) {
      const block d = vtriple.delta();
      expecting(cmpBlock(&d, &Delta, 1), "the sVOLE's Δ is not the Ferret's");
    }

    const int64_t num = trees > 0 ? trees * vtriple.chunk_size() + 5
                                  : vtriple.chunk_aligned_buf_sz();
    constexpr int64_t kCots = 1000;
    std::vector<AuthValueF2k> buf(num);
    std::vector<block> buf_x(num), buf_yz(num), cot(kCots), cot_x(kCots);
    for (int i = 0; i < kOneshotIters; ++i) {
      vtriple.run(buf.data(), num);
      for (int64_t k = 0; k < num; ++k) {
        buf_x[k]  = buf[k].val;
        buf_yz[k] = buf[k].mac;
      }
      check_triple(Delta, buf_x.data(), buf_yz.data(), num, io);

      // A COT is the triple (choice bit, block): the same oracle checks it.
      ferret.next_n(cot.data(), kCots);
      for (int64_t k = 0; k < kCots; ++k)
        cot_x[k] = (svole_party == BOB) ? zero_block
                                        : makeBlock(0, getLSB(cot[k]));
      check_triple(Delta, cot_x.data(), cot.data(), kCots, io);
    }
  }
  ferret.end();
}

int main(int argc, char **argv) {
  if (!test_accumulate_vw()) return 1;

  party = parse_party(argv);
  port = peer_port();

  auto io = (party == ALICE) ? NetIO::listen(port) : NetIO::connect(peer_ip(), port);

  std::cout << std::endl
            << "------------ VOLE f2k (streaming) ------------" << std::endl
            << std::endl;
  test_streaming(io.get(), party);

  std::cout << std::endl
            << "------------ VOLE f2k (one-shot) ------------" << std::endl
            << std::endl;
  test_oneshot(io.get(), party);

  // Two rounds at a parameter set whose bootstrap packs the Ferret's COTs
  // directly, and a few trees at one whose bootstrap nests a smaller sVOLE.
  std::cout << std::endl
            << "------------ VOLE f2k (given Ferret) ------------" << std::endl
            << std::endl;
  test_given_ferret(io.get(), party, kSvoleParam, 0);
  test_given_ferret(io.get(), party, tuning::ferret_b11, 3);

  return 0;
}
