// SoftSpoken window streams (SoftSpoken::clone_window, softspoken.h): a second
// stream over a bootstrapped stream's leaves and on its channel that extends
// only the widest chunks, the fewest with at least min_bits bits, and whose
// COTs are correlated on bit 0 and those chunks' bits of Δ, at
// window_chunks(min_bits) - 1 correction bits each.
//
//   * Honest batches at every supported k, with windows of at least 41 and 42
//     bits: every window COT satisfies M = K ⊕ u·Δ on bit 0 and the window
//     under the parent's Δ, both blocks are zero on every other bit, and
//     neither the choice bits nor the keys are degenerate. The receiver sends
//     exactly window_chunks(min_bits) - 1 bits per COT, the count rounded up
//     to 128, and per check one sacrificial 128-COT chunk, Ũ and the digest;
//     the sender sends nothing. The parent then draws and checks a full batch.
//     Semi-honest streams give the same, without the checks. A lane of a
//     window stream extends the same window on its own channel.
//   * A window stream's own check(), certified tail, counted tail and
//     uncounted session.
//   * Its keystream: its MACs differ from the parent's at the same positions
//     of the parent's first session, and two window streams of one parent
//     differ.
//   * The parent is unchanged: with the receiver's trees and Δ fixed, the full
//     batches before and after a window batch, their corrections on the wire
//     and the sizes of their checks are the same with and without the window
//     batch.
//   * A cheating receiver, at k = 8 and, in optimized builds, at k = 12
//     (chunks of two widths). Its
//     bytes are changed on the wire under a transcript both parties share
//     (CheatChannel), so only the fold decides. A changed correction of window
//     chunk i passes exactly when chunk i of Δ is zero, the one value the
//     change guesses, in a batch chunk or in the sacrificial chunk, and the
//     COTs it leaves are correct; the parent's check, which runs first, passes
//     either way. A changed Ũ or digest fails. A changed correction of the
//     parent fails the parent's check.
//   * Refused uses: a window stream before the bootstrap, a window stream of
//     a window stream, windows of 0 bits and of more bits than the chunks
//     above chunk 0 hold, and the hashing wrappers on a window stream;
//     send_cot / recv_cot give window COTs.
// A refused use and a failed check abort (expecting()), so each one runs in a
// forked child whose exit status and message are checked, as test_aesop_ot.cpp
// does.
//
// Single-process (threads for the two parties over a bounded in-memory channel;
// no `run`).
#include "emp-ot/emp-ot.h"

#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <initializer_list>
#include <iostream>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <thread>
#include <utility>
#include <vector>

using namespace emp;

namespace {

constexpr const char* kCheckFailed = "SoftSpoken subspace VOLE check failed";
constexpr const char* kParentChecked = "the parent's check passed";

// Runs fn in a forked child, checks that it exits 1 through expecting() with
// every one of `messages` in its diagnostic, and returns the diagnostic.
template <typename F>
std::string expect_rejected(const char* label, std::initializer_list<const char*> messages, F&& fn) {
  std::fflush(stdout);
  std::fflush(stderr);
  int stderr_pipe[2];
  expecting(pipe(stderr_pipe) == 0, "expect_rejected: pipe failed");
  const pid_t pid = fork();
  if (pid == 0) {
    close(stderr_pipe[0]);
    dup2(stderr_pipe[1], STDERR_FILENO);
    close(stderr_pipe[1]);
    setvbuf(stderr, nullptr, _IONBF, 0);
    alarm(20);
    std::forward<F>(fn)();
    _exit(0);
  }
  close(stderr_pipe[1]);
  expecting(pid > 0, "expect_rejected: fork failed");
  std::string diagnostic;
  char buf[256];
  for (;;) {
    const ssize_t got = read(stderr_pipe[0], buf, sizeof(buf));
    if (got > 0) {
      diagnostic.append(buf, static_cast<std::size_t>(got));
      continue;
    }
    if (got < 0 && errno == EINTR) continue;
    break;
  }
  close(stderr_pipe[0]);
  int status = 0;
  expecting(waitpid(pid, &status, 0) == pid, "expect_rejected: waitpid failed");
  bool ok = WIFEXITED(status) && WEXITSTATUS(status) == 1;
  for (const char* message : messages) ok = ok && diagnostic.find(message) != std::string::npos;
  if (!ok)
    std::cerr << label << ": expected exit 1 with its messages, status=" << status << ", stderr=\"" << diagnostic
              << "\"\n";
  expecting(ok, "a window-stream run that must abort did not, or aborted elsewhere");
  return diagnostic;
}

// One direction of a bounded in-memory transport, about as much as a TCP
// connection buffers.
class BytePipe {
 public:
  void send(std::span<const std::uint8_t> in) {
    std::unique_lock lock(mutex_);
    for (std::size_t pos = 0; pos < in.size();) {
      wait(lock, [&] { return used_ < bytes_.size(); });
      const auto count = std::min({in.size() - pos, bytes_.size() - used_, bytes_.size() - write_});
      std::memcpy(bytes_.data() + write_, in.data() + pos, count);
      write_ = (write_ + count) % bytes_.size();
      used_ += count;
      pos += count;
      ready_.notify_all();
    }
  }
  void recv(std::span<std::uint8_t> out) {
    std::unique_lock lock(mutex_);
    for (std::size_t pos = 0; pos < out.size();) {
      wait(lock, [&] { return used_ > 0; });
      const auto count = std::min({out.size() - pos, used_, bytes_.size() - read_});
      std::memcpy(out.data() + pos, bytes_.data() + read_, count);
      read_ = (read_ + count) % bytes_.size();
      used_ -= count;
      pos += count;
      ready_.notify_all();
    }
  }
  void drained() {
    std::lock_guard lock(mutex_);
    expecting(!used_, "memory channel not drained");
  }

 private:
  template <class F>
  void wait(std::unique_lock<std::mutex>& lock, F ready) {
    expecting(ready_.wait_for(lock, std::chrono::seconds(15), ready), "memory channel deadline expired");
  }
  std::vector<std::uint8_t> bytes_ = std::vector<std::uint8_t>(std::size_t{1} << 20);
  std::mutex mutex_;
  std::condition_variable ready_;
  std::size_t read_ = 0, write_ = 0, used_ = 0;
};

// A bounded in-memory channel that keeps every byte it sends.
class MemoryIO final : public IOChannel {
 public:
  MemoryIO(BytePipe& incoming, BytePipe& outgoing) : in_(incoming), out_(outgoing) {}
  std::vector<std::uint8_t> sent;
  void send_data_internal(const void* input, int64_t count) override {
    expecting(count >= 0, "negative memory send");
    const auto* bytes = static_cast<const std::uint8_t*>(input);
    sent.insert(sent.end(), bytes, bytes + count);
    out_.send({bytes, static_cast<std::size_t>(count)});
  }
  void recv_data_internal(void* output, int64_t count) override {
    expecting(count >= 0, "negative memory receive");
    in_.recv({static_cast<std::uint8_t*>(output), static_cast<std::size_t>(count)});
  }

 private:
  BytePipe& in_;
  BytePipe& out_;
};

// The channel of a cheating party: it changes chosen bytes of what the party
// sends before they reach `inner`, and uses inner's transcript. Both parties'
// transcripts then hold the bytes that crossed the wire, as they would for a
// party that computed those bytes itself, so the two draw the same challenges.
class CheatChannel final : public IOChannel {
 public:
  explicit CheatChannel(IOChannel& inner) : inner_(inner) { use_transcript_of(&inner); }
  // XOR `mask` into the byte `offset` bytes after this call, for each flip.
  struct Flip {
    std::uint64_t offset;
    std::uint8_t mask;
  };
  void arm(const std::vector<Flip>& flips) {
    flips_ = flips;
    for (Flip& f : flips_) f.offset += passed_;
  }
  void send_data_internal(const void* input, int64_t count) override {
    const auto* bytes = static_cast<const std::uint8_t*>(input);
    std::vector<std::uint8_t> out(bytes, bytes + count);
    for (const Flip& f : flips_)
      if (f.offset >= passed_ && f.offset < passed_ + static_cast<std::uint64_t>(count)) {
        out[f.offset - passed_] ^= f.mask;
        ++applied;
      }
    passed_ += static_cast<std::uint64_t>(count);
    inner_.send_data(out.data(), count);
  }
  void recv_data_internal(void* output, int64_t count) override { inner_.recv_data(output, count); }
  void flush() override { inner_.flush(); }
  int applied = 0;   // flips made so far

 private:
  IOChannel& inner_;
  std::vector<Flip> flips_;
  std::uint64_t passed_ = 0;
};

// A thread for one party: on a deterministic-mode build, on its own lane drawn
// on the spawning thread, as ThreadPool assigns them.
template <class F>
std::thread party_thread(F f) {
  if constexpr (is_deterministic_mode()) {
    const auto lane = next_deterministic_child_lane();
    return std::thread([lane, f] {
      deterministic_lane_scope scope(lane);
      f();
    });
  } else {
    return std::thread(f);
  }
}

struct MemoryPair {
  BytePipe to_sender, to_receiver;
  MemoryIO sender{to_sender, to_receiver}, receiver{to_receiver, to_sender};
  template <class S, class R>
  void run(S send, R recv) {
    std::thread st = party_thread(send);
    std::thread rt = party_thread(recv);
    st.join();
    rt.join();
    to_sender.drained();
    to_receiver.drained();
  }
};

// SoftSpoken<K> whose PRG, the source of a receiver's trees, starts from a
// given seed, so that two receivers built from one seed hold the same trees.
template <int K>
struct SeededSoftSpoken final : SoftSpoken<K> {
  SeededSoftSpoken(int party, IOChannel* io, const block* seed, bool malicious) : SoftSpoken<K>(party, io, malicious) {
    if (seed != nullptr) this->prg.reseed(seed);
  }
};

// The two parties of one stream over the default base OT, in malicious mode
// unless told otherwise.
template <int K>
struct Parties {
  MemoryPair wire;
  CheatChannel cheat{wire.receiver};
  std::unique_ptr<SoftSpoken<K>> sender, receiver;
  block delta;

  Parties(const bool* delta_bits, std::uint64_t tag, const block* tree_seed = nullptr, bool cheating = false,
          bool malicious = true) {
    IOChannel* receiver_io = cheating ? static_cast<IOChannel*>(&cheat) : &wire.receiver;
    sender = std::make_unique<SeededSoftSpoken<K>>(ALICE, &wire.sender, nullptr, malicious);
    receiver = std::make_unique<SeededSoftSpoken<K>>(BOB, receiver_io, tree_seed, malicious);
    const block sid = makeBlock(0x77696e646f77, tag);
    sender->set_sid(sid);
    receiver->set_sid(sid);
    sender->set_delta(delta_bits);
    delta = sender->Delta;
  }
  // Both parties open their session, draw the 128-COT prefix and check it.
  void bootstrap(BlockVec& keys, BlockVec& macs) {
    keys.resize(128);
    macs.resize(128);
    wire.run(
        [&] {
          sender->begin();
          sender->next_n(keys.data(), 128);
          sender->check();
        },
        [&] {
          receiver->begin();
          receiver->next_n(macs.data(), 128);
          receiver->check();
        });
  }
  std::uint64_t receiver_sent() const { return wire.receiver.send_counter; }
  std::uint64_t sender_sent() const { return wire.sender.send_counter; }
};

bool is_zero(block x) { return cmpBlock(&x, &zero_block, 1); }

// Δ with every chunk of every k nonzero.
void delta_pattern(bool bits[128]) {
  for (int i = 0; i < 128; ++i) bits[i] = (i % 3) != 1;
  bits[0] = true;
}

// Δ with the bits of chunks first..last cleared.
template <int K>
void delta_zero_chunks(bool bits[128], int first, int last) {
  delta_pattern(bits);
  for (int i = softspoken::bit_offset<K>(first); i < softspoken::bit_offset<K>(last + 1); ++i) bits[i] = false;
}

// Full COTs: M = K ⊕ u·Δ on every bit, u in bit 0 of M, bit 0 of K clear.
void verify_full(const BlockVec& keys, const BlockVec& macs, block delta) {
  expecting(keys.size() == macs.size(), "full COT output size");
  for (std::size_t i = 0; i < keys.size(); ++i) {
    const block want = keys[i] ^ (getLSB(macs[i]) ? delta : zero_block);
    expecting(!getLSB(keys[i]) && cmpBlock(&want, &macs[i], 1), "full COT relation failed");
  }
}

// Window COTs under the parent's Δ: the relation on bit 0 and the window, zero
// on every other bit.
template <int K>
void verify_window(const BlockVec& keys, const BlockVec& macs, block delta, int min_bits) {
  const block mask = SoftSpoken<K>::window_mask(min_bits);
  const block outside = mask ^ all_one_block;
  expecting(keys.size() == macs.size(), "window COT output size");
  for (std::size_t i = 0; i < keys.size(); ++i) {
    const bool u = getLSB(macs[i]);
    expecting(is_zero((macs[i] ^ keys[i] ^ (u ? delta : zero_block)) & mask),
              "window COT: M = K + u Delta fails on bit 0 or the window");
    expecting(is_zero(keys[i] & outside) && is_zero(macs[i] & outside), "window COT: a bit outside the window is set");
    expecting(!getLSB(keys[i]), "window COT: bit 0 of a key is set");
  }
}

// The window bits alone: window_mask() without bit 0.
template <int K>
block window_bits(int min_bits) {
  return SoftSpoken<K>::window_mask(min_bits) ^ makeBlock(0, 1);
}

// Neither the choice bits nor the window keys of a batch are degenerate.
template <int K>
void expect_random_looking(const BlockVec& keys, const BlockVec& macs, int min_bits) {
  const auto n = static_cast<int64_t>(keys.size());
  int64_t ones = 0;
  block any = zero_block, all = all_one_block, any_mac = zero_block, all_mac = all_one_block;
  for (int64_t i = 0; i < n; ++i) {
    ones += getLSB(macs[i]);
    any = any | keys[i];
    all = all & keys[i];
    any_mac = any_mac | macs[i];
    all_mac = all_mac & macs[i];
  }
  expecting(5 * ones > 2 * n && 5 * ones < 3 * n, "window COT: the choice bits are far from balanced");
  const block w = window_bits<K>(min_bits);
  any = any & w;
  any_mac = any_mac & w;
  expecting(cmpBlock(&w, &any, 1) && is_zero(all & w), "window COT: a window bit is the same in every key");
  expecting(cmpBlock(&w, &any_mac, 1) && is_zero(all_mac & w), "window COT: a window bit is the same in every MAC");
}

// What a window stream's receiver sends: per 128 COTs one block per window
// chunk after the first; per check one such chunk, then Ũ and the digest.
template <int K>
std::uint64_t block_bytes(int min_bits) {
  return 16 * static_cast<std::uint64_t>(SoftSpoken<K>::window_chunks(min_bits) - 1);
}
template <int K>
std::uint64_t window_bytes(int64_t count, int min_bits) {
  return block_bytes<K>(min_bits) * static_cast<std::uint64_t>((count + 127) / 128);
}
template <int K>
std::uint64_t window_check_bytes(int min_bits) {
  return block_bytes<K>(min_bits) + 48;
}
// The full stream's, for comparison.
template <int K>
constexpr std::uint64_t kFullBlockBytes = 16 * (SoftSpoken<K>::n - 1);
template <int K>
constexpr std::uint64_t kFullCheckBytes = kFullBlockBytes<K> + 48;

// The window's chunks and mask at the sizes the tests use: the widest chunks,
// from the top.
static_assert(SoftSpoken<8>::window_chunks(40) == 5 && SoftSpoken<8>::window_chunks(41) == 6 &&
              SoftSpoken<8>::window_chunks(42) == 6 && SoftSpoken<8>::window_chunks(120) == 15 &&
              SoftSpoken<8>::window_chunks(121) == -1 && SoftSpoken<8>::window_chunks(0) == -1);
static_assert(SoftSpoken<10>::window_chunks(41) == 5 && SoftSpoken<12>::window_chunks(41) == 4 &&
              SoftSpoken<14>::window_chunks(42) == 3 && SoftSpoken<14>::window_chunks(43) == 4 &&
              SoftSpoken<16>::window_chunks(42) == 3 && SoftSpoken<4>::window_chunks(42) == 11 &&
              SoftSpoken<2>::window_chunks(42) == 21);
static_assert(kFullBlockBytes<8> == 240 && kFullCheckBytes<8> == 288);

// One honest window batch of `count` COTs, counted, between two full batches.
// A semi-honest stream runs no check, so its checks send nothing.
template <int K>
void honest(int64_t count, int min_bits, bool malicious = true) {
  bool bits[128];
  delta_pattern(bits);
  Parties<K> p(bits, 0x10000 * K + 0x100 * min_bits + count % 0x100, nullptr, false, malicious);
  const std::uint64_t window_check = malicious ? window_check_bytes<K>(min_bits) : 0;
  const std::uint64_t full_check = malicious ? kFullCheckBytes<K> : 0;
  BlockVec prefix_keys, prefix_macs;
  p.bootstrap(prefix_keys, prefix_macs);
  verify_full(prefix_keys, prefix_macs, p.delta);

  auto ws = p.sender->clone_window(min_bits);
  auto wr = p.receiver->clone_window(min_bits);
  const block window_delta = p.delta & SoftSpoken<K>::window_mask(min_bits);
  expecting(cmpBlock(&ws->Delta, &window_delta, 1) && is_zero(wr->Delta),
            "a window stream's Delta is not the parent's on bit 0 and the window");

  // The batch: window_chunks - 1 bits per COT, from the receiver alone.
  BlockVec keys(count), macs(count);
  std::uint64_t r0 = p.receiver_sent();
  const std::uint64_t s0 = p.sender_sent();
  p.wire.run(
      [&] {
        ws->begin(count);
        ws->next_n(keys.data(), count);
      },
      [&] {
        wr->begin(count);
        wr->next_n(macs.data(), count);
      });
  expecting(p.receiver_sent() - r0 == window_bytes<K>(count, min_bits),
            "a window batch's corrections have the wrong size");

  // Its check: one sacrificial chunk, Ũ and the digest.
  r0 = p.receiver_sent();
  p.wire.run([&] { ws->check(); }, [&] { wr->check(); });
  expecting(p.receiver_sent() - r0 == window_check, "a window check has the wrong size");

  // Checked and idle: a second check and the close send nothing.
  r0 = p.receiver_sent();
  p.wire.run(
      [&] {
        ws->check();
        ws->end();
      },
      [&] {
        wr->check();
        wr->end();
      });
  expecting(p.receiver_sent() == r0 && p.sender_sent() == s0, "an idle window check or close caused traffic");
  verify_window<K>(keys, macs, p.delta, min_bits);
  if (count >= 5000) expect_random_looking<K>(keys, macs, min_bits);

  // The parent goes on: a full batch past its certified tail, and its check.
  const int64_t more = p.sender->chunk_size() + 100;
  BlockVec full_keys(more), full_macs(more);
  r0 = p.receiver_sent();
  p.wire.run(
      [&] {
        p.sender->next_n(full_keys.data(), more);
        p.sender->check();
        p.sender->end();
      },
      [&] {
        p.receiver->next_n(full_macs.data(), more);
        p.receiver->check();
        p.receiver->end();
      });
  expecting(p.receiver_sent() - r0 ==
                kFullBlockBytes<K> * static_cast<std::uint64_t>(p.sender->chunk_size() / 128) + full_check,
            "the parent's batch after a window batch has the wrong size");
  verify_full(full_keys, full_macs, p.delta);
}

template <int K>
void honest_sizes(std::initializer_list<int64_t> counts) {
  for (const int min_bits : {41, 42})
    for (const int64_t count : counts) honest<K>(count, min_bits);
  std::cout << "SoftSpoken<" << K << "> window batches: " << SoftSpoken<K>::window_chunks(41) - 1 << " and "
            << SoftSpoken<K>::window_chunks(42) - 1 << " bits per COT for 41- and 42-bit windows against "
            << SoftSpoken<K>::n - 1 << "; counts";
  for (const int64_t count : counts) std::cout << ' ' << count;
  std::cout << '\n';
}

// A lane of a window stream extends the same window, on its own channel and
// under its own session id.
template <int K>
void window_lanes(int min_bits) {
  constexpr int64_t kCount = 3000;
  bool bits[128];
  delta_pattern(bits);
  Parties<K> p(bits, 0x20000 + K);
  BlockVec prefix_keys, prefix_macs;
  p.bootstrap(prefix_keys, prefix_macs);
  auto ws = p.sender->clone_window(min_bits);
  auto wr = p.receiver->clone_window(min_bits);
  MemoryPair lane_wire;
  auto ls = ws->clone_lane(&lane_wire.sender);
  auto lr = wr->clone_lane(&lane_wire.receiver);
  expecting(cmpBlock(&ls->Delta, &ws->Delta, 1), "a lane of a window stream has another Delta");
  BlockVec keys(kCount), macs(kCount);
  lane_wire.run(
      [&] {
        ls->begin(kCount);
        ls->next_n(keys.data(), kCount);
        ls->end();
      },
      [&] {
        lr->begin(kCount);
        lr->next_n(macs.data(), kCount);
        lr->end();
      });
  expecting(lane_wire.receiver.send_counter == window_bytes<K>(kCount, min_bits) + window_check_bytes<K>(min_bits),
            "a lane of a window stream sends the wrong number of bytes");
  verify_window<K>(keys, macs, p.delta, min_bits);
  p.wire.run([&] { p.sender->end(); }, [&] { p.receiver->end(); });
  std::cout << "SoftSpoken<" << K << "> lane of a window stream: the same window on its own channel\n";
}

// A window stream's check() keeps its certified tail, its counted session ends
// on a 128-COT unit, and an uncounted one on a whole chunk.
void streaming() {
  constexpr int kMin = 42;
  constexpr int64_t kTotal = 20000, kChunk = SoftSpoken<8>::kChunkOTs;
  static_assert(kChunk == 16384, "the test's sizes assume 16384-COT chunks");
  bool bits[128];
  delta_pattern(bits);
  Parties<8> p(bits, 0x5000);
  BlockVec prefix_keys, prefix_macs;
  p.bootstrap(prefix_keys, prefix_macs);
  auto ws = p.sender->clone_window(kMin);
  auto wr = p.receiver->clone_window(kMin);
  BlockVec keys(kTotal), macs(kTotal);
  std::uint64_t sent[5];
  auto session = [&](OTExtension& ot, BlockVec& out, bool measure) {
    ot.begin(kTotal);
    ot.next_n(out.data(), 1);   // a whole chunk
    ot.check();
    if (measure) sent[0] = p.receiver_sent();
    ot.next_n(out.data() + 1, 127);   // from the certified tail
    ot.check();
    ot.next_n(out.data() + 128, kChunk - 128);
    ot.check();
    if (measure) sent[1] = p.receiver_sent();
    ot.next_n(out.data() + kChunk, kTotal - kChunk);   // the counted tail
    if (measure) sent[2] = p.receiver_sent();
    ot.check();
    if (measure) sent[3] = p.receiver_sent();
    ot.check();
    ot.end();
    if (measure) sent[4] = p.receiver_sent();
  };
  const std::uint64_t start = p.receiver_sent();
  p.wire.run([&] { session(*ws, keys, false); }, [&] { session(*wr, macs, true); });
  const std::uint64_t check = window_check_bytes<8>(kMin);
  expecting(sent[0] - start == window_bytes<8>(kChunk, kMin) + check && sent[1] == sent[0] &&
                sent[2] - sent[1] == window_bytes<8>(kTotal - kChunk, kMin) && sent[3] - sent[2] == check &&
                sent[4] == sent[3],
            "a window stream's checks and tails have the wrong sizes");
  verify_window<8>(keys, macs, p.delta, kMin);

  // Uncounted: a whole chunk for 100 COTs, checked at the close.
  BlockVec more_keys(100), more_macs(100);
  const std::uint64_t r0 = p.receiver_sent();
  auto uncounted = [&](OTExtension& ot, BlockVec& out) {
    ot.begin();
    ot.next_n(out.data(), 100);
    ot.end();
  };
  p.wire.run([&] { uncounted(*ws, more_keys); }, [&] { uncounted(*wr, more_macs); });
  expecting(p.receiver_sent() - r0 == window_bytes<8>(kChunk, kMin) + check,
            "an uncounted window session has the wrong size");
  verify_window<8>(more_keys, more_macs, p.delta, kMin);
  p.wire.run([&] { p.sender->end(); }, [&] { p.receiver->end(); });
  std::cout << "window stream: check() keeps a certified tail; " << kTotal << " counted COTs in "
            << window_bytes<8>(kTotal, kMin) << " B and two checks of " << check << " B\n";
}

// A window stream's keystream is its own: at the positions of the parent's
// first session its MACs differ from the parent's on the window, and two window
// streams of one parent differ from each other.
void keystreams() {
  constexpr int kMin = 42;
  bool bits[128];
  delta_pattern(bits);
  Parties<8> p(bits, 0x6000);
  BlockVec prefix_keys, prefix_macs;
  p.bootstrap(prefix_keys, prefix_macs);
  std::unique_ptr<SoftSpoken<8>> ws[2], wr[2];
  BlockVec keys[2], macs[2];
  for (int w = 0; w < 2; ++w) {
    ws[w] = p.sender->clone_window(kMin);
    wr[w] = p.receiver->clone_window(kMin);
    keys[w].resize(128);
    macs[w].resize(128);
    p.wire.run(
        [&] {
          ws[w]->begin(128);
          ws[w]->next_n(keys[w].data(), 128);
          ws[w]->end();
        },
        [&] {
          wr[w]->begin(128);
          wr[w]->next_n(macs[w].data(), 128);
          wr[w]->end();
        });
    verify_window<8>(keys[w], macs[w], p.delta, kMin);
  }
  const block ids[3] = {p.sender->session_id().value(), ws[0]->session_id().value(), ws[1]->session_id().value()};
  expecting(!cmpBlock(&ids[0], &ids[1], 1) && !cmpBlock(&ids[0], &ids[2], 1) && !cmpBlock(&ids[1], &ids[2], 1),
            "a window stream shares a session id");
  const block rid[2] = {wr[0]->session_id().value(), wr[1]->session_id().value()};
  expecting(cmpBlock(&ids[1], &rid[0], 1) && cmpBlock(&ids[2], &rid[1], 1),
            "the two parties' window streams have different session ids");
  const block w = window_bits<8>(kMin);
  for (int i = 0; i < 128; ++i)
    expecting(!is_zero((prefix_macs[i] ^ macs[0][i]) & w) && !is_zero((prefix_macs[i] ^ macs[1][i]) & w) &&
                  !is_zero((macs[0][i] ^ macs[1][i]) & w),
              "a window stream repeats another stream's keystream");
  p.wire.run([&] { p.sender->end(); }, [&] { p.receiver->end(); });
  std::cout << "window stream: its keystream differs from the parent's and from a second window stream's\n";
}

// The parent's three full batches, each drawn and then checked, with or without
// a window batch before the last: the COTs of both parties, the receiver's
// corrections on the wire, and the size of each check.
struct FullBatches {
  BlockVec keys[3], macs[3];
  std::vector<std::uint8_t> corrections[3];
  std::uint64_t check_bytes[3];
};

FullBatches full_batches(bool with_window) {
  constexpr int kMin = 42;
  constexpr int64_t kSizes[3] = {128, 17000, 20000};
  bool bits[128];
  delta_pattern(bits);
  const block tree_seed = makeBlock(0x7472656573, 0x73656564);
  Parties<8> p(bits, 0x7000, &tree_seed);
  FullBatches out;
  for (int b = 0; b < 3; ++b) {
    if (b == 2 && with_window) {
      constexpr int64_t kWindow = 3000;
      auto ws = p.sender->clone_window(kMin);
      auto wr = p.receiver->clone_window(kMin);
      BlockVec keys(kWindow), macs(kWindow);
      auto batch = [&](OTExtension& ot, BlockVec& cots) {
        ot.begin(kWindow);
        ot.next_n(cots.data(), kWindow);
        ot.check();
        ot.end();
      };
      const std::uint64_t r0 = p.receiver_sent();
      p.wire.run([&] { batch(*ws, keys); }, [&] { batch(*wr, macs); });
      expecting(p.receiver_sent() - r0 == window_bytes<8>(kWindow, kMin) + window_check_bytes<8>(kMin),
                "the window batch between the full batches has the wrong size");
      verify_window<8>(keys, macs, p.delta, kMin);
    }
    out.keys[b].resize(kSizes[b]);
    out.macs[b].resize(kSizes[b]);
    const std::size_t before = p.wire.receiver.sent.size();
    p.wire.run(
        [&] {
          if (b == 0) p.sender->begin();
          p.sender->next_n(out.keys[b].data(), kSizes[b]);
        },
        [&] {
          if (b == 0) p.receiver->begin();
          p.receiver->next_n(out.macs[b].data(), kSizes[b]);
        });
    // Batch 0's bytes begin with the bootstrap's; a batch's corrections are its last chunk.
    const std::size_t chunk = kFullBlockBytes<8> * (SoftSpoken<8>::kChunkOTs / 128);
    expecting(p.wire.receiver.sent.size() - before >= chunk, "a full batch drew no new chunk");
    out.corrections[b].assign(p.wire.receiver.sent.end() - static_cast<std::ptrdiff_t>(chunk),
                              p.wire.receiver.sent.end());
    const std::uint64_t r0 = p.receiver_sent();
    p.wire.run([&] { p.sender->check(); }, [&] { p.receiver->check(); });
    out.check_bytes[b] = p.receiver_sent() - r0;
    verify_full(out.keys[b], out.macs[b], p.delta);
  }
  p.wire.run([&] { p.sender->end(); }, [&] { p.receiver->end(); });
  return out;
}

void parent_unchanged() {
  const FullBatches plain = full_batches(false), mixed = full_batches(true);
  for (int b = 0; b < 3; ++b) {
    expecting(plain.keys[b].size() == mixed.keys[b].size() &&
                  cmpBlock(plain.keys[b].data(), mixed.keys[b].data(), static_cast<int64_t>(plain.keys[b].size())) &&
                  cmpBlock(plain.macs[b].data(), mixed.macs[b].data(), static_cast<int64_t>(plain.macs[b].size())),
              "a window batch changed the parent's COTs");
    expecting(plain.corrections[b] == mixed.corrections[b], "a window batch changed the parent's corrections");
    expecting(plain.check_bytes[b] == kFullCheckBytes<8> && mixed.check_bytes[b] == kFullCheckBytes<8>,
              "a full check has the wrong size");
  }
  std::cout << "parent unchanged: three full batches (128, 17000 and 20000 COTs) give the same COTs and the same "
            << "corrections with and without a window batch before the third; every check is "
            << kFullCheckBytes<8> << " B\n";
}

// One run against a receiver whose bytes on the wire are changed. In order: a
// window batch of `count` COTs, a full batch of the parent that draws one new
// chunk, the parent's check, the window stream's check. `flips` are offsets
// into what the receiver sends from the window batch on, in that order. With
// `report`, the sender writes a line to stderr once the parent's check has
// passed, before it runs the window stream's.
template <int K>
void cheating_run(const bool* delta_bits, int64_t count, int min_bits, const std::vector<CheatChannel::Flip>& flips,
                  bool report = false) {
  Parties<K> p(delta_bits, 0x8000 + K, nullptr, /*cheating=*/true);
  BlockVec prefix_keys, prefix_macs;
  p.bootstrap(prefix_keys, prefix_macs);
  auto ws = p.sender->clone_window(min_bits);
  auto wr = p.receiver->clone_window(min_bits);
  const int64_t more = SoftSpoken<K>::kChunkOTs;
  BlockVec keys(count), macs(count), full_keys(more), full_macs(more);
  p.cheat.arm(flips);
  p.wire.run(
      [&] {
        ws->begin(count);
        ws->next_n(keys.data(), count);
        p.sender->next_n(full_keys.data(), more);
        p.sender->check();
        if (report) std::fprintf(stderr, "%s\n", kParentChecked);
        ws->check();
      },
      [&] {
        wr->begin(count);
        wr->next_n(macs.data(), count);
        p.receiver->next_n(full_macs.data(), more);
        p.receiver->check();
        wr->check();
      });
  // Accepted: every flip was made, and the COTs of both streams are correct.
  expecting(p.cheat.applied == static_cast<int>(flips.size()), "a flip missed the receiver's bytes");
  verify_window<K>(keys, macs, p.delta, min_bits);
  verify_full(full_keys, full_macs, p.delta);
  p.wire.run(
      [&] {
        ws->end();
        p.sender->end();
      },
      [&] {
        wr->end();
        p.receiver->end();
      });
}

template <int K>
void cheating_receiver(int min_bits) {
  constexpr int n = SoftSpoken<K>::n;
  constexpr int64_t kCount = 256;   // two blocks per correction vector
  const int lo = n - SoftSpoken<K>::window_chunks(min_bits);   // the window's first chunk
  const std::uint64_t batch = window_bytes<K>(kCount, min_bits), block = block_bytes<K>(min_bits);
  const std::uint64_t parent_chunk_bytes = kFullBlockBytes<K> * (SoftSpoken<K>::kChunkOTs / 128);
  // Offsets from the start of the window batch. The batch's corrections are
  // two blocks for each window chunk after the first, in order; the
  // sacrificial chunk has one block of each.
  auto in_batch = [&](int chunk, int blk) { return static_cast<std::uint64_t>((chunk - lo - 1) * 32 + blk * 16 + 5); };
  const std::uint64_t parent_chunk = batch, parent_check = parent_chunk + parent_chunk_bytes,
                      sacrificial = parent_check + kFullCheckBytes<K>, u_tilde = sacrificial + block,
                      digest = u_tilde + 16;
  auto in_sacrificial = [&](int chunk) { return sacrificial + static_cast<std::uint64_t>((chunk - lo - 1) * 16 + 9); };

  bool nonzero[128];
  delta_pattern(nonzero);
  auto rejected_by_window_check = [&](const char* label, const bool* bits,
                                      const std::vector<CheatChannel::Flip>& flips) {
    expect_rejected(label, {kParentChecked, kCheckFailed},
                    [&] { cheating_run<K>(bits, kCount, min_bits, flips, /*report=*/true); });
  };

  // Nothing changed: accepted.
  cheating_run<K>(nonzero, kCount, min_bits, {});

  int rejected = 0, accepted = 1;
  for (int chunk = lo + 1; chunk < n; ++chunk) {
    // A correction of this chunk in the batch: caught unless the chunk of Δ is zero.
    rejected_by_window_check("a batch correction", nonzero, {{in_batch(chunk, 1), 0x10}});
    bool bits[128];
    delta_zero_chunks<K>(bits, chunk, chunk);
    cheating_run<K>(bits, kCount, min_bits, {{in_batch(chunk, 1), 0x10}});
    // The zero chunk excuses its own chunk only.
    const int other = chunk == n - 1 ? lo + 1 : chunk + 1;
    rejected_by_window_check("another chunk's correction", bits, {{in_batch(other, 0), 0x01}});
    rejected += 2;
    ++accepted;
  }
  // The same for a correction in the sacrificial chunk.
  {
    const int chunk = n - 1;
    rejected_by_window_check("a sacrificial correction", nonzero, {{in_sacrificial(chunk), 0x80}});
    bool bits[128];
    delta_zero_chunks<K>(bits, chunk, chunk);
    cheating_run<K>(bits, kCount, min_bits, {{in_sacrificial(chunk), 0x80}});
    ++rejected;
    ++accepted;
  }
  // One bit in every correction vector alike, which shifts the choice bit that
  // the later chunks carry away from the window's first chunk's: caught unless
  // all those chunks of Δ are zero.
  {
    std::vector<CheatChannel::Flip> shift;
    for (int chunk = lo + 1; chunk < n; ++chunk) shift.push_back({in_batch(chunk, 0), 0x04});
    rejected_by_window_check("a shifted choice bit", nonzero, shift);
    bool bits[128];
    delta_zero_chunks<K>(bits, lo + 2, n - 1);
    rejected_by_window_check("a shifted choice bit, one chunk nonzero", bits, shift);
    delta_zero_chunks<K>(bits, lo + 1, n - 1);
    cheating_run<K>(bits, kCount, min_bits, shift);
    rejected += 2;
    ++accepted;
  }
  // Ũ and the digest.
  rejected_by_window_check("a changed U", nonzero, {{u_tilde + 3, 0x02}});
  rejected_by_window_check("a changed digest", nonzero, {{digest + 31, 0x40}});
  rejected += 2;

  // The same change to the parent's stream fails the parent's check, before
  // the window stream's is reached.
  const std::string parent = expect_rejected("a parent correction", {kCheckFailed}, [&] {
    cheating_run<K>(nonzero, kCount, min_bits, {{parent_chunk + 16 * 3 + 2, 0x20}}, /*report=*/true);
  });
  expecting(parent.find(kParentChecked) == std::string::npos, "a changed parent correction passed the parent's check");
  ++rejected;

  std::cout << "SoftSpoken<" << K << "> cheating receiver, " << min_bits << "-bit window: " << rejected
            << " runs aborted in the check of the stream they cheated on; " << accepted
            << " runs whose change guessed a zero chunk of Delta, or that changed nothing, were accepted with "
            << "correct COTs\n";
}

// A channel no refused use may touch.
class NoTrafficIO final : public IOChannel {
 public:
  void send_data_internal(const void*, int64_t) override { expecting(false, "a refused use sent bytes"); }
  void recv_data_internal(void*, int64_t) override { expecting(false, "a refused use read bytes"); }
};

void refused_uses() {
  constexpr int kMin = 42;
  expect_rejected("window before bootstrap", {"parent not bootstrapped"}, [] {
    NoTrafficIO quiet;
    SoftSpoken<8> parent(BOB, &quiet, true);
    (void)parent.clone_window(kMin);
  });

  bool bits[128];
  delta_pattern(bits);
  Parties<8> p(bits, 0x9000);
  BlockVec prefix_keys, prefix_macs;
  p.bootstrap(prefix_keys, prefix_macs);
  verify_full(prefix_keys, prefix_macs, p.delta);
  expect_rejected("a window of 0 bits", {"min_bits must be from 1 to the bits above chunk 0"},
                  [&] { (void)p.sender->clone_window(0); });
  expect_rejected("a window wider than the chunks above chunk 0", {"min_bits must be from 1 to the bits above chunk 0"},
                  [&] { (void)p.receiver->clone_window(121); });
  auto ws = p.sender->clone_window(kMin);
  auto wr = p.receiver->clone_window(kMin);
  expect_rejected("window of a window", {"a window stream has no window streams"},
                  [&] { (void)ws->clone_window(kMin); });
  // The hashing wrappers refuse before any traffic.
  BlockVec a(8), b(8);
  bool choices[8] = {};
  const std::uint64_t traffic = p.receiver_sent() + p.sender_sent();
  expect_rejected("send_rot", {"COT::send_rot: a window stream's COTs must not be hashed"},
                  [&] { ws->send_rot(a.data(), b.data(), 8); });
  expect_rejected("recv_rot", {"COT::recv_rot: a window stream's COTs must not be hashed"},
                  [&] { wr->recv_rot(a.data(), choices, 8); });
  expect_rejected("send", {"COT::send: a window stream's COTs must not be hashed"},
                  [&] { ws->send(a.data(), b.data(), 8); });
  expect_rejected("recv", {"COT::recv: a window stream's COTs must not be hashed"},
                  [&] { wr->recv(a.data(), choices, 8); });
  expecting(p.receiver_sent() + p.sender_sent() == traffic, "a refused use moved bytes");

  // The chosen-choice correction is not a hashed use: a window stream's
  // send_cot / recv_cot give window COTs on the choices given.
  BlockVec keys(300), macs(300);
  auto chosen = std::make_unique<bool[]>(300);
  for (int i = 0; i < 300; ++i) chosen[i] = (i % 5) < 2;
  p.wire.run([&] { ws->send_cot(keys.data(), 300); }, [&] { wr->recv_cot(macs.data(), chosen.get(), 300); });
  const block mask = SoftSpoken<8>::window_mask(kMin);
  for (int i = 0; i < 300; ++i) {
    const block want = keys[i] ^ (chosen[i] ? ws->Delta : zero_block);
    expecting(getLSB(macs[i]) == chosen[i] && !getLSB(keys[i]) && cmpBlock(&want, &macs[i], 1) &&
                  is_zero((keys[i] | macs[i]) & (mask ^ all_one_block)),
              "a window stream's chosen-choice COT is wrong");
  }
  p.wire.run([&] { p.sender->end(); }, [&] { p.receiver->end(); });
  std::cout << "refused: a window stream before the bootstrap, of a window stream, of 0 bits and of more bits than "
            << "the chunks above chunk 0, and the four hashing wrappers; send_cot / recv_cot give window COTs\n";
}

}  // namespace

int main() {
  // The window is the widest chunks from the top: bit 0 and bits 80 to 127 for
  // SoftSpoken<8> at 41 or 42 bits.
  const block mask8 = SoftSpoken<8>::window_mask(42), want8 = makeBlock(0xffffffffffff0000ULL, 1);
  const block mask14 = SoftSpoken<14>::window_mask(42), want14 = makeBlock(0xffffffffffc00000ULL, 1);
  expecting(cmpBlock(&mask8, &want8, 1) && cmpBlock(&mask14, &want14, 1), "a window mask is not the top chunks");
  honest_sizes<8>({1, 128, 129, 5000, 16384, 16385, 40000});
  honest_sizes<2>({129, 5000});
  honest_sizes<4>({129, 5000});
#ifdef NDEBUG
  honest_sizes<10>({129, 5000});
  honest_sizes<12>({129, 5000});
  honest_sizes<14>({129, 5000});
  honest_sizes<16>({129, 5000});
#else
  // Wider trees take long unoptimized; Debug builds run one small batch at
  // k = 10 and 12 and skip k = 14 and 16.
  honest_sizes<10>({129});
  honest_sizes<12>({129});
#endif
  for (const int64_t count : {int64_t{129}, int64_t{20000}}) honest<8>(count, 42, /*malicious=*/false);
#ifdef NDEBUG
  honest<12>(5000, 41, /*malicious=*/false);
#endif
  std::cout << "semi-honest window batches: the window relation and the same corrections, no check\n";
  window_lanes<12>(41);
  streaming();
  keystreams();
  parent_unchanged();
  cheating_receiver<8>(42);
#ifdef NDEBUG
  // Each run draws a whole parent chunk at k = 12, which takes long
  // unoptimized; Debug builds keep the k = 8 runs.
  cheating_receiver<12>(41);
#endif
  refused_uses();
  return 0;
}
