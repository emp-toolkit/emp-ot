// AESOPOT (emp-ot/base_ot/aesop_ot/aesop_ot.h) as the base OT of SoftSpoken<8>,
// unchanged, at each ML-KEM level (AESOPOT, AESOPOT768, AESOPOT1024): the paired
// binary interface over one AESOPOT4 batch, the COT stream it bootstraps
// (directly and through make_base_ot with the level's BaseOtKind), a checked
// 128-COT prefix on channels whose transcript is already hashed, and the uses
// AESOPOT refuses. SoftSpoken at every supported k, Ferret and IKNP (127 base OTs,
// the last AESOPOT4 padded) bootstrap from it in malicious mode. A sender that
// corrupts entries of an OT4 table makes the COT sender abort in SoftSpoken's
// tree check exactly when its choice selects a corrupted entry. A refused use
// aborts (expecting()), so each one runs in a forked child whose exit status and
// message are checked, as test_contracts.cpp does.
//
// Single-process (threads for the two parties over a bounded in-memory channel;
// no `run`).
#include "emp-ot/emp-ot.h"

#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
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
constexpr int64_t kOts = 128;  // SoftSpoken's bootstrap
// The native AESOPOT4 batch: 64 instances, one request and one reply.
template <int Level>
constexpr std::size_t kBatchRequest = 64 * AESOPOT4_T<Level>::request_bytes;
template <int Level>
constexpr std::size_t kBatchReply = 64 * AESOPOT4_T<Level>::reply_bytes;
static_assert(kBatchRequest<512> == 51200 && kBatchReply<512> == 172032);
static_assert(kBatchRequest<768> == 75776 && kBatchReply<768> == 245760);
static_assert(kBatchRequest<1024> == 100352 && kBatchReply<1024> == 319488);
template <int Level>
constexpr BaseOtKind kKind = Level == 512 ? BaseOtKind::AESOPOT
                             : Level == 768 ? BaseOtKind::AESOPOT768
                                            : BaseOtKind::AESOPOT1024;

// Runs fn in a forked child and checks that it exits 1 through expecting(), with
// `message` in its diagnostic.
template <typename F>
void expect_rejected(const char* label, const char* message, F&& fn) {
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
    alarm(10);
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
  const bool ok = WIFEXITED(status) && WEXITSTATUS(status) == 1 &&
                  diagnostic.find(message) != std::string::npos;
  if (!ok)
    std::cerr << label << ": expected exit 1 containing \"" << message << "\", status=" << status
              << ", stderr=\"" << diagnostic << "\"\n";
  expecting(ok, "AESOPOT accepted a use it must refuse");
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

// A bounded in-memory channel that records the frames it sends.
class MemoryIO final : public IOChannel {
 public:
  MemoryIO(BytePipe& incoming, BytePipe& outgoing) : in_(incoming), out_(outgoing) {}
  std::vector<std::size_t> frames;
  void send_data_internal(const void* input, int64_t count) override {
    expecting(count >= 0, "negative memory send");
    frames.push_back(count);
    out_.send({static_cast<const std::uint8_t*>(input), static_cast<std::size_t>(count)});
  }
  void recv_data_internal(void* output, int64_t count) override {
    expecting(count >= 0, "negative memory receive");
    in_.recv({static_cast<std::uint8_t*>(output), static_cast<std::size_t>(count)});
  }

 private:
  BytePipe& in_;
  BytePipe& out_;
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

// The binary interface on its own: OTs 2p and 2p+1 through one AESOPOT4 give
// the receiver exactly its two selected messages, for every choice pair, and an
// odd count pads its last OT4. One AESOPOT4 batch of ceil(n / 2) per call.
template <int Level>
void paired_semantics() {
  for (const int64_t n : {int64_t{1}, int64_t{2}, int64_t{3}, kOts - 1, kOts, kOts + 1}) {
    MemoryPair pair;
    AESOPOT_T<Level> sender(&pair.sender), receiver(&pair.receiver);
    sender.set_sid(makeBlock(0x424d4d34, n));
    receiver.set_sid(makeBlock(0x424d4d34, n));
    PRG prg;
    std::vector<block> m0(n), m1(n), got(n);
    prg.random_block(m0.data(), n);
    prg.random_block(m1.data(), n);
    auto choices = std::make_unique<bool[]>(n);
    for (int64_t i = 0; i < n; ++i) choices[i] = ((i * 7 + i / 2) % 3) == 1;  // every pair pattern
    pair.run([&] { sender.send(m0.data(), m1.data(), n); },
             [&] { receiver.recv(got.data(), choices.get(), n); });
    for (int64_t i = 0; i < n; ++i) {
      const block& want = choices[i] ? m1[i] : m0[i];
      expecting(cmpBlock(&got[i], &want, 1), "paired AESOPOT4 output differs from the selected message");
    }
    const std::size_t ot4s = static_cast<std::size_t>(n + 1) / 2;
    const std::size_t request = ot4s * AESOPOT4_T<Level>::request_bytes;
    const std::size_t reply = ot4s * AESOPOT4_T<Level>::reply_bytes;
    expecting(pair.receiver.send_counter == request && pair.sender.send_counter == reply &&
                  pair.receiver.frames == std::vector<std::size_t>{request} &&
                  pair.sender.frames == std::vector<std::size_t>{reply},
              "AESOPOT flights differ from one AESOPOT4 batch");
    if (n == kOts) {
      expecting(request == kBatchRequest<Level> && reply == kBatchReply<Level>, "128 OTs are one bootstrap");
      expect_rejected("reuse", "already consumed", [&] { sender.send(m0.data(), m1.data(), n); });
    }
  }
  std::cout << "AESOPOT ML-KEM-" << Level << " paired semantics: 1, 2, 3, 127, 128 and 129 OTs in ceil(n / 2) "
            << "AESOPOT4s, one round trip each; reuse refused\n";
}

// A channel no refused use may touch: any traffic aborts with its own message,
// which expect_rejected would not accept.
class NoTrafficIO final : public IOChannel {
 public:
  void send_data_internal(const void*, int64_t) override { expecting(false, "a refused use sent bytes"); }
  void recv_data_internal(void*, int64_t) override { expecting(false, "a refused use read bytes"); }
};

// A count below 1, a null buffer and a null channel are refused before anything
// is sent.
template <int Level>
void refused_uses() {
  using AESOPOT = AESOPOT_T<Level>;
  NoTrafficIO quiet;
  std::vector<block> m(kOts);
  bool b[kOts] = {};
  for (int64_t n : {int64_t{0}, int64_t{-1}}) {
    expect_rejected("send count", "must be positive", [&] {
      AESOPOT ot(&quiet);
      ot.send(m.data(), m.data(), n);
    });
    expect_rejected("recv count", "must be positive", [&] {
      AESOPOT ot(&quiet);
      ot.recv(m.data(), b, n);
    });
  }
  expect_rejected("null send buffer", "null", [&] {
    AESOPOT ot(&quiet);
    ot.send(nullptr, m.data(), kOts);
  });
  expect_rejected("null recv buffer", "null", [&] {
    AESOPOT ot(&quiet);
    ot.recv(m.data(), nullptr, kOts);
  });
  expect_rejected("null channel", "null channel", [&] { (void)AESOPOT(nullptr); });
  std::cout << "AESOPOT ML-KEM-" << Level << " refuses counts below 1, null buffers and a null channel\n";
}

struct Result {
  BlockVec sender, receiver;
  block delta;
};

void verify(const Result& result) {
  expecting(result.sender.size() == result.receiver.size(), "COT output size");
  for (std::size_t i = 0; i < result.sender.size(); ++i) {
    const auto expected = result.sender[i] ^ (getLSB(result.receiver[i]) ? result.delta : zero_block);
    expecting(!getLSB(result.sender[i]) && cmpBlock(&expected, &result.receiver[i], 1),
              "COT full-block relation failed");
  }
}

// SoftSpoken<8> over AESOPOT_T<Level>, built directly or through make_base_ot.
template <int Level>
std::unique_ptr<SoftSpoken<8>> softspoken(int party, MemoryIO& io, bool selector) {
  std::unique_ptr<OT> base = selector ? make_base_ot(kKind<Level>, &io) : std::make_unique<AESOPOT_T<Level>>(&io);
  return std::make_unique<SoftSpoken<8>>(party, &io, true, std::move(base));
}

template <int Level>
void run(std::size_t count, bool streaming, bool selector) {
  constexpr std::size_t kRequest = kBatchRequest<Level>, kReply = kBatchReply<Level>;
  MemoryPair pair;
  auto sender = softspoken<Level>(ALICE, pair.sender, selector);
  auto receiver = softspoken<Level>(BOB, pair.receiver, selector);
  const auto sid = makeBlock(0x534f46544f543400, 0x0123456789abcdef);
  sender->set_sid(sid);
  receiver->set_sid(sid);
  bool delta_bits[128];
  for (unsigned i = 0; i < 128; ++i) delta_bits[i] = (i % 3) != 1;
  sender->set_delta(delta_bits);
  Result result{BlockVec(count), BlockVec(count), sender->Delta};
  std::uint64_t bootstrap[2] = {};
  auto execute = [&](SoftSpoken<8>& ot, MemoryIO& io, BlockVec& output, int side) {
    ot.begin(static_cast<int64_t>(count));
    bootstrap[side] = io.send_counter;
    if (streaming) {
      expecting(count == 20000, "streaming test count");
      ot.next_n(output.data(), 1);
      ot.check();
      io.flush();
      const auto checked_bytes = io.send_counter + io.recv_counter;
      ot.next_n(output.data() + 1, 127);
      ot.check();
      io.flush();
      ot.next_n(output.data() + 128, 16256);
      ot.check();
      io.flush();
      expecting(io.send_counter + io.recv_counter == checked_bytes, "certified tail caused new traffic");
      ot.next_n(output.data() + 16384, 3616);
      ot.check();
      io.flush();
    } else {
      ot.next_n(output.data(), count);
      ot.check();
      io.flush();
    }
    const auto checked_bytes = io.send_counter + io.recv_counter;
    ot.check();
    ot.end();
    io.flush();
    expecting(io.send_counter + io.recv_counter == checked_bytes, "idle check/end caused new traffic");
  };
  pair.run([&] { execute(*sender, pair.sender, result.sender, 0); },
           [&] { execute(*receiver, pair.receiver, result.receiver, 1); });
  verify(result);
  // The COT sender holds Delta and is the base-OT receiver: its first frame is
  // AESOPOT4's request, and it sends nothing after it. The COT receiver's first
  // frame is AESOPOT4's reply.
  expecting(pair.sender.frames == std::vector<std::size_t>{kRequest}, "unexpected AESOPOT4 receiver flights");
  expecting(!pair.receiver.frames.empty() && pair.receiver.frames[0] == kReply,
            "unexpected AESOPOT4 sender flight");
  // After the native AESOPOT4 batch comes SoftSpoken's traffic: a 544-byte tree
  // check in the bootstrap, 240 bytes per later 128-COT chunk and 288 per check.
  const std::uint64_t softspoken = 544 + 240 * ((count + 127) / 128) + 288 * (streaming ? 2 : 1);
  expecting(bootstrap[0] == kRequest && bootstrap[1] == kReply + 544 && pair.sender.send_counter == kRequest &&
                pair.receiver.send_counter == kReply + softspoken &&
                pair.sender.recv_counter == kReply + softspoken && pair.receiver.recv_counter == kRequest,
            "SoftSpoken over AESOPOT: directional byte accounting mismatch");
  std::cout << "VERIFIED ML-KEM-" << Level << " count=" << count << " streaming=" << streaming
            << " make_base_ot=" << selector
            << " native AESOPOT4: request " << kRequest << " B, reply " << kReply << " B, one round trip;"
            << " SoftSpoken after it: " << softspoken << " B in " << pair.receiver.frames.size() - 1
            << " frames\n";
}

// A stream begun on channels whose Fiat-Shamir transcript already runs (as a
// session that hashes all setup traffic does), counted or not: its 128-COT
// prefix is drawn and checked first, then `count` more.
template <int Level>
void checked_prefix(std::size_t count, bool counted) {
  constexpr std::size_t kRequest = kBatchRequest<Level>, kReply = kBatchReply<Level>;
  MemoryPair pair;
  pair.sender.enable_fs(false);
  pair.receiver.enable_fs(true);
  auto sender = softspoken<Level>(ALICE, pair.sender, true);
  auto receiver = softspoken<Level>(BOB, pair.receiver, true);
  const auto sid = makeBlock(0x7072696d617279, 0x0102);
  sender->set_sid(sid);
  receiver->set_sid(sid);
  bool bits[128];
  for (unsigned i = 0; i < 128; ++i) bits[i] = ((i + 2) % 3) != 1;
  bits[0] = true;
  sender->set_delta(bits);
  std::array<block, 128> keys{}, macs{};
  const int64_t planned = counted ? 128 + static_cast<int64_t>(count) : -1;
  auto begin_prefix = [&](SoftSpoken<8>& ot, MemoryIO& io, std::array<block, 128>& prefix) {
    if (planned >= 0) ot.begin(planned);
    else ot.begin();
    io.flush();
    ot.next_n(prefix.data(), 128);
    io.flush();
    ot.check();
    io.flush();
  };
  pair.run([&] { begin_prefix(*sender, pair.sender, keys); }, [&] { begin_prefix(*receiver, pair.receiver, macs); });
  Result prefix{BlockVec(128), BlockVec(128), sender->Delta};
  std::copy(keys.begin(), keys.end(), prefix.sender.begin());
  std::copy(macs.begin(), macs.end(), prefix.receiver.begin());
  verify(prefix);
  // The base OT is one native AESOPOT4 batch of 64: its request is all the COT
  // sender sends.
  expecting(pair.sender.send_counter == kRequest, "base-OT bytes of the checked prefix");
  if (!count)
    expecting(pair.sender.send_counter + pair.receiver.send_counter == kRequest + kReply + 1072,
              "checked 128-COT prefix bytes");
  Result rest{BlockVec(count), BlockVec(count), sender->Delta};
  auto draw = [&](SoftSpoken<8>& ot, MemoryIO& io, BlockVec& out) {
    ot.next_n(out.data(), count);
    ot.check();
    io.flush();
    ot.end();
    io.flush();
  };
  pair.run([&] { draw(*sender, pair.sender, rest.sender); }, [&] { draw(*receiver, pair.receiver, rest.receiver); });
  verify(rest);
  std::cout << "VERIFIED ML-KEM-" << Level << " checked prefix count=" << count << " counted=" << counted
            << " bytes=" << pair.sender.send_counter + pair.receiver.send_counter << '\n';
}
// SoftSpoken at the other supported k pairs adjacent levels of a tree as k = 8
// does (every chunk starts at an even bit and has an even width, also where the
// chunks have two widths), and takes AESOPOT in malicious mode.
template <int K, int Level>
void softspoken_k() {
  constexpr int64_t kCount = 1000;
  MemoryPair pair;
  SoftSpoken<K> sender(ALICE, &pair.sender, true, std::make_unique<AESOPOT_T<Level>>(&pair.sender));
  SoftSpoken<K> receiver(BOB, &pair.receiver, true, std::make_unique<AESOPOT_T<Level>>(&pair.receiver));
  const auto sid = makeBlock(0x534f4654, K);
  sender.set_sid(sid);
  receiver.set_sid(sid);
  Result result{BlockVec(kCount), BlockVec(kCount), sender.Delta};
  pair.run([&] { sender.rcot(result.sender.data(), kCount); },
           [&] { receiver.rcot(result.receiver.data(), kCount); });
  verify(result);
  std::cout << "VERIFIED ML-KEM-" << Level << " SoftSpoken<" << K << "> malicious over AESOPOT: " << kCount
            << " COTs\n";
}

// IKNP bootstraps from AESOPOT with 127 OTs, in either mode.
template <int Level>
void iknp() {
  constexpr int64_t kCount = 1000;
  for (const bool malicious : {true, false}) {
    MemoryPair pair;
    IKNP sender(ALICE, &pair.sender, malicious, std::make_unique<AESOPOT_T<Level>>(&pair.sender));
    IKNP receiver(BOB, &pair.receiver, malicious, std::make_unique<AESOPOT_T<Level>>(&pair.receiver));
    const auto sid = makeBlock(0x494b4e50, malicious);
    sender.set_sid(sid);
    receiver.set_sid(sid);
    Result result{BlockVec(kCount), BlockVec(kCount), sender.Delta};
    pair.run([&] { sender.rcot(result.sender.data(), kCount); },
             [&] { receiver.rcot(result.receiver.data(), kCount); });
    verify(result);
    expecting(pair.sender.frames.at(0) == 64 * AESOPOT4_T<Level>::request_bytes,
              "IKNP's 127 base OTs are 64 AESOPOT4s");
  }
  std::cout << "VERIFIED ML-KEM-" << Level << " IKNP over AESOPOT (127 OTs in 64 AESOPOT4s), malicious and "
            << "semi-honest: " << kCount << " COTs\n";
}

// Ferret, whose bootstrap is a SoftSpoken<8>, takes AESOPOT in malicious mode.
void ferret() {
  constexpr int64_t kCount = 1000;
  MemoryPair pair;
  Ferret sender(ALICE, &pair.sender, true, std::make_unique<AESOPOT>(&pair.sender), tuning::ferret_b9);
  Ferret receiver(BOB, &pair.receiver, true, std::make_unique<AESOPOT>(&pair.receiver), tuning::ferret_b9);
  const auto sid = makeBlock(0x46455252, 0x4554);
  sender.set_sid(sid);
  receiver.set_sid(sid);
  Result result{BlockVec(kCount), BlockVec(kCount), sender.Delta};
  pair.run([&] { sender.rcot(result.sender.data(), kCount); },
           [&] { receiver.rcot(result.receiver.data(), kCount); });
  verify(result);
  std::cout << "VERIFIED Ferret(b9) malicious over AESOPOT: " << kCount << " COTs\n";
}

// A malicious base-OT sender: AESOPOT's pairing, then entry e of OT4 `pair`
// changed in its first 16 bytes if bit 0 of corrupt[e] is set, and in its last
// 16 if bit 1 is. It reports is_malicious_secure(), as AESOPOT does.
template <int Level>
class CorruptedAESOPOT final : public OT {
 public:
  CorruptedAESOPOT(IOChannel* channel, std::size_t pair, std::array<unsigned, 4> corrupt)
      : pair_(pair), corrupt_(corrupt) {
    this->io = channel;
  }
  void send(const block* data0, const block* data1, int64_t length) override {
    using OT4 = AESOPOT4_T<Level>;
    expecting(length == kOts, "CorruptedAESOPOT: one bootstrap of 128 OTs");
    fix_sid_();
    const block value = sid.value();
    typename OT4::SessionId id;
    std::memcpy(id.data(), &value, sizeof(value));
    std::vector<typename OT4::Table> tables(kOts / 2);
    for (std::size_t p = 0; p < tables.size(); ++p)
      for (unsigned c = 0; c < 2; ++c)
        for (unsigned d = 0; d < 2; ++d) {
          auto& entry = tables[p][2 * c + d];
          std::memcpy(entry.data(), c ? &data1[2 * p] : &data0[2 * p], 16);
          std::memcpy(entry.data() + 16, d ? &data1[2 * p + 1] : &data0[2 * p + 1], 16);
        }
    for (unsigned e = 0; e < 4; ++e) {
      if (corrupt_[e] & 1U) tables[pair_][e][7] ^= 0x5a;
      if (corrupt_[e] & 2U) tables[pair_][e][16 + 7] ^= 0x5a;
    }
    OT4(io, id).send(tables);
  }
  void recv(block*, const bool*, int64_t) override { expecting(false, "CorruptedAESOPOT only sends"); }
  bool is_malicious_secure() const override { return true; }

 private:
  std::size_t pair_;
  std::array<unsigned, 4> corrupt_;
};

// SoftSpoken<8> in malicious mode over a sender that corrupts entries of OT4 21
// (OTs 42 and 43, levels 2 and 3 of tree 5). Delta sets the COT sender's choice
// in it, and the COT sender aborts in the tree check exactly when that choice
// selects a corrupted entry; otherwise its COTs are correct. Each entry alone,
// and entries 1 and 2 with one half each, which leaves 0 and 3 as the choices
// that get entries of the committed tree.
template <int Level>
void corrupted_tables() {
  constexpr std::size_t kPair = 21;
  constexpr int64_t kCount = 256;
  std::vector<std::array<unsigned, 4>> patterns;
  for (unsigned e = 0; e < 4; ++e) {
    std::array<unsigned, 4> corrupt{};
    corrupt[e] = 3;
    patterns.push_back(corrupt);
  }
  patterns.push_back({0, 1, 2, 0});
  unsigned aborted = 0, passed = 0;
  for (const auto& corrupt : patterns)
    for (unsigned beta = 0; beta < 4; ++beta) {
      bool bits[128];
      for (unsigned i = 0; i < 128; ++i) bits[i] = (i % 3) != 1;  // bit 0 is set
      // Base OT j's choice is !Delta_j, so OT4 p receives entry
      // 2 !Delta_{2p} + !Delta_{2p+1}.
      bits[2 * kPair] = !(beta >> 1);
      bits[2 * kPair + 1] = !(beta & 1U);
      auto session = [&] {
        MemoryPair pair;
        SoftSpoken<8> sender(ALICE, &pair.sender, true, std::make_unique<AESOPOT_T<Level>>(&pair.sender));
        SoftSpoken<8> receiver(BOB, &pair.receiver, true,
                               std::make_unique<CorruptedAESOPOT<Level>>(&pair.receiver, kPair, corrupt));
        const auto sid = makeBlock(0x636f7272, 4 * beta + corrupt[0]);
        sender.set_sid(sid);
        receiver.set_sid(sid);
        sender.set_delta(bits);
        Result result{BlockVec(kCount), BlockVec(kCount), sender.Delta};
        pair.run([&] { sender.rcot(result.sender.data(), kCount); },
                 [&] { receiver.rcot(result.receiver.data(), kCount); });
        verify(result);
      };
      if (corrupt[beta]) {
        expect_rejected("corrupted OT4 entry", "SoftSpoken PPRF check failed", session);
        ++aborted;
      } else {
        session();
        ++passed;
      }
    }
  std::cout << "AESOPOT ML-KEM-" << Level << " corrupted tables: " << aborted << " choices of a corrupted entry "
            << "aborted in the tree check, " << passed << " others got correct COTs\n";
}

template <int Level>
void level() {
  paired_semantics<Level>();
  refused_uses<Level>();
  softspoken_k<2, Level>();
  softspoken_k<4, Level>();
  softspoken_k<10, Level>();
  softspoken_k<12, Level>();
#ifdef NDEBUG
  // The widest trees take long unoptimized; Debug builds skip them.
  softspoken_k<14, Level>();
  softspoken_k<16, Level>();
#endif
  iknp<Level>();
  corrupted_tables<Level>();
  for (auto n : {1u, 127u, 128u, 129u, 16384u, 16385u, 20000u}) run<Level>(n, false, n % 2 == 1);
  run<Level>(20000, true, false);
  run<Level>(20000, true, true);
  checked_prefix<Level>(0, true);
  checked_prefix<Level>(20000, true);
  checked_prefix<Level>(20000, false);
}
}  // namespace

int main() {
  level<512>();
  level<768>();
  level<1024>();
  ferret();
  return 0;
}
