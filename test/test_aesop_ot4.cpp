// AESOPOT4 (emp-ot/base_ot/aesop_ot/aesop_ot4.h), the two-message 1-out-of-4 OT,
// at each ML-KEM level (512, 768, 1024): every part below runs at every level.
//
// Reference. Its encodings against fixtures that test/aesop_ot/ot4_reference.py
// computes on its own (Python integers, hashlib, a Rijndael-256 written from the
// specification and the integer K-PKE reference): offsets, the exact bytes hashed
// by J and Hhat and their outputs, and whole deterministic transcripts of 1, 4, 7
// and 64 instances. Two endpoints that shared an encoding bug would agree with each
// other, but not with these. test/aesop_ot/aesop_ot_fixtures.h holds the cases.
// Hhat's fixed-length parse on crafted streams, at its shortfall boundary.
//
// Component. The protocol objects over bounded, deadline-aware in-memory channels,
// with fresh randomness: every choice at every index, the exact two flights, the
// offsets the sender must accept and refuse, wherever they sit, truncated flights,
// replies of arbitrary bytes, fresh randomness per call and one-use objects. A
// refused use aborts (expecting()), so each one runs in a forked child whose exit
// status and message are checked, as test_contracts.cpp does.
//
// Single-process (threads for the two parties; no `run`).
#include "emp-ot/emp-ot.h"
#include "emp-ot/base_ot/aesop_ot/aesop_ot4_detail.h"
#include "test/aesop_ot/aesop_ot_fixtures.h"

#include <openssl/evp.h>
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
#include <mutex>
#include <numeric>
#include <string>
#include <thread>
#include <utility>
#include <vector>

using namespace emp;

namespace {
namespace d = aesop_ot4_detail;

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
  expecting(ok, "an invalid AESOPOT4 use was not refused as expected");
}

// ---- Reference --------------------------------------------------------------

std::vector<std::uint8_t> hex(const char* text) {
  const std::size_t length = std::strlen(text);
  expecting(length % 2 == 0, "odd fixture hex");
  auto digit = [](char c) -> unsigned {
    if (c >= '0' && c <= '9') return c - '0';
    expecting(c >= 'a' && c <= 'f', "invalid fixture hex");
    return c - 'a' + 10;
  };
  std::vector<std::uint8_t> out(length / 2);
  for (std::size_t i = 0; i < out.size(); ++i)
    out[i] = static_cast<std::uint8_t>(digit(text[2 * i]) << 4 | digit(text[2 * i + 1]));
  return out;
}
template <std::size_t N>
std::array<std::uint8_t, N> fixed(const char* text) {
  const auto bytes = hex(text);
  expecting(bytes.size() == N, "fixture field length");
  std::array<std::uint8_t, N> out;
  std::copy(bytes.begin(), bytes.end(), out.begin());
  return out;
}
template <class A>
bool same(const A& a, const std::vector<std::uint8_t>& b) {
  return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin());
}

template <int Level>
typename d::Parts<Level>::Coeffs decode12(const std::vector<std::uint8_t>& bytes) {  // ByteEncode12
  typename d::Parts<Level>::Coeffs out;
  expecting(bytes.size() == out.size() * 3 / 2, "vector fixture length");
  for (std::size_t i = 0; i < out.size() / 2; ++i) {
    const auto* p = bytes.data() + 3 * i;
    out[2 * i] = static_cast<std::uint16_t>(p[0] | ((p[1] & 15U) << 8));
    out[2 * i + 1] = static_cast<std::uint16_t>((p[1] >> 4) | (unsigned(p[2]) << 4));
  }
  return out;
}

template <int Level>
void reference_offsets() {
  using P = d::Parts<Level>;
  for (const auto& c : aesop_ot_fixtures::ForLevel<Level>::offsets) {
    const auto encoded = fixed<sizeof(typename P::Offset)>(c.offset);
    typename P::Coeffs decoded;
    const bool valid = P::decode_offset(decoded, encoded);
    expecting(valid == c.valid, [&] { return std::string("offset validity: ") + c.id; });
    if (valid) {
      const auto vector = decode12<Level>(hex(c.vector));
      expecting(decoded == vector && P::encode_offset(vector) == encoded,
                [&] { return std::string("offset round trip: ") + c.id; });
    }
  }
  std::cout << "  " << std::size(aesop_ot_fixtures::ForLevel<Level>::offsets)
            << " offset cases, including zero, every residue 3328, an independent "
               "vector, a 3329 first or last and all-ones\n";
}

template <int Level>
void reference_hashes() {
  using P = d::Parts<Level>;
  for (const auto& c : aesop_ot_fixtures::ForLevel<Level>::hashes) {
    const typename P::Tag tag{fixed<16>(c.sid), c.m};
    const std::uint64_t i = c.i;
    const unsigned a = c.a;
    const auto offset = fixed<sizeof(typename P::Offset)>(c.offset);
    const auto anchor = fixed<32>(c.anchor);
    expecting(same(P::j_input(tag, i, a, offset), hex(c.j_input)), "J input bytes");
    expecting(same(P::J(tag, i, a, offset), hex(c.j)), "J output");
    expecting(same(P::hhat_input(tag, i, a, anchor), hex(c.hhat_input)), "Hhat input bytes");
    const auto rho = hex(c.rho);
    const auto h = decode12<Level>(hex(c.h));
    const auto shift = P::Hhat(tag, i, a, anchor);
    expecting(same(shift.rho, rho) && shift.h == h, "Hhat output");
    for (const auto& lane : P::Hhat4(tag, {i, i, i, i}, {a, a, a, a}, {&anchor, &anchor, &anchor, &anchor}))
      expecting(same(lane.rho, rho) && lane.h == h, "Hhat4 output");
    for (const auto& key : P::J4(tag, {i, i, i, i}, {a, a, a, a}, {&offset, &offset, &offset, &offset}))
      expecting(same(key, hex(c.j)), "J4 output");
    // Four different queries: each lane as its own single query.
    const std::array<std::uint64_t, 4> is{i, tag.m, 1, i};
    const std::array<unsigned, 4> as{a, (a + 1) % 4, (a + 2) % 4, (a + 3) % 4};
    typename P::Offset other = offset;
    other[0] ^= 1;  // J hashes any 768-byte string
    d::Anchor other_anchor = anchor;
    other_anchor[0] ^= 1;
    const auto keys = P::J4(tag, is, as, {&offset, &other, &offset, &other});
    const auto shifts = P::Hhat4(tag, is, as, {&anchor, &other_anchor, &other_anchor, &anchor});
    for (unsigned l = 0; l < 4; ++l) {
      expecting(keys[l] == P::J(tag, is[l], as[l], l % 2 ? other : offset), "J4 lane");
      const auto single = P::Hhat(tag, is[l], as[l], (l == 1 || l == 2) ? other_anchor : anchor);
      expecting(shifts[l].rho == single.rho && shifts[l].h == single.h, "Hhat4 lane");
    }
  }
  std::cout << "  " << std::size(aesop_ot_fixtures::ForLevel<Level>::hashes)
            << " J and Hhat cases: exact input bytes and outputs, one query and four "
               "at a time\n";
}

// Hhat's parse of its fixed-length read, on crafted streams: rho, then rejected
// candidates (3329 and 4095), then accepted ones, exactly 256 K with the last in
// the final group, one fewer, or none.
template <int Level>
void hhat_parse() {
  using P = d::Parts<Level>;
  constexpr std::size_t kBytes = P::hhat_bytes, kGroups = (kBytes - 32) / 3, kTotal = 2 * kGroups;
  constexpr std::size_t kNeed = 256 * P::OT4::rank;
  for (const std::size_t accepted : {kNeed, kNeed - 1, std::size_t{0}}) {
    std::array<std::uint8_t, kBytes> stream;
    stream.fill(0xff);
    for (std::size_t j = 0; j < 32; ++j) stream[j] = static_cast<std::uint8_t>(j);
    std::vector<std::uint16_t> kept;
    for (std::size_t g = 0; g < kGroups; ++g) {
      unsigned pair[2];
      for (unsigned e = 0; e < 2; ++e) {
        const std::size_t c = 2 * g + e;
        pair[e] = c + accepted < kTotal ? (e ? 4095U : 3329U) : static_cast<unsigned>((c * 13) % 3329);
        if (pair[e] < 3329) kept.push_back(static_cast<std::uint16_t>(pair[e]));
      }
      stream[32 + 3 * g] = static_cast<std::uint8_t>(pair[0]);
      stream[32 + 3 * g + 1] = static_cast<std::uint8_t>((pair[0] >> 8) | ((pair[1] & 15U) << 4));
      stream[32 + 3 * g + 2] = static_cast<std::uint8_t>(pair[1] >> 4);
    }
    expecting(kept.size() == accepted, "crafted Hhat stream");
    typename P::Shift shift;
    const bool full = P::parse_hhat(shift, stream);
    expecting(full == (accepted == kNeed), "Hhat's parse misjudged a shortfall");
    expecting(std::equal(shift.rho.begin(), shift.rho.end(), stream.begin()), "Hhat's rho");
    if (full) expecting(std::equal(kept.begin(), kept.end(), shift.h.begin()), "Hhat's parse of a crafted stream");
  }
  std::cout << "  Hhat reads " << P::hhat_blocks << " blocks (" << kBytes << " bytes): exactly " << kNeed
            << " candidates below q suffice, one fewer or none fall short\n";
}

template <class T>
std::array<std::uint8_t, 32> sha3(const std::vector<T>& data) {
  std::array<std::uint8_t, 32> out;
  unsigned length = 0;
  expecting(EVP_Digest(data.data(), data.size() * sizeof(T), out.data(), &length,
                       EVP_sha3_256(), nullptr) == 1,
            "SHA3-256");
  return out;
}

template <int Level>
void reference_transcript(const aesop_ot_fixtures::TranscriptCase& t) {
  using P = d::Parts<Level>;
  const std::uint64_t m = t.m;
  const typename P::Tag tag{fixed<16>(t.sid), m};
  std::vector<std::uint8_t> b(t.choices, t.choices + m);
  std::vector<d::Anchor> anchors;
  std::vector<aesop_ot4_pke::Seed> noise;
  for (std::size_t k = 0; k < m; ++k) {
    anchors.push_back(fixed<32>(t.anchors[k]));
    noise.push_back(fixed<32>(t.noise[k]));
  }
  std::vector<typename P::Request> entries(m);
  P::requests(tag, b, anchors, noise, entries);
  std::vector<std::uint8_t> request;
  for (const auto& entry : entries) {
    request.insert(request.end(), entry.offset.begin(), entry.offset.end());
    request.insert(request.end(), entry.z.begin(), entry.z.end());
  }
  expecting(request == hex(t.request), "request bytes differ from the reference");
  std::vector<typename P::Coeffs> r(m);
  std::vector<typename P::Offset> offsets(m);
  std::vector<d::Anchor> z(m);
  std::vector<typename P::OT4::Table> tables(m);
  std::vector<aesop_ot4_pke::Seed> coins;
  for (std::size_t k = 0; k < m; ++k) {
    offsets[k] = entries[k].offset;
    z[k] = entries[k].z;
    expecting(P::decode_offset(r[k], offsets[k]), "transcript offset");
    for (unsigned a = 0; a < 4; ++a) {
      tables[k][a] = fixed<32>(t.tables[4 * k + a]);
      coins.push_back(fixed<32>(t.coins[4 * k + a]));
    }
  }
  std::vector<typename P::Ciphertext> reply(4 * m);
  P::replies(tag, r, offsets, z, tables, coins, reply);
  expecting(same(reply[0], hex(t.first_ciphertext)), "first ciphertext differs from the reference");
  expecting(same(sha3(reply), hex(t.reply_sha3_256)), "reply bytes differ from the reference");
  for (std::size_t k = 0; k < m; ++k) {
    const auto selected =
        P::select(std::span<const typename P::Ciphertext, 4>(reply.data() + 4 * k, 4), t.choices[k]);
    expecting(selected == reply[4 * k + t.choices[k]], "select picked the wrong ciphertext");
    typename P::Message output;
    P::Pke::decrypt(output, entries[k].secret, selected);
    expecting(same(output, hex(t.outputs[k])), "receiver output");
  }
  std::cout << "  transcript " << t.id << ": m=" << m << ", request " << request.size() << " bytes and reply "
            << reply.size() * sizeof(typename P::Ciphertext) << " bytes as the reference computes\n";
}

// SHAKE256("aesop:ot4:fixture:" || label) to `length` bytes, on OpenSSL: how
// ot4_reference.py derives a transcript's inputs from its id.
std::vector<std::uint8_t> derive(const std::string& label, std::size_t length) {
  const std::string input = "aesop:ot4:fixture:" + label;
  std::vector<std::uint8_t> out(length);
  EVP_MD_CTX* ctx = EVP_MD_CTX_new();
  const bool ok = ctx != nullptr && EVP_DigestInit_ex(ctx, EVP_shake256(), nullptr) == 1 &&
                  EVP_DigestUpdate(ctx, input.data(), input.size()) == 1 &&
                  EVP_DigestFinalXOF(ctx, out.data(), out.size()) == 1;
  EVP_MD_CTX_free(ctx);
  expecting(ok, "SHAKE256");
  return out;
}
template <std::size_t N>
std::array<std::uint8_t, N> derived(const std::string& label) {
  const auto bytes = derive(label, N);
  std::array<std::uint8_t, N> out;
  std::copy(bytes.begin(), bytes.end(), out.begin());
  return out;
}

// A longer transcript by its digests: every input derived from its id, as the
// reference derives them.
template <int Level>
void digest_transcript(const aesop_ot_fixtures::DigestTranscriptCase& t) {
  using P = d::Parts<Level>;
  const std::string id = t.id;
  const std::size_t m = t.m;
  const typename P::Tag tag{derived<16>(id + "-sid"), m};
  const auto choice_bytes = derive(id + "-choices", m);
  std::vector<std::uint8_t> b(m);
  std::vector<d::Anchor> anchors(m);
  std::vector<aesop_ot4_pke::Seed> noise(m), coins(4 * m);
  std::vector<typename P::OT4::Table> tables(m);
  for (std::size_t k = 0; k < m; ++k) {
    const std::string i = std::to_string(k + 1);
    b[k] = static_cast<std::uint8_t>(choice_bytes[k] % 4);
    anchors[k] = derived<32>(id + "-anchor-" + i);
    noise[k] = derived<32>(id + "-noise-" + i);
    for (unsigned a = 0; a < 4; ++a) {
      tables[k][a] = derived<32>(id + "-table-" + i + "-" + std::to_string(a));
      coins[4 * k + a] = derived<32>(id + "-coins-" + i + "-" + std::to_string(a));
    }
  }
  std::vector<typename P::Request> entries(m);
  P::requests(tag, b, anchors, noise, entries);
  std::vector<std::uint8_t> request;
  std::vector<typename P::Coeffs> r(m);
  std::vector<typename P::Offset> offsets(m);
  std::vector<d::Anchor> z(m);
  for (std::size_t k = 0; k < m; ++k) {
    request.insert(request.end(), entries[k].offset.begin(), entries[k].offset.end());
    request.insert(request.end(), entries[k].z.begin(), entries[k].z.end());
    offsets[k] = entries[k].offset;
    z[k] = entries[k].z;
    expecting(P::decode_offset(r[k], offsets[k]), "transcript offset");
  }
  expecting(same(sha3(request), hex(t.request_sha3_256)), "request bytes differ from the reference");
  std::vector<typename P::Ciphertext> reply(4 * m);
  P::replies(tag, r, offsets, z, tables, coins, reply);
  expecting(same(sha3(reply), hex(t.reply_sha3_256)), "reply bytes differ from the reference");
  std::vector<typename P::Message> outputs(m);
  for (std::size_t k = 0; k < m; ++k) {
    const auto selected = P::select(std::span<const typename P::Ciphertext, 4>(reply.data() + 4 * k, 4), b[k]);
    P::Pke::decrypt(outputs[k], entries[k].secret, selected);
    expecting(outputs[k] == tables[k][b[k]], "receiver output differs from its selected entry");
  }
  expecting(same(sha3(outputs), hex(t.outputs_sha3_256)), "receiver outputs differ from the reference");
  std::cout << "  transcript " << t.id << ": m=" << m << ", request, reply and outputs match the reference's "
            << "digests\n";
}

template <int Level>
void reference() {
  expecting(std::string(aesop_ot_fixtures::kOt4Schema) == "aesop-ot4-two-message-fixture-v2",
            "unknown AESOPOT4 fixture schema");
  expecting(std::string(aesop_ot_fixtures::ForLevel<Level>::profile) == AESOPOT4_T<Level>::profile,
            "fixture profile differs from AESOPOT4_T<Level>::profile");
  reference_offsets<Level>();
  reference_hashes<Level>();
  hhat_parse<Level>();
  for (const auto& t : aesop_ot_fixtures::ForLevel<Level>::transcripts) reference_transcript<Level>(t);
  for (const auto& t : aesop_ot_fixtures::ForLevel<Level>::digest_transcripts) digest_transcript<Level>(t);
  std::cout << "AESOPOT4 ML-KEM-" << Level << " encodings match the independent Python reference\n";
}

// ---- Component ----------------------------------------------------------------

using Clock = std::chrono::steady_clock;

struct Trace {
  std::mutex mutex;
  std::vector<std::pair<unsigned, std::size_t>> writes;
  void write(unsigned role, std::size_t bytes) {
    std::lock_guard lock(mutex);
    writes.emplace_back(role, bytes);
  }
};

// One direction of a bounded in-memory transport that accepts only the given
// frames, in order.
class Pipe {
 public:
  Pipe(std::vector<std::size_t> frames, Clock::time_point deadline)
      : frames_(std::move(frames)), deadline_(deadline) {}
  void send(const void* input, std::size_t bytes) {
    std::unique_lock lock(mutex_);
    expecting(writes_ < frames_.size() && bytes == frames_[writes_++], "unexpected AESOPOT4 send frame");
    const auto* in = static_cast<const std::uint8_t*>(input);
    for (std::size_t pos = 0; pos < bytes;) {
      wait(lock, [&] { return used_ < ring_.size(); });
      const auto n = std::min({bytes - pos, ring_.size() - used_, ring_.size() - write_pos_});
      std::memcpy(ring_.data() + write_pos_, in + pos, n);
      write_pos_ = (write_pos_ + n) % ring_.size();
      used_ += n;
      written_ += n;
      pos += n;
      changed_.notify_all();
    }
  }
  void recv(void* output, std::size_t bytes) {
    std::unique_lock lock(mutex_);
    expecting(reads_ < frames_.size() && bytes == frames_[reads_++], "unexpected AESOPOT4 receive frame");
    auto* out = static_cast<std::uint8_t*>(output);
    for (std::size_t pos = 0; pos < bytes;) {
      wait(lock, [&] { return used_ || closed_; });
      expecting(used_ != 0, "AESOPOT4 peer closed an incomplete flight");
      const auto n = std::min({bytes - pos, used_, ring_.size() - read_pos_});
      std::memcpy(out + pos, ring_.data() + read_pos_, n);
      read_pos_ = (read_pos_ + n) % ring_.size();
      used_ -= n;
      consumed_ += n;
      pos += n;
      changed_.notify_all();
    }
  }
  void close() {
    std::lock_guard lock(mutex_);
    closed_ = true;
    changed_.notify_all();
  }
  void verify() const {
    const auto expected = std::accumulate(frames_.begin(), frames_.end(), std::size_t{0});
    expecting(closed_ && used_ == 0 && written_ == expected && consumed_ == expected &&
                  reads_ == frames_.size() && writes_ == frames_.size(),
              "AESOPOT4 transcript not fully consumed");
  }

 private:
  template <class F>
  void wait(std::unique_lock<std::mutex>& lock, F ready) {
    expecting(changed_.wait_until(lock, deadline_, ready), "AESOPOT4 transport deadline");
  }
  const std::vector<std::size_t> frames_;
  const Clock::time_point deadline_;
  std::array<std::uint8_t, 4096> ring_{};
  std::mutex mutex_;
  std::condition_variable changed_;
  std::size_t read_pos_ = 0, write_pos_ = 0, used_ = 0, reads_ = 0, writes_ = 0, written_ = 0, consumed_ = 0;
  bool closed_ = false;
};

class MemoryIO final : public IOChannel {
 public:
  MemoryIO(Pipe& in, Pipe& out, Trace& trace, unsigned role) : in_(in), out_(out), trace_(trace), role_(role) {}
  void send_data_internal(const void* p, int64_t n) override {
    expecting(n > 0, "nonpositive AESOPOT4 frame");
    trace_.write(role_, n);
    out_.send(p, n);
  }
  void recv_data_internal(void* p, int64_t n) override {
    expecting(n > 0, "nonpositive AESOPOT4 frame");
    in_.recv(p, n);
  }

 private:
  Pipe& in_;
  Pipe& out_;
  Trace& trace_;
  unsigned role_;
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

template <int Level>
void honest(std::size_t count, unsigned rotation) {
  using OT4 = AESOPOT4_T<Level>;
  constexpr std::size_t kRequest = OT4::request_bytes, kReply = OT4::reply_bytes;
  std::vector<typename OT4::Table> tables(count);
  std::vector<typename OT4::Message> outputs(count);
  std::vector<std::uint8_t> choices(count);
  for (std::size_t i = 0; i < count; ++i) {
    choices[i] = static_cast<std::uint8_t>((i + rotation) % 4);
    for (unsigned a = 0; a < 4; ++a)
      for (unsigned j = 0; j < 32; ++j)
        tables[i][a][j] = i == 0 ? (a == 0 ? 0 : a == 1 ? 255 : a == 2 ? 170 : 85)
                                 : static_cast<std::uint8_t>(73 * i + 31 * a + 19 * j);
  }
  typename OT4::SessionId sid;
  PRG prg;
  prg.random_data_unaligned(sid.data(), sid.size());
  const auto deadline = Clock::now() + std::chrono::seconds(20);
  Pipe to_sender({count * kRequest}, deadline), to_receiver({count * kReply}, deadline);
  Trace trace;
  MemoryIO rio(to_receiver, to_sender, trace, 1), sio(to_sender, to_receiver, trace, 2);
  OT4 receiver(&rio, sid), sender(&sio, sid);
  std::thread rt = party_thread([&] {
    receiver.recv(outputs, choices);
    to_sender.close();
  });
  std::thread st = party_thread([&] {
    sender.send(tables);
    to_receiver.close();
  });
  rt.join();
  st.join();
  to_sender.verify();
  to_receiver.verify();
  for (std::size_t i = 0; i < count; ++i)
    expecting(outputs[i] == tables[i][choices[i]], "AESOPOT4 full 256-bit output mismatch");
  const std::vector<std::pair<unsigned, std::size_t>> expected{{1, count * kRequest}, {2, count * kReply}};
  expecting(trace.writes == expected, "AESOPOT4 global flight order mismatch");
  expecting(rio.send_counter == count * kRequest && rio.recv_counter == count * kReply &&
                sio.recv_counter == rio.send_counter && sio.send_counter == rio.recv_counter && rio.rounds == 2 &&
                sio.rounds == 2,
            "AESOPOT4 counters/flights mismatch");
  if (count == 64) {  // the flights of one SoftSpoken bootstrap, pinned
    constexpr std::size_t request64 = Level == 512 ? 51200 : Level == 768 ? 75776 : 100352;
    constexpr std::size_t reply64 = Level == 512 ? 172032 : Level == 768 ? 245760 : 319488;
    expecting(rio.send_counter == request64 && sio.send_counter == reply64, "m = 64 flight lengths");
  }
  expect_rejected("reuse sender", "already consumed", [&] { sender.send(tables); });
  expect_rejected("reuse receiver", "already consumed", [&] { receiver.recv(outputs, choices); });
  std::cout << "AESOPOT4 ML-KEM-" << Level << " m=" << count << " rotation=" << rotation << ": request "
            << rio.send_counter << " bytes, reply " << sio.send_counter << " bytes, one round trip\n";
}

// ByteEncode_12 read off FIPS 203's definition: field j of the 384 K-byte string
// is its bits 12j..12j+11, bits taken little-endian within and across bytes.
template <std::size_t N>
unsigned field(const std::array<std::uint8_t, N>& s, std::size_t j) {
  unsigned value = 0;
  for (unsigned k = 0; k < 12; ++k) value |= ((s[(12 * j + k) / 8] >> ((12 * j + k) % 8)) & 1U) << k;
  return value;
}
template <std::size_t N>
std::array<std::uint8_t, N> with_field(std::array<std::uint8_t, N> s, std::size_t j, unsigned value) {
  for (unsigned k = 0; k < 12; ++k) {
    auto& byte = s[(12 * j + k) / 8];
    const unsigned bit = (12 * j + k) % 8;
    byte = static_cast<std::uint8_t>((byte & ~(1U << bit)) | (((value >> k) & 1U) << bit));
  }
  return s;
}
// The offsets at the edges of the valid range.
template <int Level>
typename d::Parts<Level>::Coeffs filled(std::uint16_t v) {
  typename d::Parts<Level>::Coeffs r;
  r.fill(v);
  return r;
}
template <int Level>
typename d::Parts<Level>::Offset largest() {  // every field 3328
  return d::Parts<Level>::encode_offset(filled<Level>(3328));
}

// A scripted receiver for the sender under test: it supplies the request and
// records what the sender sends back. With `may_reply` false, any reply aborts.
template <int Level>
class RequestIO final : public IOChannel {
  using OT4 = AESOPOT4_T<Level>;
  using Offset = typename d::Parts<Level>::Offset;

 public:
  RequestIO(std::vector<Offset> offsets, bool may_reply, bool truncate = false)
      : offsets_(std::move(offsets)), may_reply_(may_reply), truncate_(truncate) {}
  void send_data_internal(const void*, int64_t n) override {
    expecting(may_reply_, "sender replied before validating the whole request");
    replied_ += static_cast<std::size_t>(n);
  }
  void recv_data_internal(void* p, int64_t n) override {
    expecting(!read_ && n == static_cast<int64_t>(offsets_.size() * OT4::request_bytes),
              "unexpected request receive");
    read_ = true;
    auto* out = static_cast<std::uint8_t*>(p);
    for (std::size_t k = 0; k < offsets_.size(); ++k) {
      std::memcpy(out + k * OT4::request_bytes, offsets_[k].data(), OT4::offset_bytes);
      for (std::size_t j = 0; j < OT4::anchor_bytes; ++j)
        out[k * OT4::request_bytes + OT4::offset_bytes + j] = static_cast<std::uint8_t>(7 * k + j);
    }
    expecting(!truncate_, "test peer truncated the request");
  }
  std::size_t replied_ = 0;

 private:
  std::vector<Offset> offsets_;
  bool may_reply_, truncate_, read_ = false;
};

// A scripted sender for the receiver under test: it takes the request, then the
// reply stops partway. The receiver's outputs must still hold their sentinel
// when the reply stops: it publishes nothing before the whole reply decrypts.
template <int Level>
class TruncatedReplyIO final : public IOChannel {
  using OT4 = AESOPOT4_T<Level>;

 public:
  TruncatedReplyIO(std::size_t count, const typename OT4::Message* output, typename OT4::Message sentinel)
      : count_(count), output_(output), sentinel_(sentinel) {}
  void send_data_internal(const void*, int64_t n) override {
    expecting(!sent_ && n == static_cast<int64_t>(count_ * OT4::request_bytes), "unexpected request frame");
    sent_ = true;
  }
  void recv_data_internal(void* output, int64_t n) override {
    expecting(sent_ && n == static_cast<int64_t>(count_ * OT4::reply_bytes), "unexpected reply receive");
    std::memset(output, 0, 17);
    expecting(*output_ == sentinel_, "receiver exposed outputs from an incomplete transcript");
    expecting(false, "test peer truncated the reply");
  }

 private:
  std::size_t count_;
  const typename OT4::Message* output_;
  typename OT4::Message sentinel_;
  bool sent_ = false;
};

// The codec against FIPS 203's bit layout on random vectors, and the validity
// rule at every position: a field of 3329 or 4095 anywhere in an otherwise valid
// string is rejected, 3328 accepted.
template <int Level>
void offsets() {
  using P = d::Parts<Level>;
  using Offset = typename P::Offset;
  typename P::Coeffs r{};
  expecting(P::decode_offset(r, Offset{}) && r == filled<Level>(0), "the zero string decodes to the zero vector");
  expecting(P::decode_offset(r, largest<Level>()) && r == filled<Level>(3328), "every field 3328 decodes");
  Offset ones;
  ones.fill(0xff);
  expecting(!P::decode_offset(r, ones), "all-ones offset rejected");
  PRG prg;
  for (int t = 0; t < 200; ++t) {
    typename P::Coeffs v;
    for (auto& c : v) {
      std::uint32_t x;
      do {
        prg.random_data_unaligned(&x, sizeof(x));
        x &= 0xfff;
      } while (x >= 3329);
      c = static_cast<std::uint16_t>(x);
    }
    const Offset encoded = P::encode_offset(v);
    for (std::size_t j = 0; j < v.size(); ++j) expecting(field(encoded, j) == v[j], "ByteEncode12 bit layout");
    typename P::Coeffs back{};
    expecting(P::decode_offset(back, encoded) && back == v, "decode_offset does not invert encode_offset");
  }
  for (std::size_t j = 0; j < r.size(); ++j) {
    const Offset base = (j % 2) ? largest<Level>() : Offset{};
    expecting(P::decode_offset(r, with_field(base, j, 3328)) && r[j] == 3328, "field 3328 accepted");
    expecting(!P::decode_offset(r, with_field(base, j, 3329)), "field 3329 rejected");
    expecting(!P::decode_offset(r, with_field(base, j, 4095)), "field 4095 rejected");
  }
  std::cout << "AESOPOT4 ML-KEM-" << Level << " offsets: 200 vectors match FIPS 203's bit layout and round-trip; "
            << "fields of 3329 and 4095 are rejected and 3328 accepted at each of the " << r.size()
            << " positions\n";
}

template <int Level>
void malformed_requests() {
  using OT4 = AESOPOT4_T<Level>;
  using Offset = typename d::Parts<Level>::Offset;
  constexpr std::size_t last = 256 * OT4::rank - 1;
  typename OT4::SessionId sid{};
  std::vector<typename OT4::Table> tables(64);
  // Valid offsets everywhere but one instance, the first, a middle or the last:
  // the sender rejects the whole batch before any reply (a reply would abort
  // RequestIO with another message).
  const Offset all_ones = [] {
    Offset r;
    r.fill(0xff);
    return r;
  }();
  for (const std::size_t position : {std::size_t{0}, std::size_t{29}, std::size_t{63}})
    for (const Offset& bad :
         {with_field(largest<Level>(), 0, 3329), with_field(largest<Level>(), last, 3329), all_ones}) {
      std::vector<Offset> offsets(64, largest<Level>());
      offsets[position == 0 ? 1 : 0] = Offset{};
      offsets[position] = bad;
      expect_rejected("bad offset", "offset out of range", [&] {
        RequestIO<Level> io(offsets, false);
        OT4 sender(&io, sid);
        sender.send(tables);
      });
    }
  // The zero offset and every field 3328 are valid requests, with any z.
  {
    RequestIO<Level> io({Offset{}, largest<Level>()}, true);
    OT4 sender(&io, sid);
    std::array<typename OT4::Table, 2> two{};
    sender.send(two);
    expecting(io.replied_ == 2 * OT4::reply_bytes && io.send_counter == 2 * OT4::reply_bytes,
              "edge offsets must be answered");
  }
  // A request cut short sends nothing.
  expect_rejected("truncated request", "truncated the request", [&] {
    RequestIO<Level> io(std::vector<Offset>(3), false, true);
    OT4 sender(&io, sid);
    std::array<typename OT4::Table, 3> three{};
    sender.send(three);
  });
  std::cout << "AESOPOT4 ML-KEM-" << Level << " sender: rejects a first or last field of 3329 and all-ones in "
            << "the first, a middle or the last of 64 instances before replying, answers the zero offset and every "
            << "field 3328, sends nothing on a truncated request\n";
}

// A scripted sender for the receiver under test that answers every request with
// PRG bytes, and keeps the requests it reads.
template <int Level>
class RandomReplyIO final : public IOChannel {
  using OT4 = AESOPOT4_T<Level>;

 public:
  explicit RandomReplyIO(std::size_t count) : count_(count) {}
  void send_data_internal(const void* p, int64_t n) override {
    expecting(n == static_cast<int64_t>(count_ * OT4::request_bytes), "unexpected request frame");
    const auto* in = static_cast<const std::uint8_t*>(p);
    requests.emplace_back(in, in + n);
  }
  void recv_data_internal(void* p, int64_t n) override {
    expecting(n == static_cast<int64_t>(count_ * OT4::reply_bytes), "unexpected reply receive");
    prg_.random_data_unaligned(p, n);
  }
  std::vector<std::vector<std::uint8_t>> requests;

 private:
  std::size_t count_;
  PRG prg_;
};

// Any reply is a valid one: the receiver returns, whatever it decrypts. Two
// receivers with the same SID and choices send different requests: each call
// draws fresh randomness.
template <int Level>
void arbitrary_replies() {
  using OT4 = AESOPOT4_T<Level>;
  constexpr std::size_t count = 7;
  const typename OT4::SessionId sid{};
  const std::vector<std::uint8_t> choices{0, 1, 2, 3, 3, 2, 1};
  RandomReplyIO<Level> io(count);
  for (int call = 0; call < 2; ++call) {
    std::vector<typename OT4::Message> outputs(count);
    OT4 receiver(&io, sid);
    receiver.recv(outputs, choices);
  }
  expecting(io.requests.size() == 2 && io.requests[0] != io.requests[1],
            "two receivers with the same SID and choices sent the same request");
  std::cout << "AESOPOT4 ML-KEM-" << Level << " receiver: returns on replies of random bytes; two calls with "
            << "the same SID and choices send different requests\n";
}

template <int Level>
void invalid_uses() {
  using OT4 = AESOPOT4_T<Level>;
  typename OT4::SessionId sid{};
  expect_rejected("null channel", "null channel", [&] { (void)OT4(nullptr, sid); });
  // RequestIO with no offsets and no reply aborts with its own message on any
  // traffic, so these refusals come before the channel is touched.
  std::array<typename OT4::Message, 1> output{};
  std::array<std::uint8_t, 1> choice{4};
  expect_rejected("empty batch", "batch must be positive", [&] {
    RequestIO<Level> untouched({}, false);
    OT4 ot(&untouched, sid);
    ot.send({});
  });
  expect_rejected("bad choice", "choice outside", [&] {
    RequestIO<Level> untouched({}, false);
    OT4 ot(&untouched, sid);
    ot.recv(output, choice);
  });
  expect_rejected("count mismatch", "count mismatch", [&] {
    RequestIO<Level> untouched({}, false);
    OT4 ot(&untouched, sid);
    ot.recv(output, {});
  });
  output[0].fill(0xa5);
  choice[0] = 3;
  expect_rejected("truncated reply", "truncated the reply", [&] {
    TruncatedReplyIO<Level> truncated(1, &output[0], output[0]);
    OT4 interrupted(&truncated, sid);
    interrupted.recv(output, choice);
  });
  std::cout << "AESOPOT4 ML-KEM-" << Level << " arguments, truncated reply and reuse rejected\n";
}

template <int Level>
void level() {
  using OT4 = AESOPOT4_T<Level>;
  reference<Level>();
  for (unsigned rotation = 0; rotation < 4; ++rotation) honest<Level>(64, rotation);
  for (unsigned rotation = 0; rotation < 4; ++rotation) honest<Level>(1, rotation);
  for (auto count : {3U, 65U}) honest<Level>(count, 2);
  offsets<Level>();
  malformed_requests<Level>();
  arbitrary_replies<Level>();
  invalid_uses<Level>();
  std::cout << "AESOPOT4 ML-KEM-" << Level << " component passed: 328 outputs, every choice at every index of "
            << "m=64 and m=1; request " << OT4::request_bytes << "m and reply " << OT4::reply_bytes
            << "m bytes (" << 64 * OT4::request_bytes << " + " << 64 * OT4::reply_bytes
            << " at m=64), one round trip\n";
}
}  // namespace

int main() {
  level<512>();
  level<768>();
  level<1024>();
  return 0;
}
