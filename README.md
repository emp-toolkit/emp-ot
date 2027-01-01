# emp-ot

![build](https://github.com/emp-toolkit/emp-ot/workflows/build/badge.svg)
[![CodeQL](https://github.com/emp-toolkit/emp-ot/actions/workflows/codeql.yml/badge.svg)](https://github.com/emp-toolkit/emp-ot/actions/workflows/codeql.yml)

<img src="https://raw.githubusercontent.com/emp-toolkit/emp-readme/master/art/logo-full.jpg" width=300px/>

emp-ot implements oblivious transfer (OT), a building block of secure
computation, on top of [emp-tool](https://github.com/emp-toolkit/emp-tool):

- **Base OTs**, from public-key cryptography: `CO`, `CSW` and `PVW` over
  elliptic curves, and the post-quantum `BMM` (over ML-KEM or FrodoPKE) and
  `AESOPOT` (over ML-KEM). `AESOPOT` is the default: every extension and
  sVOLE runs it, and an extension can be given another.
- **OT extensions**, which turn a few base OTs into as many OTs as needed:
  `IKNP` and `SoftSpoken`, and `Ferret` and `SilentFerret`, whose
  communication grows much more slowly than the number of OTs.
- **Subfield VOLE**, `F2kVOLE` and `FpVOLE`, built on `Ferret`.

The extensions run in semi-honest or malicious mode, and the same object
gives correlated, random or chosen-message OTs.

## Requirements

- CMake ≥ 3.25 (emp-tool's floor; emp-ot alone configures with ≥ 3.21)
- A C++20 compiler (GCC ≥ 11, Clang ≥ 14, AppleClang 14+)
- [emp-tool](https://github.com/emp-toolkit/emp-tool) ≥ 1.0
- OpenSSL ≥ 3.0
- pthreads

The lattice base OTs build on vendored copies of
[mlkem-native](third_party/mlkem-native/VENDOR.md) and
[FrodoKEM](third_party/frodokem/VENDOR.md), so they need nothing more.

## Build and install

emp-ot finds emp-tool through its installed CMake package. Install emp-tool
first, then build emp-ot the same way:

```bash
# emp-tool
git clone https://github.com/emp-toolkit/emp-tool.git
cmake -S emp-tool -B emp-tool/build -DCMAKE_BUILD_TYPE=Release
cmake --build emp-tool/build -j
cmake --install emp-tool/build       # respects CMAKE_INSTALL_PREFIX

# emp-ot
git clone https://github.com/emp-toolkit/emp-ot.git
cmake -S emp-ot -B emp-ot/build -DCMAKE_BUILD_TYPE=Release
cmake --build emp-ot/build -j
cmake --install emp-ot/build
```

If you don't want to install emp-tool, point emp-ot at its build tree:

```bash
cmake -S emp-ot -B emp-ot/build \
    -DCMAKE_BUILD_TYPE=Release \
    -Demp-tool_DIR=/abs/path/to/emp-tool/build
```

The build type defaults to `Release`. Release builds tune themselves: the
first Release build in a build directory times a few machine-local knobs (AES
tile widths, LPN batching) and compiles with the fastest. Tuning never
changes outputs or wire bytes, so parties tuned differently work together.
`-DEMP_OT_AUTO_TUNE=OFF` turns it off; the `tune` target reruns it and
`tune-clean` restores the shipped defaults.
[`docs/performance-tuning.md`](docs/performance-tuning.md) has the details.

### CMake options

| Option | Default | Effect |
|---|---|---|
| `EMP_OT_BUILD_TESTS` | `ON` when top-level | Build the test suite under `test/`. |
| `EMP_OT_INSTALL`     | `ON` when top-level | Generate install + export rules. |
| `EMP_OT_AUTO_TUNE`   | `ON` for top-level native Release | One-time per-build-directory tuning sweep before the first build (see above). |

## Consuming from another CMake project

```cmake
find_package(emp-ot CONFIG REQUIRED)
target_link_libraries(my-app PRIVATE emp-ot::emp-ot)
```

`emp-ot::emp-ot` is a static library target that pulls in
`emp-tool::emp-tool` transitively, so consumers don't need to find
emp-tool separately.

## Tests and benchmarks

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure
```

The two-party benchmarks run both parties on localhost through the `run`
script, as in `./run ./build/bench_base_ot`: `bench_base_ot`, `bench_iknp`,
`bench_softspoken`, `bench_ferret`, `bench_silentferret`,
`bench_silentferret_sink`, `bench_ot_extension`, `bench_f2k_vole` and
`bench_fp_vole`. `bench_lpn` and `bench_cggm` time internal kernels in one
process.

## Performance

Two AWS `m8a.large` instances (AMD EPYC 9R45, Zen 5; 2 vCPU), one party
each:
- **Network:** a cluster placement group in us-east-1; 9.49 Gbps single-flow
  and 0.11–0.12 ms minimum RTT in earlier measurements. These network
  figures were not remeasured for the current OT-extension or sVOLE runs.
- **Software:** Ubuntu 22.04 (Linux 6.8, transparent huge pages in the
  default `madvise` mode), GCC 11.4, OpenSSL 3.0.2, `-march=native`; a Release
  build with one tuning result on both hosts.
- **Method:** each party is pinned to one core (`taskset`), with the NIC's
  interrupts on the other core, and bench output buffers are pre-faulted.
  Times are the slower party's.

The numbers are single-core. In earlier measurements, an `m8a.xlarge` pair
was within 3% of the corresponding `m8a.large` results, most rows within 1%.

### Base OTs

One batch of 128 base OTs: the median time of 3 runs, and the bytes each
party sends.

| Protocol | Time | Sender's bytes | Receiver's bytes | Security |
|---|---:|---:|---:|---|
| `CO` | 41 ms | 4,197 | 12,928 | semi-honest |
| `CSW` | 40 ms | 6,261 | 12,960 | malicious (CDH, random oracle) |
| `PVW` | 157 ms | 55,808 | 25,856 | malicious (DDH) |
| `BMM` | 2.0 ms | 196,608 | 106,496 | malicious, post-quantum (ML-KEM-512) |
| `BMM768` | 3.2 ms | 278,528 | 155,648 | malicious, post-quantum (ML-KEM-768) |
| `BMM1024` | 4.6 ms | 401,408 | 204,800 | malicious, post-quantum (ML-KEM-1024) |
| `BMMFrodo640` | 66 ms | 2,488,320 | 1,239,040 | malicious, post-quantum (FrodoPKE-640) |
| `BMMFrodo976` | 116 ms | 4,030,464 | 2,009,088 | malicious, post-quantum (FrodoPKE-976) |
| `BMMFrodo1344` | 194 ms | 5,537,792 | 2,762,752 | malicious, post-quantum (FrodoPKE-1344) |
| `AESOPOT` | 2.5 ms | 172,032 | 51,200 | malicious\*, post-quantum (ML-KEM-512) |
| `AESOPOT768` | 4.0 ms | 245,760 | 75,776 | malicious\*, post-quantum (ML-KEM-768) |
| `AESOPOT1024` | 5.7 ms | 319,488 | 100,352 | malicious\*, post-quantum (ML-KEM-1024) |

\* `AESOPOT` runs its OTs in pairs; see Security.

The `CO`, `CSW` and `PVW` times are with OpenSSL 4.1.1 built with
`enable-ec_nistp_64_gcc_128`, which has dedicated P-384 code. Ubuntu 22.04's
OpenSSL 3.0.2 runs P-384 on generic code and takes 117 ms, 116 ms and 591 ms.
The other rows are with OpenSSL 3.0.2.

### OT extensions (random COTs)

Random COTs (`rcot`) with one thread per party. The `ferret_b12` and
`ferret_b13` measurements use 32,432,128 and 69,877,760 COTs over two whole
rounds, respectively. `IKNP` and `SoftSpoken<k>` for k ≤ 4 use the b12 length;
`SoftSpoken<k>` for k ≥ 8 rounds down to 32,423,936 whole-chunk outputs.
`SilentFerret`'s parallel setup is off. `MOT/s` is the median of the slower
party's rate: 8 clean samples for `IKNP` and `SoftSpoken<k>` through k = 16
semi-honest (the first run preceded NIC interrupt pinning), and 9 for
`SoftSpoken<16>` malicious and all `Ferret`/`SilentFerret` rows. `bits/RCOT`
counts bytes in both directions, including the one-time bootstrap.

| Protocol                      | Mode      | bits/RCOT | MOT/s |
|-------------------------------|-----------|----------:|------:|
| `IKNP`                        | semi      |   127.055 |  74.72 |
| `IKNP`                        | malicious |   127.063 |  74.76 |
| `SoftSpoken<2>`               | semi      |    63.055 | 150.17 |
| `SoftSpoken<2>`               | malicious |    63.056 | 149.00 |
| `SoftSpoken<4>`               | semi      |    31.055 | 301.00 |
| `SoftSpoken<4>`               | malicious |    31.055 | 182.65 |
| `SoftSpoken<8>`               | semi      |    15.055 |  75.35 |
| `SoftSpoken<8>`               | malicious |    15.055 |  68.35 |
| `SoftSpoken<10>`              | semi      |    12.055 |  26.93 |
| `SoftSpoken<10>`              | malicious |    12.055 |  26.08 |
| `SoftSpoken<12>`              | semi      |    10.055 |   8.49 |
| `SoftSpoken<12>`              | malicious |    10.055 |   8.42 |
| `SoftSpoken<14>`              | semi      |     9.055 |   3.69 |
| `SoftSpoken<14>`              | malicious |     9.055 |   3.67 |
| `SoftSpoken<16>`              | semi      |     7.055 |   0.64 |
| `SoftSpoken<16>`              | malicious |     7.055 |   0.64 |
| `Ferret`                      | semi      |     0.530 | 137.28 |
| `Ferret`                      | malicious |     0.530 | 119.09 |
| `SilentFerret`                | semi      |     0.530 | 126.64 |
| `SilentFerret`                | malicious |     0.530 | 111.23 |
| `Ferret` (`ferret_b13`)       | semi      |     0.292 | 140.56 |
| `Ferret` (`ferret_b13`)       | malicious |     0.292 | 122.15 |
| `SilentFerret` (`ferret_b13`) | semi      |     0.292 | 125.06 |
| `SilentFerret` (`ferret_b13`) | malicious |     0.292 | 111.26 |

- The `IKNP` rows, both `SoftSpoken<2>` rows and semi-honest `SoftSpoken<4>`
  ran at 98–100% of the link rate; the others were limited by the CPU, from
  k = 10 on by `SoftSpoken`'s AES calls (*`SoftSpoken`'s k* below).
  [`docs/performance-tuning.md`](docs/performance-tuning.md) analyzes each
  and shows how to profile the SoftSpoken pipeline.
- `IKNP` and `SoftSpoken<k>` send in one direction only: 127 and ⌈128/k⌉ − 1
  bits per RCOT.
- `Ferret` and `SilentFerret` send the same corrections: 0.388 bits per RCOT
  in the steady state at `ferret_b12` and 0.210 at `ferret_b13`; the rest is
  the bootstrap. `SilentFerret` sends everything in `begin(n_ots)`, so its
  `next()` calls move no bytes.
- The `COT`, `ROT` and chosen-message `OT` flavors add one hash per OT to
  these numbers, and chosen-message `OT` also one block per OT on the wire.

### sVOLE running time

Malicious mode, the current `ferret_b12` set (`t = 4100`), one core per party.
A round has `chunk_aligned_buf_sz()` = 16,216,064 outputs. Setup is the first
`begin()`, which runs the bootstrap; the per-round time is the median of rounds
2–8 of a one-shot run. Both are medians of 3 paired runs, using the slower
party in each.

| Protocol  |  Setup | Per round | M outputs/s |
|-----------|-------:|----------:|------------:|
| `FpVOLE`  |  81 ms |    198 ms |        81.9 |
| `F2kVOLE` | 130 ms |    453 ms |        35.8 |

## Usage

```cpp
#include <emp-tool/emp-tool.h>     // NetIO etc.
#include <emp-ot/emp-ot.h>         // OTs
using namespace emp;

int party = parse_party(argv);   // argv[1]; port/IP come from $EMP_PORT / $EMP_PEER_IP
auto io = (party == ALICE) ? NetIO::listen(peer_port())
                           : NetIO::connect(peer_ip(), peer_port());
```

### Interfaces

Every OT in emp-ot implements some of four interfaces, each adding to the one
before it ([`emp-ot/ot.h`](emp-ot/ot.h),
[`emp-ot/ot_extension/ot_extension.h`](emp-ot/ot_extension/ot_extension.h);
[`docs/class-organization.md`](docs/class-organization.md) has the full
layout):

| Interface | Adds | Gives |
|---|---|---|
| `OT` | `send(m0, m1, n)` / `recv(mc, c, n)` | chosen-message OT: the receiver gets one of the sender's two messages |
| `COT : OT` | `send_cot(m0, n)` / `recv_cot(mc, c, n)`, and `send_rot` / `recv_rot` | correlated OT, whose two messages differ by the sender's fixed `Δ`, and random OT |
| `RandomCOT : COT` | `rcot(data, n)` | random correlated OT, with no input: the receiver's choice bit is `getLSB(data[i])`, as `Δ`'s lowest bit is 1 |
| `OTExtension : RandomCOT` | `begin` / `next` / `next_n` / `check` / `end`, `set_delta` | a stream of random COTs (*Streaming RCOT* below) |

The base OTs implement `OT`. The OT extensions implement all four, so each
one gives every flavor; the conversions between them are written once, in the
base classes.

### Base OTs

The base OTs take chosen messages, 1-out-of-2:

```cpp
block m0[length], m1[length];   // sender's two messages
block mc[length];               // receiver's chosen message
bool  c [length];               // receiver's choice bits

PVW ot(io.get());
if (party == ALICE) ot.send(m0, m1, length);
else                ot.recv(mc, c, length);    // mc[i] = m_{c[i]}
```

- `CO` is semi-honest; `CSW` and `PVW` are malicious-secure. All three run
  over elliptic curves.
- `BMM` is malicious-secure and post-quantum, at ML-KEM's three parameter
  sets (FIPS 203): `BMM` (= `BMM_T<512>`, NIST category 1), `BMM768`
  (category 3) and `BMM1024` (category 5).
- `BMMFrodo640` (= `BMMFrodo_T<640>`), `BMMFrodo976` and `BMMFrodo1344` are
  the same OT over FrodoPKE, the unstructured-LWE encryption inside FrodoKEM
  (ISO/IEC 18033-2:2006/Amd 2:2026), at categories 1, 3 and 5. Its messages
  are about 12 times as large as over ML-KEM: 9,680 and 19,440 bytes per OT at
  category 1.
- `AESOPOT` (= `AESOPOT_T<512>`), `AESOPOT768` and `AESOPOT1024` are
  post-quantum, over ML-KEM's encryption, and take one round trip: the
  receiver sends one message and the sender answers it. They run OTs 2p and
  2p+1 as one 1-out-of-4 OT, `AESOPOT4`; a call of n OTs runs ⌈n/2⌉ of them,
  and each object takes one call. A malicious sender can make a pair's two
  outputs depend on both choice bits (see Security).

The level sets only the lattice parameters: at every level the OT messages
are 128-bit, and the randomness comes from a PRG with a 128-bit seed.

### OT extensions

`IKNP`, `SoftSpoken<k>` and `Ferret` take the same constructor arguments, and
the same object gives all four flavors:

```cpp
IKNP ote(party, io.get());
// SoftSpoken<2> ote(party, io.get()); Ferret ote(party, io.get()); ... all the same below.
block buf[length];

// rcot() is single-method and role-implicit — the instance's party
// determines whether it acts as sender or receiver internally.
// Each side fills its own `buf`; sender's buf[i] ^ receiver's buf[i] = c[i] · Δ.
ote.rcot(buf, length);

// COT / ROT / OT flavors are role-explicit (different signatures by side):
if (party == ALICE) {
    ote.send_cot(m0, length);                     // COT:  fills m0; m1[i] = m0[i]^Δ
    ote.send_rot(m0, m1, length);                 // ROT:  fills m0, m1 (random)
    ote.send(m0, m1, length);                     // OT:   sends caller-chosen m0, m1
} else {
    ote.recv_cot(mc, c, length);                  // COT:  mc[i] = m0[i] ^ c[i]*Δ
    ote.recv_rot(mc, c, length);                  // ROT:  mc[i] = c[i] ? m1[i] : m0[i]
    ote.recv(mc, c, length);                      // OT:   mc[i] = c[i] ? m1[i] : m0[i]
}
```

Construction sends nothing. On the sender it samples a random `Δ` with lowest
bit 1, readable as `ote.Delta`; the receiver has no `Δ`. The base-OT
bootstrap runs at the first `begin()` or `rcot()`. To use your own `Δ`, for
example one that an outer protocol fixes, call `set_delta` on the sender
before then; later calls are rejected:

```cpp
IKNP ote(party, io.get());
if (party == ALICE) {
    bool delta_bool[128]; /* fill from outer protocol; delta_bool[0] = true */
    ote.set_delta(delta_bool);
}
// ote.rcot(buf, length); // bootstrap fires here, on first streaming begin
```

Each extension bootstraps from `DefaultBaseOT`, which is `AESOPOT`, unless
given another base OT; `make_base_ot(BaseOtKind::...)` picks one at run time.
`DefaultBaseOT` (`emp-ot/base_ot/base_ot_select.h`) is one switch for the
whole library: change it and rebuild, on both parties, and every extension
and `FpVOLE`'s base sVOLE run the new one. In malicious mode the
base OT must be malicious-secure: `IKNP`, `SoftSpoken` and `Ferret` check this
when built and abort otherwise.

```cpp
IKNP            ote1(party, io.get(), /*malicious=*/true,
                     std::make_unique<CSW>(io.get()));
SoftSpoken<4>   ote2(party, io.get(), /*malicious=*/true,
                     std::make_unique<CSW>(io.get()));      // k=4
SoftSpoken<8>   ote3(party, io.get(), /*malicious=*/true,
                     std::make_unique<AESOPOT768>(io.get())); // ML-KEM-768
Ferret          ote4(party, io.get(), /*malicious=*/true,
                     std::make_unique<CSW>(io.get()),
                     tuning::ferret_b12);
```

`Ferret`'s last argument, its LPN parameter set, is optional and defaults to
`tuning::ferret_b12`; *LPN security* below lists the sets.

**`SoftSpoken`'s k** trades computation for communication. `Δ` splits into
⌈128/k⌉ chunks, each a small-field VOLE over a tree with one leaf per value
of its bits. The chunks are k bits wide, or k − 2 bits for the first few
when k does not divide 128, so every chunk starts at an even bit and
`AESOPOT`'s pairs stay two adjacent levels of one tree. A COT costs one
correction bit per chunk but the first, and one AES call per leaf and 128
COTs:

| k | 2 | 4 | 8 | 10 | 12 | 14 | 16 |
|---|--:|--:|--:|--:|--:|--:|--:|
| chunk widths | 64 × 2 | 32 × 4 | 16 × 8 | 8, 12 × 10 | 2 × 10, 9 × 12 | 6 × 12, 4 × 14 | 8 × 16 |
| bits per COT | 63 | 31 | 15 | 12 | 10 | 9 | 7 |
| AES calls per COT | 2 | 4 | 32 | 98 | 304 | 704 | 4,096 |

Wider k pays off where bandwidth is scarce; *Performance* gives the
speeds.

**Window streams.** A protocol that needs only part of `Δ` per COT, for
example one that checks MACs on a few dozen bits, can draw short COTs from a
bootstrapped `SoftSpoken<k>`:

```cpp
SoftSpoken<8> ss(party, io.get());
ss.rcot(buf, length);            // bootstraps the instance (full COTs)
auto w = ss.clone_window(42);    // both parties, same point, same argument
w->rcot(buf, length);            // correlated on bit 0 and >= 42 bits of Δ
```

A window stream extends only the widest chunks, the fewest that give at least
the bits asked for, and its COTs are correlated under `Δ` on bit 0 and those
chunks (`w->Delta`, `SoftSpoken<k>::window_mask(min_bits)`), zero on every
other bit. It costs one correction bit per chunk but the first: for windows of
41 or 42 bits, 5, 4, 3, 2 and 2 bits per COT at k = 8, 10, 12, 14 and 16. It
shares the instance's trees and base OTs and runs on its channel, with its own
session id, keystream and consistency check; both parties draw from the
instance and the window stream in one order. A window COT must never be
hashed into an OT, as the receiver lacks only the window's bits of its key:
the chosen-message and random-OT wrappers refuse a window stream.

**Session ids.** Every OT, OT extension and sVOLE has a session id, which
separates its transcript from every other object's. By default an object's
first use takes the channel's next id (emp-tool's
`IOChannel::next_session_id()`), and nested objects derive theirs from their
parent's, so a protocol's objects are separated with no setup. Calling
`set_sid()` before the first use sets one instead; it must belong to that
object alone, as two objects with the same id derive the same child ids. A
channel without a session root (NetIO's `SessionRoot::none`, or a NetIO
adopted from a socket) has no ids to give, so there every object needs
`set_sid()`; a zero id is an error. `Ferret` derives its public LPN matrix
from its session id.

**One choice vector under several `Δ`s.** A receiver that needs the same
choice bits under several senders' `Δ`s, as one party of a multi-party
protocol does, can seed them. `Ferret` and `SilentFerret` instances whose
receivers hold one choice seed, and that share an LPN seed and a parameter
set, give the same choice bit at each position of their output streams, as
long as they are drawn alike (the same `begin()` / `begin(n_ots)` / `end()`
sequence):

```cpp
Ferret ote(party, io.get());     // one per peer
if (party == BOB) ote.set_choice_seed(&choice_seed, lpn_seed);  // secret, one per receiving party
else              ote.set_choice_seed(nullptr, lpn_seed);       // public, the same at both ends
```

Only the choice bits are shared; each instance's bootstrap runs on its own
randomness. Seeding costs one correction bit per base COT, once: `M − 128`
bits, which is 87,136 at `ferret_b9` and 159,072 at `ferret_b10`, and
`ferret_b9`'s 87,136 for the sets that nest through it. In malicious mode
each consistency check is masked with 128 fresh COTs from the instance's own
bootstrap. Both travel in messages the receiver sends anyway, so seeding adds
no round trip; without `set_choice_seed` nothing changes on the wire.

### Streaming RCOT

`OTExtension` also gives random COTs as a stream, for callers that overlap
making them with using them: each `next()` fills one batch of `chunk_size()`
COTs.

```cpp
const int64_t chunk = ote.chunk_size();
BlockVec buf(chunk);

ote.begin();
for (int i = 0; i < n_chunks; ++i) {
    ote.next(buf.data());
    consume_chunk(buf.data(), chunk);  // role implicit in party
}
ote.end();
```

In malicious mode, streamed output is provisional until `check()` or `end()`
completes the consistency checks that cover it: do not reveal it, or decide
anything irreversibly from it, before then. The one-shot `rcot()` checks
before it returns, and `SilentFerret` runs its checks in `begin(n_ots)`.

A long-lived session that must reveal or commit intermediate results uses
`check()` as the certification boundary:

```cpp
ote.begin();
ote.next_n(batch.data(), batch.size());
ote.check();                         // session stays open; buffered tail stays available
reveal_or_commit(batch);
ote.next_n(more.data(), more.size());
ote.check();
reveal_or_commit(more);
ote.end();                           // no empty check exchange if nothing new was generated
```

`check()` certifies the whole chunk under a partial `next_n()` draw, so
drawing the rest of that chunk afterwards needs no new check.
`SilentFerret`'s `check()` does nothing, as `begin()` already certified
everything.

For incremental draws, even one COT at a time, keep one long-lived session
and draw with `next_n(dst, n)` instead of calling `rcot` repeatedly:

```cpp
ote.begin();                       // open one session (e.g. in your ctor)
ote.next_n(&one, 1);               // draw any count; refills a chunk internally
ote.next_n(batch.data(), k);       // …amortizes the per-round end-work
ote.end();                         // close it (e.g. in your dtor)
```

`rcot(data, num)` opens and closes a session per call, so it pays the
per-round end work (refilling the trees, and the malicious check) every
`chunk_size()` COTs; `next_n` pays it once per round. In a malicious `Ferret`
benchmark at the default set (the Performance setup), 1,048,576 one-COT
draws, one per AND gate as in an interactive ZK proof, ran 72× faster and
sent 92× fewer bytes through `next_n` than through `rcot(_, 1)` in a loop
(median of 5 runs).

Rules for mixing:
- Don't mix `next_n` with `run()` / `rcot()` on one instance: they share one
  leftover buffer. A `run()` after the session's `end()` first returns the
  tail that session left, which its `end()` certified.
- Within one session, use `next()` or `next_n()`, not both: `next()` does not
  see the tail that `next_n()` buffers, so mixing them skips outputs.
- The malicious checks hash the channel's transcript, so at every emp-ot call
  each party must have read everything the other sent before its matching
  call. emp-ot's own protocols do; an application sharing the channel must
  read each of its messages where the other party sent it, or use a sibling
  channel.

[`docs/streaming-api.md`](docs/streaming-api.md) has the full lifecycle.

### SilentFerret

`SilentFerret` is a `Ferret` that can send all its traffic up front:
`begin(n_ots)` sends every correction for `n_ots` COTs, and in malicious mode
runs every check, after which `next()` and `next_n()` move no bytes in either
direction:

```cpp
SilentFerret ote(party, io.get(), /*malicious=*/true);  // default param; n_threads = 1
ote.begin(n_ots);                  // ALL correction traffic + checks happen here
BlockVec buf(ote.chunk_size());
for (int i = 0; i < n_chunks; ++i)
    ote.next(buf.data());          // wire-free: no bytes either way
ote.end();
```

Its corrections are the same as `Ferret`'s, and over whole rounds the two
transcripts are byte-identical, except that a malicious `begin(n_ots)` over
several rounds folds their checks into one. The no-argument `begin()` prepays
one round, and drawing past it runs live. The constructor's last argument,
`n_threads`, parallelizes `begin()`'s expansion (`<= 1` runs serially). The
trade is a heavier, bursty `begin()` for an online phase that moves no OT
bytes.

A consumer that needs only the XOR of a range of the current round's trees
can skip the output buffer:

```cpp
BlockVec scratch(ote.chunk_size());
block sum = ote.produce_range_fused_xor(scratch.data(), tree_begin, n_trees);
```

`produce_range_scratch_xor()` builds and folds one tree at a time, and
`produce_range_fused_xor()` folds each LPN output as it is computed. Both
equal the XOR of the matching `produce_range()` output, leave the stream
cursor where it was, use one `chunk_size()` scratch buffer (one per caller
for concurrent ranges), and move no bytes after `begin()`.

### sVOLE

`F2kVOLE` (VOLE over GF(2¹²⁸)) and `FpVOLE` (over F_p, p = 2⁶¹ − 1) stream
authenticated values. The party without Δ gets `(val, mac)`; the Δ-holder gets
the key in `mac`, with `val` = 0; and `mac = key + val·Δ`. The Δ-holder is `BOB`
for `F2kVOLE` and `ALICE` for `FpVOLE`; it reads Δ with `delta()`, or sets it
with `set_delta()` before the first use.

```cpp
FpVOLE<> vole(party, io);               // malicious by default, ferret_b12
std::vector<AuthValueFp> out(n);
vole.run(out.data(), n);                // one session per call
// or: vole.begin(); vole.next_n(out.data(), k); ...; vole.end();
```

The streaming rules above apply, with one difference: an sVOLE has no
`check()`, so a session's outputs stay provisional until `end()` runs the
round's check. That window can be a whole round, `chunk_aligned_buf_sz()`
outputs: 1,141,248 at `ferret_b9`, 16,216,064 at the default `ferret_b12`.

An sVOLE builds a Ferret of its own for the raw COTs it needs. To draw them
from a Ferret you already run, pass it as the last constructor argument:

```cpp
F2kVOLE<> vole(party, io, true, tuning::ferret_b10, &ferret);
```

That Ferret must be the COT sender on the Δ-holder, and inside an open session
whenever the sVOLE runs. An `F2kVOLE` over a given Ferret has that Ferret's Δ,
and `set_delta` is refused. Use this when a protocol needs COTs and GF(2¹²⁸)
values under one Δ: with two Ferrets, a cheating Δ-holder can give them
different Δs.

## Wire-trace hashes

`test/trace_hash.cpp` runs each covered protocol and prints a SHA-256 digest
of its transcript in each direction. A refactor that leaves the wire bytes
alone leaves the digests alone; one that changes them changes the protocol's
row and nothing else, since each protocol starts from a reset seed state
under one pinned session id, `kTraceSid` (a new row must pin it too).

The digests are reproducible only in a deterministic-mode build: a Release
tree configured against an emp-tool built with `-DEMP_DETERMINISTIC_MODE=ON`.
Such a tree registers the `trace_hash_baseline` test, which compares them
with `test/trace_hash.baseline`; CI runs it, so a change to the wire fails CI.
The baseline holds SHA-256 digests, so a tree on an emp-tool built with
`EMP_HASH_BACKEND=blake3` skips the test.
[`docs/wire-trace-hashes.md`](docs/wire-trace-hashes.md) has the workflow.

```
$ ./run ./build-det/trace_hash | grep 'send='   # build-det: deterministic-mode Release tree
```

The current baseline, as ALICE sees it, is below: the first 16 hex digits of
each direction's digest. Changing a row is fine when the wire is meant to
change: say so in the commit message and update this table. The digests are
of the Fiat-Shamir transcript under the default `sha256`; an emp-tool built
with `EMP_HASH_BACKEND=blake3` gives a different, consistent set.

- `Ferret(b9)` and `SilentFerret(b9)` run over whole `SilentFerret` rounds,
  where the two are wire-identical by design, so their rows must stay equal.
- An sVOLE round's LPN output first reaches the wire when the next round's
  trees use it, so the `F2kVOLE(b9)` and `FpVOLE(b9)` rows run two whole
  rounds; the `F2kVOLE` and `FpVOLE` rows run part of one, at the default set.
- The `IKNP chosen` rows run chosen-message OT through `COT::send` / `recv`,
  which every extension shares, so they cover its hashing; the other
  extension rows run `rcot`.
- The `AESOPOT` rows choose so that the 1-out-of-4 OT of OTs 2p and 2p+1
  takes entry p mod 4, covering all four of its branches.

```
CO                     send=f93284d0ca2c4727 recv=c2ca81aa28808a2a
CSW                    send=3a9faf14a98d9925 recv=961af240bbd3bd73
PVW                    send=11d9fc8aa5684dd4 recv=42c08811aae41e60
BMM                    send=449bbc3660995d19 recv=98cf14739616ef9a
BMM768                 send=f4db57820aa2d2b9 recv=e78454a9f4093821
BMM1024                send=c9c54a8df0bac3d3 recv=a805fdf242443556
BMMFrodo640            send=adfbab3965f02ed8 recv=78a210ef15cb81e2
BMMFrodo976            send=ad1f1f8b452c3f85 recv=6e2d5ed8f0b2f091
BMMFrodo1344           send=fcdfb4f1ac60a510 recv=fe37b19fff865880
AESOPOT                send=4c09086162d30fdd recv=6db3ed3420d86662
AESOPOT768             send=abd50c1b6aa651e7 recv=c8dfebe7fabd5b51
AESOPOT1024            send=5fa1bdf5159928d8 recv=4687c895e8e53a9b
IKNP semi              send=b57d9bc283454c18 recv=f0fe61f87a00a88f
IKNP chosen semi       send=6415f8733f1cb26c recv=f3fa4b1ad3bf07cb
SoftSpoken<2> semi     send=e1c9642ffbb6d226 recv=218228eff9ff6765
SoftSpoken<8> semi     send=e1c9642ffbb6d226 recv=377cf9eca09bfb3f
SoftSpoken<10> semi    send=e1c9642ffbb6d226 recv=fb3020ee9b4acb12
SoftSpoken<8> window semi send=e1c9642ffbb6d226 recv=38326367d6f5d8e7
Ferret(b9) semi        send=35ac627a64b7fcfc recv=a419ccc22dccfff7
SilentFerret(b9) semi  send=35ac627a64b7fcfc recv=a419ccc22dccfff7
Ferret(b9) seeded semi send=0e0576d68b6713c2 recv=2512b36d820ae5bc
SilentFerret(b9) seeded semi send=0e0576d68b6713c2 recv=2512b36d820ae5bc
Ferret(b11) seeded semi send=dfec4d07f690c4d1 recv=32b7b8d21ee68766
F2kVOLE semi           send=6cc69a744517a55e recv=40980d505667c68c
FpVOLE semi            send=0f3a46ef8f181290 recv=2b8930802ddd57c9
F2kVOLE(b9) semi       send=48e76a44a3392753 recv=40cc3913bcf3d8a0
FpVOLE(b9) semi        send=5d539fc8c6efc0e4 recv=2b8930802ddd57c9
IKNP mali              send=b57d9bc283454c18 recv=52755bd8f279cc60
IKNP chosen mali       send=6415f8733f1cb26c recv=e188f2b8998caab4
SoftSpoken<2> mali     send=e1c9642ffbb6d226 recv=9e9625436ab65c87
SoftSpoken<8> mali     send=e1c9642ffbb6d226 recv=c8cd32118751f1dd
SoftSpoken<10> mali    send=e1c9642ffbb6d226 recv=99131c28b06c2c24
SoftSpoken<8> window mali send=e1c9642ffbb6d226 recv=5eb4ece817bb0218
Ferret(b9) mali        send=3796a2418c1d42c7 recv=0e981f414d995a2d
SilentFerret(b9) mali  send=3796a2418c1d42c7 recv=0e981f414d995a2d
Ferret(b9) seeded mali send=31850ac1e049ee45 recv=9030542739d7b0fd
SilentFerret(b9) seeded mali send=31850ac1e049ee45 recv=9030542739d7b0fd
Ferret(b11) seeded mali send=213b343ad1efd498 recv=8e53bbb2ce38e8c7
F2kVOLE mali           send=0f0496fa9e5318bd recv=ae00e6ed5f4ea087
FpVOLE mali            send=0c0a398a5fa1696b recv=d8cd8186868fcc8c
F2kVOLE(b9) mali       send=cac23c3ec3e17c08 recv=af7ba55e167bc92f
FpVOLE(b9) mali        send=cf0c013892149c85 recv=56adfa2164669f18
```

## Security

- **Research software.** It has been reviewed by its maintainer and by
  automated tooling (ASan/UBSan CI legs, CodeQL, always-on `expecting`
  contract checks, the `trace_hash_baseline` wire-format gate and the test
  suite), not by an independent audit.
- **Selective abort.** The malicious-mode OT extensions and sVOLEs realize
  selective-abort functionalities: an adversary may make guesses that the
  consistency checks catch with overwhelming probability.
  - Streamed outputs are provisional until `check()` or `end()` completes
    the covering checks (*Streaming RCOT*); an sVOLE round's check runs in
    `end()`. Discard the outputs of a session that aborts.
  - An abort can tell the adversary which of its guesses failed, so do not
    rerun with a `Δ` that an aborted session used (`set_delta`); let each new
    session sample its own.
- **`FpVOLE` malicious mode does not give 128-bit soundness.** Its field has
  p = 2⁶¹ − 1, so its single-field consistency checks are bounded near 2⁻⁶¹,
  and the bootstrap's polynomial check near 2⁻⁴⁵ at the shipped size. The
  61-bit Δ caps key guessing near 2⁻⁶¹: the round-final check commits before
  it reveals anything that depends on Δ, and the base sVOLE lets a cheater
  learn k bits of Δ only with probability 2⁻ᵏ, aborting otherwise. `F2kVOLE`
  works over GF(2¹²⁸), with Δ's lowest bit fixed to 1, so 127 bits of Δ are
  secret.
- **LPN.** `Ferret`, `SilentFerret`, `F2kVOLE` and `FpVOLE` rest on primal
  LPN with regular noise; *LPN security* below has the shipped sets and their
  security.
- **`BMM` is a custom OT** on ML-KEM's IND-CPA core (FIPS 203's K-PKE at the
  chosen parameter set, from the vendored mlkem-native), not a black-box use
  of the ML-KEM KEM; "post-quantum" refers to the Module-LWE hardness of that
  construction, not to an end-to-end post-quantum composition. `BMMFrodo` is
  the same construction on FrodoPKE, FrodoKEM's IND-CPA core.
- **`AESOPOT` is the default base OT** (`DefaultBaseOT`): `IKNP`,
  `SoftSpoken`, `Ferret` and `SilentFerret` run it unless given another, and
  `F2kVOLE` and `FpVOLE` always, so the points below apply to all of them.
- **`AESOPOT` is a custom two-message OT** on the same K-PKE core, with the
  matrix seed from a random oracle and ciphertexts compressed to
  (d_u, d_v) = (9, 3) at every level. It rests on Module-LWE, with SHA3-256
  and SHAKE256 as random oracles and Rijndael-256 as an ideal cipher.
  - Its binary OTs come in pairs, each one 1-out-of-4 OT, so a malicious
    sender can make a pair's two outputs depend on both choice bits. As the
    bootstrap of `SoftSpoken` or `Ferret`, a pair is two adjacent levels of
    one tree, and SoftSpoken's tree check accounts for that: a selective
    failure can test any predicate of the pair's choice bits, not only an
    affine one. Under `IKNP` a pair is two columns, and IKNP's selective abort
    can depend on two bits of Δ jointly. No published proof covers either
    composition with emp-ot's extensions, and we know no attack on them.
  - A decryption fails with probability 2^-53.7, 2^-59.6 and 2^-43.3 per
    bootstrap at the three levels; in malicious mode the extension's tree
    check then aborts.
  - The receiver's work and branches do not depend on its choices; the
    addresses where it stores accepted samples still follow their count.
- **No systematic constant-time guarantee.** The elliptic-curve base OTs call
  OpenSSL, and the symmetric kernels are written for throughput;
  secret-dependent timing has not been audited across the tree.
- Report vulnerabilities to wangxiao1254@gmail.com.

### LPN security

`Ferret`, `SilentFerret`, `F2kVOLE` and `FpVOLE` rest on **primal LPN with regular noise
over a 10-local code**. Each round's samples `u = x·A + e` are assumed indistinguishable
from uniform, where the secret `x ∈ F^k` is uniform, each column of the public matrix `A`
sums `d = 10` pseudorandom rows (Alekhnovich, FOCS 2003), and the noise `e` has one
selected position per block of `2^tree_depth`: its value is 1 over F₂ and uniform
over the field for sVOLE. The field is F₂ for `Ferret` and
`SilentFerret` and F_p with p = 2⁶¹ − 1 for `FpVOLE`; `F2kVOLE` works over GF(2¹²⁸) and
scales each of a column's rows by its own pseudorandom field element. Malicious mode adds the static
leakage of Ferret (CCS 2020, eprint 2020/924), one selective-failure query per round.

`PrimalLPNParameter(t, logk, tree_depth)` fixes the instance: dimension `k = 2^logk`
(the LPN table, `16·k` bytes) and `t` noise blocks of `2^tree_depth` samples each. The
shipped sets are `tuning::ferret_b9` … `tuning::ferret_b13` in
[`emp-ot/tuning.h`](emp-ot/tuning.h). Select one with the `param` constructor argument;
both parties must use the same set, because it shapes the transcript.

| Set | `(t, logk, tree_depth)` | table | bits/COT | lowest attack cost (bits) |
|---|---|---:|---:|---:|
| `ferret_b9` | (2400, 16, 9) | 1 MiB | 2.42 | 144.02 |
| `ferret_b10` | (2800, 17, 10) | 2 MiB | 1.32 | 141.29 |
| `ferret_b11` | (3800, 18, 11) | 4 MiB | 0.716 | 142.67 |
| `ferret_b12` (default) | (4100, 19, 12) | 8 MiB | 0.388 | 142.67 |
| `ferret_b13` | (4400, 20, 13) | 16 MiB | 0.210 | 142.85 |

**Security target: 128 bits.** The listed sets use the largest multiple of 100
meeting the 141-bit selection threshold under the bounded-row mixed Sparse WXL
model. Bits/COT is the steady-state correction traffic.
The binding attack on every set is a sparse-row variant of WXL from this project, which is
not peer-reviewed. These are time-only estimates against known attacks, not guarantees;
the large-field figures cover `FpVOLE` and `F2kVOLE`. [`docs/lpn-security.md`](docs/lpn-security.md)
has the details: the counted attacks, the papers used and not used, the full cost tables,
what the estimates do not cover, and how to reproduce them and evaluate a custom set with
[`tools/lpn_security.py`](tools/lpn_security.py) and the estimator.

## [Acknowledgement, Reference, and Questions](https://github.com/emp-toolkit/emp-readme/blob/master/README.md#citation)

## License

Licensed under the Apache License, Version 2.0 — see [LICENSE](LICENSE).
Vendored third-party code (mlkem-native, FrodoKEM) is noted in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
