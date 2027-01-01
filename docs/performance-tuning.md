# Performance tuning: parameter classes, sweep results, and the autotuner

This document covers:

- why the constants in [`emp-ot/tuning.h`](../emp-ot/tuning.h) have the values
  they have,
- what was measured, and on which hardware,
- how to tune the library for your own machine.

A *sweep* times each candidate value of a parameter and compares them. A value
that wins on the machine it was swept on can regress on another tier of CPU
(see the LPN gathers below). The defaults therefore stay conservative, and
per-machine values come from measurement.

## Three classes of parameter

Not everything that looks like a knob may be tuned. The boundary is a
correctness and security line, not a performance one. Every constant in
`tuning.h` belongs to exactly one class:

| Class | Meaning | Examples | Tunable? |
|---|---|---|---|
| **LOCAL** | Changes scheduling/layout only; the computed function and every byte on the wire are identical, so parties may differ freely | `lpn_batch_m`, `cggm_tile_*`, choice of transpose/packing kernel | Yes — per machine |
| **AGREEMENT** | Shapes the transcript (chunk boundaries, message sizes); every party must use the same value | `softspoken_chunk_blocks` (SoftSpoken's chunk size), `softspoken_ferret_bootstrap_chunk_blocks` | Only by out-of-band agreement; per-machine tuning desyncs heterogeneous parties |
| **SECURITY** | Part of a proof | LPN parameter sets (`ferret_b*`: t, logk, depth), `lpn_d`, MITCCRH `ReuseShift` | Never |

The autotuner cannot reach the AGREEMENT and SECURITY classes (see *The
override channel* below). Tuning one party's chunk size would break
interoperation. Changing LPN parameters would break the security claim.

## Why LOCAL defaults are conservative: the LPN gathers

A LOCAL knob's best value depends on the cache hierarchy, in ways that no
queryable machine property predicts. The LPN fold is the measured case. The
fold computes each LPN output from `d = 10` 16-byte entries read at random
positions (*gathers*) of the `pre` table. At `ferret_b12` that table has 2^19
blocks, 8 MiB.

The measured change had two parts:

- `lpn_batch_m` raised from 32 to 64, which keeps more independent accumulator
  chains in flight;
- a software prefetch of the gather targets of upcoming outputs, on tables
  over 2 MiB. All M·d indices sit in the PRG scratch before the fold, so the
  targets are known ahead of use.

The result, in `bench_lpn` ns/output at n = 2^22:

| table (logk) | Zen 5 | Apple M4 | Intel Granite Rapids (c8i) |
|---|---|---|---|
| 2^10 (16 KiB) | +5% | flat/regress | **−3.3%** |
| 2^17 (2 MiB) | wash | — | −4.3% (the one Intel win) |
| 2^19 (8 MiB, production) | **+9.8%** | **regression** | **−4.1%** |
| 2^20 (16 MiB) | — | **−21% .. −34%** | — |

The three machines differ in where the table sits in the cache hierarchy:

- **Zen 5** (1 MiB private L2, 32 MiB L3 per CCX): production tables spill
  past the small L2.
- **Apple M4**: the large shared L2 keeps even "large" tables cache-resident,
  and the wider batch thrashes.
- **Granite Rapids**: the 480 MiB shared L3 keeps the 8 MiB table far from
  memory, so a prefetch has no latency to hide and is pure instruction
  overhead.

Two rules follow:

1. **A value swept on one machine does not transfer.** Granite Rapids
   regressed at exactly the production size, so a default must be the value
   that is safe on hardware nobody swept.
2. **No formula over cache sizes picks the value.** The 8 MiB table is
   L3-resident on both Zen 5 and Granite Rapids, yet the change helps one and
   hurts the other. Only measurement on the machine itself decides, which is
   what the `tune` target does.

The two parts were also swept separately, with interleaved runs, on 12
microarchitectures: Granite Rapids, Sapphire Rapids, Ice Lake, Skylake,
Zen 3/4/5, Graviton 2/3/4 and Apple M4, with two box sizes for Zen 5. They
differ:

- **M = 64** wins 1–4% on five of them, and is a registry knob.
- **The prefetch** never clears the variance gate (a win must exceed the
  run-to-run spread) on any of them, Zen 5 included. Its share of the Zen 5
  gain in the table is drift between runs that were not interleaved. There is
  no prefetch knob.

## The LPN tables on huge pages

The fold's gathers land anywhere in the table. With 4 KiB pages, most of them
also need an address translation that the TLB (the CPU's cache of
translations) does not hold:

- the 8 MiB `ferret_b12` table spans 2,048 pages;
- the 16 MiB tables (`ferret_b13`, and `F2kVOLE`'s 32-byte entries at
  `ferret_b12`) span 4,096.

On Linux, each buffer that holds a table
([`table_alloc.h`](../emp-ot/common/table_alloc.h)) is mapped on its own
2 MiB-aligned range and advised `MADV_HUGEPAGE`. Transparent huge pages (THP)
then back it when the system's THP mode is `madvise` (Ubuntu's default) or
`always`, and the whole table needs 4–8 TLB entries. With THP off, and on other
systems, the buffers keep 4 KiB pages. Contents are the same either way.

- To check: `AnonHugePages` in `/proc/<pid>/smaps_rollup` while a party runs.
- To turn it off: THP `enabled=never`.
- With THP `defrag=defer` (or `never`), a page fault does not compact memory
  synchronously. On a fragmented host that compaction can stall the first
  touch of a buffer. The buffers are allocated once per object and reused
  every round, so any stall is a one-time cost.
- Each buffer rounds up to whole 2 MiB pages: a `ferret_b12` `Ferret`'s two
  8.8 MiB buffers take 10 MiB each.

The effect was measured as an A/B of one source revision, with and without the
huge-page mapping:

- two machines, one core per party, the two builds' runs interleaved;
- the figures are the slower party's;
- each is the median of the per-round ratios over 9 rounds (11 for the
  sVOLEs).

| Row | Zen 5 (m8a.xlarge) | Granite Rapids (c8i.2xlarge) |
|---|---|---|
| `Ferret` `ferret_b12`, streaming, semi / malicious | +5.5% / +3.5% | +2.4% / +2.8% |
| `Ferret` `ferret_b13`, `rcot`, semi / malicious | +22% / +32% | +32% / +31% |
| `SilentFerret` `ferret_b12`, streaming, semi / malicious | +1.1% / +0.8% | +1.2% / +0.8% |
| `F2kVOLE` per-round time | −10% | −14% |
| `FpVOLE` per-round time | −1.7% | −2.7% |


Without huge pages, the Zen 5 `ferret_b13` rows also varied between 44 and
112 MOT/s (million OTs per second) from run to run. With them, every run was
within 5% of the median. `IKNP` and `SoftSpoken`, which have no LPN table,
stayed within 0.8%.

## Methodology requirements for any sweep

A sweep, by the tuner or by hand, must defend against these measurement
traps:

- **Interleave A/B runs** (A,B,A,B,...) — never A,A,A then B,B,B. Machine
  state drifts (thermal, frequency, page cache).
- **Thermal throttling**: fanless machines (Apple laptops) throttle under
  sustained benching, so sweeps taken minutes apart are not comparable.
  Throttling alone produced an apparent 34% regression mid-session on an M4.
- **Variance gates**: at cloud-VM noise levels (±5–8% on loopback end-to-end
  runs), two runs cannot resolve a ±3% effect. If the spread exceeds the
  effect size, the honest verdict is "no change", not the mean delta.
- **Sweep the actual production shape** (table sizes, chunk sizes), not just
  microbench defaults. `bench_lpn`'s default arguments stop at L1-resident
  sizes.

## The `tune` target

The tuner is a pair of CMake targets, `tune` and `tune-clean`, run with
`cmake --build <build> --target <name>`. The shipped defaults always remain the
safe, conservative values. Tuning happens once per build directory.

### The override header

The tuner's result is a header that belongs to the build directory:
`<build>/tuning-include/emp-ot/tuning_local.h`.

- CMake creates it at configure time as a *stub*: a copy of
  [`cmake/tuning_local.stub.h`](../cmake/tuning_local.stub.h), which holds
  only a fixed marker line and means "shipped defaults".
- CMake prepends its directory to the `emp-ot` target's include path, so it
  shadows any copy left in the source tree. CMake warns while such a copy
  exists, and `tune-clean` deletes it.
- The tuner overwrites the stub atomically: it writes a temporary file, then
  renames it.
- `install` ships the file the library objects were compiled with, so
  installed consumers compile against the same configuration as the binary.

Concurrent build directories, differently-configured checkouts, and
`-DEMP_OT_AUTO_TUNE=OFF` builds therefore cannot see each other's overrides.
`test_tuning_local` checks the stub, override and shadowing behavior.

The automatic hook sweeps only when the header is missing, empty, or exactly
the stub. It treats every other nonempty header as an intentional override
and keeps it. This includes hand-written build-directory overrides and
hand-written headers migrated from the source tree.

### Release builds tune automatically

A top-level, non-cross-compiled `CMAKE_BUILD_TYPE=Release` build sweeps the
LOCAL knobs before it compiles the library:

- The tuner links no emp-ot objects, so it builds first and measures on an
  otherwise idle machine. The library then compiles with the overrides in the
  same invocation.
- The sweep runs only while the build directory's `tuning_local.h` is the
  untuned stub. Every build after the first is deterministic and runs no
  sweep. That no-op path also warns if the kept result records a different
  host CPU than the current one.
- Other build types and subproject consumers never auto-tune. (An unset
  `CMAKE_BUILD_TYPE` defaults to `Release` with a single-configuration
  generator.)
- `-DEMP_OT_AUTO_TUNE=OFF` disables the automatic sweep. A result written by
  the explicit `tune` target still applies until `tune-clean`.

```
cmake --build build --target tune        # explicit re-sweep (any build type)
cmake --build build --target tune-clean  # restore the untuned stub
                                         # (an auto-tune Release build dir
                                         #  re-sweeps on its next build;
                                         #  configure with
                                         #  -DEMP_OT_AUTO_TUNE=OFF to keep
                                         #  shipped defaults)
```

The header exists from configure time onward, so it is in the dependency file
of every translation unit (TU) that includes it from the first compile.
Rewriting it (by `tune` or `tune-clean`) is all it takes for the next build to
recompile exactly the affected TUs. Hand-editing the build-directory file
works the same way.

### How it works

- **The override channel.** `tuning.h` includes a generated
  `emp-ot/tuning_local.h` when present (`__has_include`).
  - Every tuner-managed LOCAL knob is an `#ifndef`-guarded macro default,
    forwarded into its constexpr.
  - The fixed LOCAL policies (`cot_chosen_input_tile`,
    `mp_gadget_flush_trees`, `ot_extension_stream_flush_bytes`) are plain
    constexpr.
  - AGREEMENT and SECURITY knobs have no macro guard. The generated file has
    no channel to reach them, so the class boundary is enforced by
    construction.
- **The tuner** ([`tools/tune.cpp`](../tools/tune.cpp), target
  `emp-ot-tune`). Every knob is a template parameter, so all candidate values
  are instantiated side by side in one binary and selected at runtime: one
  build, one run, no reconfigure loop. Each knob is measured at its production
  shape (chunk-sized butterfly, depth-12 trees, the 8 MiB `ferret_b12` LPN
  table), with the methodology above:
  - candidates are interleaved across 5 rounds;
  - each measurement is the minimum of 3 timed windows;
  - a candidate's score is its median across rounds;
  - a variance gate applies: a candidate that does not beat the shipped
    default by more than the default's own cross-round spread (and by at
    least 1%) is not emitted.
- **Cache-coupled knobs are scored jointly, in context.** `cggm_tile` and
  `lpn_batch_m` interact through the cache: every Ferret tree expansion runs
  interleaved with LPN folds against the 8 MiB table. Sweeps of each kernel in
  isolation produce rankings that do not survive the full pipeline. On Zen 4,
  the isolated cggm sweep reported tile 64 as +12.8%, while exhaustive
  end-to-end (e2e) measurement shows the shipped default tile is the true
  optimum there. So the tuner measures the (tile, M) cross-product on a
  Ferret-shaped composite and emits the pair that wins it:
  - per candidate pair, it builds one depth-12 tree into the out slice, then
    LPN-folds that slice against the table;
  - the composite is shaped like the default `ferret_b12` regime (depth-12
    trees, 8 MiB table);
  - exhaustive grids at the 2 and 4 MiB tables (depths 11 and 12) showed no
    penalty resolvable above run noise.

  The compute-local knobs (`sfvole_tile`, the pinned `cot_chosen_input_tile`)
  stay kernel-scored.
- **The output.** The build directory's `tuning_local.h` carries provenance
  (host CPU, date, the full verdict table), so a stale file is auditable.
  An empty override list is a *correct* outcome, not a failure: it means
  the shipped defaults are right for this machine.
- **The guard.** `test_tuning_invariance` runs every registry knob at its
  extreme candidates and asserts bit-identical outputs. A knob that actually
  shapes the transcript can therefore never sit in the registry unnoticed.

The *registry* is the list of knobs the tuner sweeps. All are LOCAL:

- `sfvole_tile_k{2,4,8}`: the butterfly j-tile. Only k=8 is eligible for
  emission. k=2 and k=4 are swept and reported, never emitted (see the policy
  note below).
- `sfvole_tile_wide`: the tile of the grouped butterfly, which runs every
  sub-VOLE wider than 8 bits (`SoftSpoken<k>` for k ≥ 10). It is scored on
  `SoftSpoken<12>`'s chunks and, kernel-dominated like k=8, eligible for
  emission.
- `cggm_tile`.
- `lpn_batch_m`: candidates {16,32,64} only. They divide every production fold
  length and keep M·d word-aligned, which the invariance test enforces.
- `cot_chosen_input_tile`: swept and reported, never emitted. A `MITCCRH` call
  runs under one key, so the tile stops at 2^ReuseShift = 8, and it has not
  beaten its noise band on any measured host. The value is pinned as a plain
  constexpr in `tuning.h`.

### Validation against exhaustive search

The tuner's picks were checked against exhaustive per-platform e2e sweeps:

- every live knob combination was rebuilt and benched over loopback: 3
  uniform-tile builds, which span the whole butterfly space since per-k tiles
  never co-execute, plus the full 15-cell cggm×lpn grid;
- on six microarchitectures: Zen 4/5, Granite Rapids, Graviton 2/3/4.

Result: for SoftSpoken k=4/k=8 and Ferret — the configurations that matter in
deployments — the tuner's pick equals the exhaustive e2e argmax or sits
within run noise on every platform.

**Known limitation, handled by policy.** At small k, the SoftSpoken butterfly
tile has a two-party scheduling component that no single-process score can
see: the tile changes each party's chunk duration, which flips a sleep/wake
rendezvous at the per-chunk recv. Kernel rankings missed the e2e optimum in
both directions:

- on Granite Rapids, the e2e optimum at k=2 is T16 (+12%) while the kernel is
  tile-flat;
- on Zen 5, the kernel prefers T32 (+16% in isolation) while the e2e optimum
  is T16.

The policy: **the k=2 and k=4 tiles are swept and reported but never
auto-emitted.** Only the k=8 and wide tiles are eligible for emission; they
are kernel-dominated, at 32 AES/OT and more, and the k=8 tile is verified to
transfer faithfully.

The forfeited wins are small and confined to fast links. `SoftSpoken<2>`
moves ~8 B/OT and is bandwidth-bound on real networks; the measured cost of
not emitting is ~5% on its malicious path at ≥9 Gbps links, and zero
elsewhere. Users in exactly that niche can A/B by hand with
`bench_softspoken` and set `EMP_TUNE_SFVOLE_TILE_K{2,4}` in `tuning_local.h`
directly (Granite Rapids + fast link: T16 at k=2 measured +12%).

## Sweep provenance of current defaults

- `cggm_tile_arch_default()` (32 on VAES-512 and VAES-256, 4 otherwise;
  registry knob `EMP_TUNE_CGGM_TILE`): on Granite Rapids and Zen 5, 32
  beats 16 at production depths, and larger tiles help Zen 5 but regress
  Granite Rapids. AArch64 is flat across 4–64.
- `softspoken_chunk_blocks` (64 for k ≤ 4, 128 for k = 8): AGREEMENT class;
  swept on x86, both parties must match.
- `lpn_batch_m = 32`: the safe cross-platform setting (see the LPN gathers
  above), and a registry knob (`EMP_TUNE_LPN_BATCH_M`). On Zen 5 (EPYC
  9R45), the `tune` target measures M = 64 at +3.8% on the LPN kernel at the
  production shape.
- `ferret_b9`–`ferret_b13`: SECURITY class. Do not touch for performance;
  how they were selected is in [`lpn-security.md`](lpn-security.md).

## Measured performance analysis

Earlier bandwidth and tuning measurements used:

- two m8a.8xlarge in a cluster placement group;
- Release builds using one tuner result frozen across both hosts. The frozen
  result selected cGGM tile 64 and LPN batch 64.

The README's tables are measured on two m8a.large with the same tuner result.
Its OT-extension and sVOLE tables use the current `ferret_b12`/`ferret_b13`
parameters. The sVOLE table uses `t = 4100` and 16,216,064 outputs per round;
its measured per-round medians are 453 ms for `F2kVOLE` and 198 ms for
`FpVOLE`. The aggregate-bandwidth figures below are m8a.8xlarge's from the
earlier measurements.

**What binds each configuration.**

- **The link binds `IKNP` and `SoftSpoken<2>`.** They use about 99–100% of
  the 9.49 Gbps single-flow rate measured in an earlier run; semi-honest
  `SoftSpoken<4>` reaches about 98%. The link rate was not remeasured for the
  current OT-extension table.
  - That rate is the AWS per-connection ceiling: ~10 Gbps inside a cluster
    placement group, ~5 Gbps outside. ENA Express/SRD would lift it to
    ~25 Gbps but is unsupported on m8a.
  - A pair of these instances carries 14.9 Gbps aggregate over ≥2 flows — the
    NIC's 15 Gbps baseline — which is what `clone_lane` exists to exploit.
  - Their compute limits are only visible on loopback: `SoftSpoken<2>` semi
    runs ~2× faster there on the same silicon.
- **Malicious mode adds transcript hashing.** It hashes every wire byte into
  the Fiat–Shamir transcript on both sides, in-line.
  - For `IKNP` and `SoftSpoken<2>`, the current semi-honest and malicious
    medians differ by less than 1%, so the added hash cost is hidden by the
    wire wait at this link rate.
  - SHA-256 ran at 15–17.6 Gbps on these cores in earlier measurements. On
    faster links (multi-lane aggregate, ENA Express), the transcript hash
    may become the malicious-mode ceiling for the comm-heavy protocols.
    emp-tool's `EMP_HASH_BACKEND=blake3` build option swaps that hash, and
    every other `emp::Hash` use, for BLAKE3.
- **The CPU binds the rest** at these link rates: malicious `SoftSpoken<4>`,
  `SoftSpoken<k>` for k ≥ 8, `Ferret`, and `SilentFerret`.

The OT-extension table uses eight clean samples for `IKNP` and `SoftSpoken`
through k = 16 semi-honest, excluding the first run before NIC interrupt
pinning. It uses nine samples for `SoftSpoken<16>` malicious and all
`Ferret`/`SilentFerret` rows. Each entry is the median of the slower party's
rate per run. The sample ranges vary by protocol, so no blanket
reproducibility figure is claimed.

**Wire-format facts behind the bits/RCOT column.**

- At the measured 32,432,128-output length (two rounds of the current
  `ferret_b12` set with `t = 4100`), Ferret uses 0.530 bits/RCOT including
  the one-time bootstrap (0.388 in steady state).
- Over two rounds of the current `ferret_b13` set with `t = 4400`
  (69,877,760 outputs), it uses 0.292 bits/RCOT including the bootstrap
  (0.210 in steady state).
- SilentFerret sends the same correction stream. The semi-honest totals are
  identical. In malicious mode a two-round prepaid batch folds the two
  per-round checks into one, saving 48 bytes total (about 0.000012
  bits/RCOT).
- Both parties must agree on the parameter choice.

These measurements include no tuned-versus-default A/B, so they make no
claim about the tuner's isolated contribution. Any such A/B must freeze
one source revision and compare both builds in the same interleaved
session.

## Profiling the SoftSpoken pipeline (off by default)

The SoftSpoken chunk pipeline has optional wall-clock timers, one per phase
and per role. The phases are butterfly, io, derand, transpose and combine.
Derand exists only on the OT-sender side, so the receiver line reports it as
zero.

The timers are **disabled by default**: a normal build compiles them to
nothing and carries no timing code. To enable them, build into a separate
tree with the flag and run any SoftSpoken driver. A ns/OT breakdown prints to
stderr at every session end:

```bash
cmake -S . -B build-phases -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_CXX_FLAGS=-DEMP_BENCH_PHASES
cmake --build build-phases -j
./run ./build-phases/bench_softspoken 24
# stderr: [phases send] ots=...  butterfly=... io=... derand=... transpose=... combine=...  (ns/OT; sum=...)
```

The timers only read the clock and print to stderr, so the instrumented
build sends the same bytes as the default one. No test runs it; to check a
change, run `trace_hash` in it ([wire-trace-hashes.md](wire-trace-hashes.md)).
See
[`emp-ot/ot_extension/softspoken/ss_bench_phases.h`](../emp-ot/ot_extension/softspoken/ss_bench_phases.h).
