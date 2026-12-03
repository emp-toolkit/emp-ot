# Wire-trace hashes for tracking protocol communication changes

You're about to change a protocol — refactoring, swapping in a new
gadget, retuning a parameter, anything that touches code on the path
between `send_data` / `recv_data`. This doc tells you how to detect
whether that change altered the bytes that actually cross the wire.

The test is [`test/trace_hash.cpp`](../test/trace_hash.cpp). It runs
the covered OT / sVOLE protocols (base OTs, OT extensions, chosen-message OT
over IKNP, both sVOLE flavors, in semi and malicious modes) and prints one SHA-256 digest per
direction per protocol — derived from the IOChannel Fiat-Shamir
transcript over a sibling channel taken from one anchor `NetIO` per
protocol.

Each protocol is measured from a **reset deterministic seed state**
(`reset_deterministic_seeds()` before each one) and under **one pinned
session id**, `kTraceSid`, which every row sets with `set_sid()` on each
top-level object before its first use (a pinned id suits a trace; in an
application each top-level object needs its own). Unpinned, an object would take
its channel's next session id, and each row's sibling channel takes its
session root from the anchor's next one, so a row's ids, and with them
its digests, would depend on how many rows ran before it. With both, a
protocol's digest depends only on that protocol's own bytes — not on
which protocols ran before it. The table is order-independent: you can
add or reorder a protocol and only its own row changes.

If your refactor doesn't change any wire bytes, the digests stay
exactly the same. If they change, the protocol's wire format
changed.

## Quick workflow

```bash
# One-time: a deterministic-mode emp-tool (INSECURE randomness) in
# its own prefix, and a Release tree against it (debug uses smaller
# stress lengths, so its digests differ)
DET=$HOME/emp-tool-deterministic
cmake -S ../emp-tool -B ../emp-tool/build-det -DCMAKE_BUILD_TYPE=Release \
      -DEMP_DETERMINISTIC_MODE=ON -DEMP_TOOL_BUILD_TESTS=OFF -DCMAKE_INSTALL_PREFIX=$DET
cmake --build ../emp-tool/build-det -j && cmake --install ../emp-tool/build-det
cmake -B build-det -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH=$DET
cmake --build build-det -j --target trace_hash

# Snapshot before the change
./run ./build-det/trace_hash | grep '^[A-Za-z(]' > /tmp/before.txt

# Apply your refactor, rebuild build-det

./run ./build-det/trace_hash | grep '^[A-Za-z(]' > /tmp/after.txt

diff /tmp/before.txt /tmp/after.txt
```

A deterministic-mode emp-tool swaps every randomness source for a
`(party, lane, ordinal)`-seeded deterministic stream (see
[`emp-tool/docs/deterministic_mode.md`](https://github.com/emp-toolkit/emp-tool/blob/main/docs/deterministic_mode.md)).
It exports the setting to everything built against it, so `build-det` is
deterministic too, and a link-time check rejects mixing its objects with
a normal build's. In a normal build the hashes are non-deterministic and
the diff is useless.

Empty diff → wire-byte equivalent. Any change → see below.

## Reading a non-empty diff

Each line of the output is one protocol invocation:

```
CO                   send=d698630b93938c23 recv=d9c1fafc2be169a6
                       ↑ first 16 hex chars of SHA-256 over each direction
```

The hashes are taken from ALICE's perspective. ALICE's
`send` digest = BOB's `recv` digest (they observe the same wire
bytes from opposite ends), so a single party's view covers both
directions. One caveat: only the ALICE-send direction is captured
sender-side. The reverse direction rides on ALICE's `recv` digest,
which hashes only the bytes ALICE actually consumed — so trailing
bytes BOB sends but ALICE never reads slip past this row (see "What
the test does NOT catch" below).

A non-empty diff means at least one of the listed protocols sends
different bytes than before. The shape of the diff tells you the
blast radius:

| Diff pattern | What it means |
|---|---|
| One row changes | That protocol's wire format moved. |
| All `Ferret(...)` + `F2kVOLE` + `FpVOLE` change | You probably touched something inside Ferret or its inner gadget — the sVOLE protocols use Ferret internally for base COTs. |
| `*VOLE` rows change but `Ferret` doesn't | You touched the sVOLE-specific layer (mpsvole / chi-fold / bootstrap). |
| All RCOT-mali rows change but semi don't | Malicious-mode check (chi-fold) changed. |
| Base-OT rows change | You touched a base OT (or an EC group helper they share). |
| `IKNP chosen` rows change but `IKNP` doesn't | You touched the chosen-message wrapper (`COT::send` / `recv`, shared by every extension) or the MITCCRH hash it uses. |
| `SoftSpoken<2>` changes but `SoftSpoken<8>` doesn't | `k`-specific code path. |

## You changed the hash. Now what?

A hash change is not automatically bad. There are three categories:

1. **Unintended.** Your refactor was supposed to be wire-byte-neutral
   — better factoring, naming, performance, etc. The hash must not
   change. Track down what's different and either fix the refactor
   or revert. Common culprits:
   - Reordered field accumulation (e.g. swapping the order of two XORs
     in a chi-fold loop — algebraically equivalent but produces
     different intermediate hash bytes if the hash inputs change order).
   - Changed PRG-derivation order (e.g. sampling Δ before vs after a
     base-OT call).
   - Changed buffer alignment or chunk size where the protocol observes
     it on the wire.

2. **Intentional.** You're changing the protocol on purpose — adding
   a new round, removing a redundant byte, switching a hash function,
   etc. The hash should change. **Regenerate `test/trace_hash.baseline`
   and the README table** (see *The CI gate* below) so the next
   refactor's baseline is the new value.
   In the commit message:
   - State which protocols are affected.
   - State what the wire-byte change is.
   - State whether peers running the old code can still talk to peers
     running the new code (usually no — wire-format changes break
     compatibility).

3. **Suspicious.** You don't immediately recognize why the hash
   changed. **Stop.** Either bisect to find the responsible commit /
   line, or expand the test (drop into the byte-level
   [`test/trace_equiv.cpp`](../test/trace_equiv.cpp), which dumps
   every wire byte to disk for a single protocol so you can `diff`
   the raw bytes and find the offset of the divergence). Don't
   commit until you understand what changed.

## What the test does NOT catch

- **Memory-only refactors.** If you change how leaves are stored on
  the local side but not how they're sent, hashes stay the same.
- **Outputs that never reach the wire.** A digest covers bytes sent,
  so an extension's outputs count only where later messages depend on
  them. An sVOLE round's LPN output first feeds the next round's
  trees: the `F2kVOLE(b9)` / `FpVOLE(b9)` rows run two whole rounds
  for this, while the default-set sVOLE rows run part of one. The
  outputs of `send_rot` / `recv_rot` never reach the wire; they hash
  with MITCCRH as `COT::send`'s pads do, which the `IKNP chosen` rows
  cover, and `test_iknp`, `test_softspoken` and `test_ferret` check
  them.
- **Non-deterministic protocol behavior.** In a normal build every
  run differs — a deterministic-mode build is the only thing that makes hashes
  reproducible.
- **Per-OS / per-arch differences.** PRG seeding in a deterministic-mode build
  is platform-independent (`(party, lane, ordinal)`-seeded), but if a protocol picks
  up entropy from elsewhere (e.g. OpenSSL nondeterministic ECDH
  blinding when not pinned), hashes will differ between machines.
  Pin the baseline by running on the same host that produced it.
- **Receiver-side abort paths.** A hash captures bytes that crossed
  the wire successfully. If a malicious check fires and the receiver
  errors out, the hash captures everything up to the abort point.
- **Trailing bytes on the receiver-inbound direction.** The BOB→ALICE
  direction is hashed via ALICE's `recv` digest, which sees only the
  bytes ALICE consumed; bytes BOB sends that ALICE never reads don't
  change it. `trace_equiv.cpp` diffs each direction at its *sender*
  (both parties' `.send` files), so it does catch these.

## Extending the test

If you add a new protocol or want to test a new parameter combination:

1. Add a `measure(party, anchor, "<name>", <send_first>, [&](NetIO* io){
   run_*(io, party, length, ...); });` line in `trace_hash.cpp`
   (`anchor` is the shared `NetIO*` from which `measure()` takes a sibling
   channel). The `run_*` body must call `set_sid(kTraceSid)` on every
   top-level object it builds, before that object's first use, as the
   existing runners do. The line can then go anywhere — `measure()`
   resets the seed state per protocol and the pinned sid fixes the ids, so
   the table is order-independent and the existing rows are unaffected.
2. Pick `send_first` to match what the protocol's internal `enable_fs`
   would have used — the protocol's `if (!io->fs_enabled())
   enable_fs(<convention>)` should be a no-op when our pre-enable
   matches. (RCOT extensions: `is_ot_sender() == (party == ALICE)`.
   sVOLE: `is_delta_holder()`.)
3. Run, capture the new line, paste it into the README table, and
   regenerate the checked-in baseline (below).

## The CI gate (`trace_hash_baseline`)

`test/trace_hash.baseline` holds the deterministic digest rows and is
diffed by the `trace_hash_baseline` ctest, which only a Release tree
configured against a deterministic-mode emp-tool registers; CI's deterministic-mode job
runs it, so a wire-format change fails CI instead of slipping through. It is a **regression guard,
not a freeze**: it catches wire changes that were meant to be neutral
(refactors, tuning, optimization), and an *intentional* protocol change
is expected to change the digests.

When you intentionally change the wire (a new protocol, or a real
protocol change), the gate fails — that is the signal. Regenerate and
commit the new baseline with the change:

```bash
./run ./build-det/trace_hash \
  | grep -E 'send=[0-9a-f]{16} recv=' > test/trace_hash.baseline
```

and update the matching table in `README.md`. The baseline diff in that
commit is the reviewable record of exactly which protocols' bytes
changed. The README table and `test/trace_hash.baseline` carry the same
rows; regenerate them together (a deterministic-mode Release build — the
digests are Release-specific, since `trace_hash` uses larger
NDEBUG-gated lengths).
