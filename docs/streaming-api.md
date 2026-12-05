# Streaming API

Every OT-extension and sVOLE-extension instance is a streaming
producer. It emits its outputs in *chunks* of `chunk_size()` elements,
inside a *session* that `begin()` opens and `end()` closes. Callers pick
one of three access styles:

- **Whole chunks**, in a session the caller owns: `begin` → `next*` →
  `end`.
- **Incremental draws** of any size, in a session the caller owns:
  `begin` → `next_n*` → `end`. `next_n` refills a chunk internally.
- **One-shot**: `run(data, num)`. The library opens and closes a session
  per call.

This doc covers the lifecycle, the leftover buffer, `next_n`, the
OT-extension `check()` boundary, auto-rollover, and the Fiat-Shamir hooks.

The base class is `StreamingExtension<Element>`, in
[`emp-ot/common/streaming_extension.h`](../emp-ot/common/streaming_extension.h).

## The contract

Each subclass implements four pure virtuals:

```cpp
virtual int64_t chunk_size() const = 0;
virtual void    begin() = 0;
virtual void    next(Element* out) = 0;
virtual void    end() = 0;
```

The base also provides two non-virtual draw entry points:

```cpp
void run   (Element* data, int64_t num);  // one-shot: opens+closes a session per call
void next_n(Element* dst,  int64_t n);    // buffered draw within a caller-owned session
```

`OTExtension` additionally exposes `virtual void begin(int64_t n_ots)`, the
*counted* begin:

- The default calls the backend's ordinary virtual `begin()` and records
  `n_ots` as an upper bound across the session's `next_n()` calls.
- Concrete OT backends keep the overload visible with
  `using OTExtension::begin`.
- It is virtual because `SilentFerret` gives it a stronger meaning: prepay
  enough complete Ferret rounds before returning. That override treats
  `n_ots` as a prepayment hint, and may roll live (with communication) if a
  caller continues beyond it.
- sVOLE exposes only the ordinary streaming lifecycle.

The lifecycle is

```
   begin()  ─► next()/next_n() ─► check() ─► next()/next_n() ─► end()
                 ▲                  │                                │
                 └──────────────────┘                                ▼
                    session remains open                         (closed)
```

`check()` is an `OTExtension` API, not a fifth
`StreamingExtension<Element>` virtual. OT extensions have a public
mid-session certification use case; the shared sVOLE lifecycle is
`begin/next/end`. The concrete OT backends implement the four streaming
virtuals listed above. `OTExtension::check()` composes their virtual
`end()` and `begin()`, and the streaming base preserves the buffer cursor
across that internal boundary.

`chunk_size()` is the unit each `next()` emits:

- Ferret: one cGGM tree's leaves.
- IKNP / SoftSpoken: one batch.
- Svole: one tree's LPN-folded outputs.

It is constant per instance after setup.

**Session tripwire**: a single bool on the base that records whether a
session is open. The base does not manage it. Subclass overrides call
protected helpers from inside `begin/next/end`:

- `enter_session_()` at the top of `begin()`. It uses the always-on
  `emp::expecting` contract to reject a prior session left open, then
  flips the flag.
- `expect_in_session_()` inside `next()` and at the top of `end()`. It is
  an always-on check that runs before the override produces a chunk or
  performs any protocol I/O.
- `exit_session_()` at the bottom of `end()`. It repeats the always-on
  active-session check, then clears the flag.

Each helper is one line, and the subclass is free to do its real work
around them. A single set of virtuals (`begin`/`next`/`end`) is both
the public API and the override point. The tripwire is opt-in via
the helpers rather than enforced by the base.

Public boundary operations use `emp::expecting`, so their contracts
stay active in release builds. All of these are rejected:

- a double `begin`;
- `end` without `begin`;
- `run` during an open session;
- `next_n` without an open session;
- a direct out-of-session call to virtual `next()`.

## Lazy setup

`StreamingExtension` runs no setup in its constructor. The ctor only
stores `party / malicious / setup_done = false`. The first `begin()` call
performs the protocol's bootstrap and flips `setup_done = true`. Every
later `begin()` sees `setup_done == true` and skips the bootstrap.

This lets outer protocols configure the instance (e.g.
`set_delta` / `set_sid`) between construction and the
first session. Preconditions on these configuration APIs use
`emp::expecting`, so misuse is rejected in release builds too:

- OT-extension `set_delta` is sender-only, requires a non-null bit
  buffer with bit 0 set, and must run before bootstrap.
- OT-extension and sVOLE `set_sid` must run before bootstrap. Ferret and
  sVOLE also seed their public LPN matrix from the session id.
- Ferret `set_choice_seed` must run before bootstrap, at both ends. The
  receiver passes its choice seed and the sender `nullptr`. Both pass the
  same LPN seed, which then seeds the matrix in place of the session id.
- sVOLE `set_delta` is Δ-holder-only and pre-bootstrap. Reading
  `delta()` is Δ-holder-only. The F2k carrier additionally requires
  Δ's least-significant bit to be one. Fp instead requires a canonical
  nonzero field element, and samples one automatically when not overridden.

## The leftover buffer (`run(data, num)`)

```cpp
void run(Element *data, int64_t num) {
    expecting(!in_session_,
              "StreamingExtension::run: active streaming session");
    expecting(num >= 0, "StreamingExtension::run: negative element count");
    expecting(num <= max_element_count_(),
              "StreamingExtension::run: element byte count overflow");
    expecting(num == 0 || data != nullptr,
              "StreamingExtension::run: null output for nonzero count");
    if (num == 0) return;

    const int64_t chunk = chunk_size();
    validate_chunk_size_(chunk);             // positive; byte count fits
    int64_t produced = drain_leftover(data, num);
    if (produced == num) return;

    begin();
    while (chunk <= num - produced) {        // subtraction avoids overflow
        next(data + produced);
        produced += chunk;
    }
    if (produced < num) {
        // Tail handling: write one more chunk into a per-instance
        // scratch, copy out the prefix the user asked for, save
        // the suffix for the next call.
        if (leftover_.size() < static_cast<size_t>(chunk))
            leftover_.resize(static_cast<size_t>(chunk));
        next(leftover_.data());
        int64_t take = num - produced;
        std::memcpy(data + produced, leftover_.data(),
                    static_cast<size_t>(take) * sizeof(Element));
        leftover_pos_   = take;
        leftover_count_ = chunk - take;
    }
    end();
}
```

Callers can request any `num`, not only a multiple of `chunk_size()`.
When `num` ends inside a chunk, the base class keeps the unused suffix of
that chunk in a per-instance *leftover buffer*. The *next* call to `run()`
first drains that suffix, and then either returns or continues with the
`begin`/`next` loop.

So repeated `run(...)` calls on the same instance with
`num != k·chunk_size()` don't pay a fresh chunk per call.

The boundary checks happen before `run` touches the leftover buffer or
starts protocol work:

- With no session active, a zero count is a true no-op: `data` may be
  null, no leftover is consumed, and `chunk_size` / `begin` / `next` /
  `end` are not called.
- `run` rejects a call made during a caller-owned streaming session, even
  when `num == 0`.
- These are rejected in every build flavor: negative counts; a null
  output for a nonzero count; counts whose `num * sizeof(Element)` cannot
  fit in `int64_t`; and nonpositive or byte-overflowing chunk sizes.

## Incremental draw (`next_n(dst, n)`)

`run()` is convenient, but it opens and closes a session *per call*. Some
callers consume the stream a little at a time: an interactive ZK proof
draws one COT per AND gate, a few per multiplication. With `run()`, such a
caller pays the per-round end-work — `run_refill_`'s refill trees
**plus** the malicious chi-fold check — every `chunk_size()` elements.
That work is then amortized over a single produced tree instead of a whole
round (~hundreds of trees).

`next_n` instead draws from one long-lived session the caller owns. It has
the same structure as `run()`, minus begin/end:

1. Drain any partial tail a previous call left in the leftover buffer.
2. Fill whole chunks *straight into* `dst`, with no intermediate copy.
3. Buffer only a sub-chunk remainder.

So the per-call copy is bounded by one chunk, regardless of `n`:

```cpp
void next_n(Element *dst, int64_t n) {
    expecting(n >= 0,
              "StreamingExtension::next_n: negative element count");
    expecting(n <= max_element_count_(),
              "StreamingExtension::next_n: element byte count overflow");
    expecting(n == 0 || dst != nullptr,
              "StreamingExtension::next_n: null output for nonzero count");
    expecting(in_session_,
              "StreamingExtension::next_n: call begin first");
    expecting(!count_plan_active_ || n <= count_plan_remaining_,
              "StreamingExtension::next_n: exceeds declared element count");
    if (n == 0) return;

    const int64_t chunk = chunk_size();
    validate_chunk_size_(chunk);
    int64_t got = drain_leftover(dst, n);      // 1. prior partial tail (stream order)
    while (chunk <= n - got) {                 // 2. whole chunks: no copy
        next(dst + got);
        got += chunk;
    }
    if (got < n) {                             // 3. sub-chunk remainder via leftover_
        if (leftover_.size() < static_cast<size_t>(chunk))
            leftover_.resize(static_cast<size_t>(chunk));
        int64_t made = chunk;
        if (count_plan_active_) {
            // Counted session: include demand from later next_n() calls.
            // If the whole declared suffix fits in one chunk, the backend
            // may produce a smaller final unit.
            const int64_t planned_tail = count_plan_remaining_ - got;
            if (planned_tail <= chunk) {
                made = next_sized_tail_(leftover_.data(), planned_tail);
                expecting(made >= planned_tail,
                          "StreamingExtension: sized tail under-produced");
                expecting(made <= chunk,
                          "StreamingExtension: sized tail exceeds chunk size");
            } else {
                next(leftover_.data());
            }
        } else {
            next(leftover_.data());
        }
        int64_t take = n - got;
        std::memcpy(dst + got, leftover_.data(),
                    static_cast<size_t>(take) * sizeof(Element));
        leftover_pos_   = take;
        leftover_count_ = made - take;
    }
    if (count_plan_active_) count_plan_remaining_ -= n;
}
```

The `count_plan_*` lines apply only to a session opened with
`begin(n_ots)`. The declared-count rules below explain them.

`next_n` applies the same signed-count, byte-overflow, null-buffer,
and chunk-size checks as `run`. It additionally requires an active
caller-owned session, even when `n == 0`. Once that requirement is met,
a zero count is a no-op and `dst` may be null. Each concrete `next()`
also applies the always-on session expectation when it produces a chunk.

Writing whole chunks directly into `dst` is safe at the offset
`dst + got`, which may not be chunk-aligned. `Element`-pointer arithmetic
preserves each element's alignment, so any element offset lands on a
suitably aligned element:

- `AuthValueFerret` is layout-equivalent to a `block`.
- `AuthValueFp` is `alignas(16)` (its arithmetic does SIMD `block` loads).

`run()` relies on the same direct-`next` contract after its own
`drain_leftover`.

Usage — the caller owns the session (typically begin in its ctor, end
in its dtor):

```cpp
ote.begin();
ote.next_n(&one, 1);            // any count; refills a chunk internally
ote.next_n(batch.data(), k);    // round-end work amortizes over the whole session
ote.end();
```

When the total demand is known, pass it to `begin`:

```cpp
ote.begin(total);
ote.next_n(first.data(), first.size());
ote.check();
ote.next_n(rest.data(), rest.size());
ote.end();
```

The declared count (the *count plan*) follows these rules:

- It is an upper bound over all `next_n()` calls in that caller-owned
  session. Exceeding it is rejected before producing output. Ending early
  is allowed.
- Both peers must declare the same total. A backend's sized final unit
  changes the actual message length, so mismatched declarations
  desynchronize the stream rather than acting as independent local hints.
- Once the entire remaining declaration fits in one chunk, the base offers
  it to a protected sized-tail hook, `next_sized_tail_`.
- The default hook calls one full `next()`. So IKNP and Ferret produce
  whole chunks, as every no-argument `begin()` session does.
- SoftSpoken overrides the hook with its arbitrary-`bs` pipeline and rounds
  only to its native 128-COT unit: a declared suffix of `r` COTs produces
  `128 * ceil(r / 128)`, not a full public chunk.
- The plan counts caller-visible outputs, including values drained from the
  leftover buffer.
- The plan survives both `OTExtension::check()`'s internal restart and
  Ferret's transparent round rollover. `check()` also preserves a rounded
  SoftSpoken suffix already in the buffer.
- Direct `next()` is the explicit whole-chunk API and is not charged
  against this `next_n()` plan.

Notes:
- `next_n` shares the same `leftover_` buffer as `run()`, so the two are
  **mutually exclusive** on one instance. Pick streaming (`next_n` /
  `begin`/`next`/`end`) *or* one-shot (`run` / `rcot`), not both.
  In particular, `run()` rejects a call made while the streaming
  session is open. A `run()` after the session's `end()` first
  drains the tail the session left, which that `end()` certified.
- Within one session use `next()` or `next_n()`, not both. `next()` is
  the subclass's whole-chunk producer and does not see the tail
  `next_n()` buffers. A `next()` after a partial `next_n()` returns the
  following chunk and skips the buffered elements, and an sVOLE's
  auto-rollover then discards them.
- `enter_session_()` resets `leftover_count_ = 0` and any prior count plan, so
  a fresh ordinary `begin()` never serves a stale tail from a previous
  session. Internal certification/rollover helpers save and restore both
  pieces of stream state.
- The name is `next_n`, not an overload of `next`, on purpose. A
  subclass's `next(Element*)` override would otherwise hide a base
  `next(Element*, int64_t)` overload (C++ name hiding), forcing a
  `using` in every subclass. A distinct name avoids that.

## Mid-session certification (`OTExtension::check()`)

Malicious OT-extension outputs are *provisional* until the backend's
consistency check succeeds. So are a malicious sVOLE's, whose check runs
in `end()`. Outputs that a successful check covers are *certified*. A
long-lived incremental consumer of an OT extension can establish a safe
boundary without discarding its chunk tail:

```cpp
ote.begin();
ote.next_n(cots.data(), cots.size());
ote.check();                         // cots (and the buffered chunk suffix) certified
reveal_or_commit(cots);

ote.next_n(more.data(), more.size()); // first drains that certified suffix
ote.check();
reveal_or_commit(more);
ote.end();
```

The contract is:

- `check()` requires an active caller-owned session and leaves it active.
- It completes every backend consistency check covering chunks generated
  since `begin()` or the preceding successful `check()`.
- On the first call it also completes a deferred CSW base-OT extraction
  check, even if no user chunk was requested yet.
- A sub-chunk `next_n()` request generates and folds one whole backend chunk.
  The unused suffix is therefore covered by the same successful check and stays
  buffered. It is served before any post-check chunk is generated.
- Consuming only this already-certified suffix creates no new unchecked work,
  so another `check()` is wire-free. Tracking changes once per generated
  backend chunk, never per returned COT or downstream gate.
- `end()` immediately after `check()` (or after consuming only its certified
  suffix) closes without an empty sacrificial exchange. In that case Ferret
  undoes the buffer swap of the empty continuation, so a later ordinary
  `begin()` advances from the correct round base.
- An ordinary caller-written `end(); begin();` is a fresh session and
  discards an old `next_n()` tail. Tail retention is specific to `check()`.

The default implementation finishes the concrete backend's current logical
session and starts its next logical session internally:

- IKNP keeps its row PRG streams advancing and resets only the malicious
  fold.
- SoftSpoken likewise resets its fold and selects a fresh per-session key.
- Ferret finishes the current refill/check and swaps to the certified
  next-round base.

These are the same virtual `end()`/`begin()` bodies that the ordinary
lifecycle uses, so the security check itself is not duplicated in a generic
wrapper.

`SilentFerret` is the deliberate exception in timing, not in security.
Its `begin()`/`begin(n_ots)` authenticates the whole prepared range before
any output is visible. Its consume paths never mark a chunk provisional, so
the inherited `check()` is an active-session-checked no-op throughout that
prepared range.

## The polymorphic entry on OTExtension

`StreamingExtension` is single-role: each instance, given its
`party`, runs one side of the protocol. `OTExtension`:

- inherits the streaming lifecycle (`begin/next/end/run/chunk_size`);
- adds the mid-session `check()` boundary described above;
- implements `RandomCOT::rcot`, the polymorphic one-shot entry.

Callers that hold a `RandomCOT*` use `rcot` without knowing the instance's
party. Examples are the chosen-correlation auto-wrapper inside
`RandomCOT::send_cot/recv_cot`, and generic-OT consumers in outer
protocols.

```cpp
//   begin/next/end / run / chunk_size  (StreamingExtension contract — inherited)
//   check                              (OTExtension certification boundary)
//   rcot(data, num)                    (RandomCOT abstract; final on OTExtension)
```

`OTExtension::rcot` is a one-line wrapper over the inherited `run()`.
It is the same leftover-buffer service, exposed under the
polymorphic-RandomCOT name. Callers that know the streaming API use
`begin/next/check/end` (or `run` for one-shot) directly. The role is
implicit in `party`, and no party-assertion is needed.

The dispatch tree inside `OTExtension`:

```
  rcot ─► run(data, num)  ─► begin / loop next / end (leftover-buffer drain)

  begin ─┐
  next   ├─► subclass override (no NVI hook layer)
  end    │
         │ Concrete subclasses (IKNP, SoftSpoken, Ferret) override
         │ begin / next / end directly:
         │   - IKNP / SoftSpoken: inline party-test → private
         │     send_{begin,next,end}_ / recv_{begin,next,end}_ helpers.
         │   - Ferret: one unified body per stage (party-dispatch
         │     happens inside the protected per-tree helpers).
```

## Auto-rollover inside next

*Auto-rollover* means calling end+begin transparently when the round's
user-visible budget is full. The base declares `next()` as a pure virtual
and does no rollover. The subclass's `next()` override:

- checks the session with the always-on `expect_in_session_()`. The check
  runs once per produced chunk, not once per OT. Normal chunks contain
  thousands of OTs, so the expected branch is amortized over the batch.
- implements the protocol-specific auto-rollover.

```cpp
// Ferret::next (simplified)
void Ferret::next(block* out) {
    expect_in_session_();
    const int64_t user_budget_trees = param.t - param.refill_trees;
    if (tree_idx_ == user_budget_trees) {
        // end();   exit_session_ flips the tripwire
        // begin(); enter_session_ flips it back
        // and the leftover cursor and count plan are restored.
        restart_session_preserving_leftover_();
    }
    process_one_tree_(reinterpret_cast<AuthValueFerret*>(out));
    mark_chunk_unchecked_();
}
```

```cpp
// Svole::next (simplified)
void Svole::next(AuthValue* out) {
    expect_in_session_();
    const int64_t user_budget_trees = param.t - param.refill_trees;
    if (tree_idx_ == user_budget_trees) { end(); begin(); }
    process_one_tree_(out);
}
```

In both, `end → exit_session_` flips the tripwire false and the
following `begin → enter_session_` flips it back true. The rollover
sequence therefore passes the protected helpers cleanly, and still lands in
a valid session for the caller's `next()` that follows. Ferret runs the
pair through `restart_session_preserving_leftover_()`, the helper behind
`OTExtension::check()`, which keeps a counted `begin(n_ots)` plan alive
across the internal boundary.

IKNP and SoftSpoken don't need rollover. They have no notion of
"refill the next round's seed material from this round's tail",
so each `next()` is just one chunk and `end()` is explicit.

## Fiat-Shamir hooks

`IOChannel` (in emp-tool) carries two optional Fiat-Shamir (FS)
transcripts, one per direction: a running send digest and a running recv
digest, held in a single `fs_` variant.

- They absorb every byte sent / received once `enable_fs(send_first)` is
  called.
- The hash backend is selected at `enable_fs` time, SHA-256 by default.
- Exactly one party passes `send_first=true`; the other passes false.

Streaming extensions use FS in two ways:

1. **Per-protocol chi seeds.** The chi vector is the random challenge of a
   malicious-mode consistency check. Inside a malicious-mode `next` /
   `end`, the gadget snapshots `io->get_digest()` and binds it to
   the object's session id (`fs_challenge` in `ot.h`) to derive
   chi vectors. The digest is computed deterministically from the
   wire bytes both parties have observed, and both parties hold the
   same sid. So both get the same chi vector without an extra round
   of communication.

   The two transcripts agree only if neither party has unread bytes from
   the other at the snapshot. emp-ot's own protocols guarantee that. An
   application that shares the channel must read each of its messages at
   the point matching where the other party sent it, or use a sibling
   channel. Otherwise honest parties derive different chi vectors and the
   check aborts.

2. **Diagnostic per-direction digests.** `io->get_send_digest()`
   and `io->get_recv_digest()` return the running digest (SHA-256 by
   default) of each direction's transcript. The `trace_hash` test uses
   these to verify wire-byte equivalence across refactors. See
   [`wire-trace-hashes.md`](wire-trace-hashes.md).

Subclasses that need FS for chi seeds enable it lazily. For example,
Ferret's `bootstrap_()` does `if (!io->fs_enabled()) io->enable_fs(is_ot_sender());`.
A protocol may also have FS pre-enabled by an outer harness; the
`if (!fs_enabled())` guard makes that a no-op.

## Destruction in-session

```cpp
virtual ~StreamingExtension() {
    expecting(!in_session_,
              "~StreamingExtension: destructed without calling end()");
}
```

A protocol object destructed in the middle of a session is a bug:
the leftover buffer may hold un-consumed bytes, and the peer is waiting
for more. The base catches this with `emp::expecting` in all build
flavors (not just debug).

This is also the tripwire for a `next_n` caller that forgets to
`end()`. `next_n` keeps the session open, so the owner must close it
(e.g. in its destructor) before the extension is destroyed. `end()`
must run while the concrete subclass is still alive, so it can't be
called from `~StreamingExtension` itself (the override would already be
gone).

## What about `setup_done`?

`setup_done` is a public bool on the base. Subclasses set it true
inside their lazy bootstrap. Setters that must run before the bootstrap
(`set_delta`, `set_sid` and Ferret's `set_choice_seed`) enforce
`!setup_done` with always-on `emp::expecting` checks. The base does not
check `setup_done` itself. It is a contract implemented by each
subclass's bootstrap and configuration surface.

## See also

- [`class-organization.md`](class-organization.md) — who inherits
  from whom; where each carrier and gadget lives.
- [`wire-trace-hashes.md`](wire-trace-hashes.md) — using the FS
  digests to verify refactors don't change wire bytes.
