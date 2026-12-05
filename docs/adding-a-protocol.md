# Adding a protocol

There are three common kinds of addition, most frequent first:

1. **A new sVOLE carrier** (a new field or new arithmetic). sVOLE is
   subfield VOLE. A *carrier* is the struct that holds one output
   element and, as static members, the operations on it. Define an
   `AuthValueXxx` and you're done: the existing `Svole<>`,
   `MultiPointGadget<>` and `Lpn<>` templates pick it up.
2. **A new OT extension** (a new way to produce RCOTs, random correlated
   OTs). Subclass `OTExtension` and override `begin` / `next` / `end`.
3. **A new base OT** (a new chosen-input OT). Subclass `OT` (or
   `RandomCOT`) and implement `send` / `recv`.

Sections 1–3 give the checklist for each. Section 4 covers a rare
fourth case. Section 5 covers the changes every new protocol needs:
a trace-hash entry, new baselines, and tests.

For background:

- [`class-organization.md`](class-organization.md) describes the
  classes.
- [`streaming-api.md`](streaming-api.md) describes the `begin` / `next`
  / `end` interface they extend.

---

## 1. New sVOLE carrier (a new field or wire shape)

This is the most common case. You want one of:

- sVOLE over a different field (say a different Mersenne prime, or a
  different F_2^k);
- a different wire shape (e.g. sending something other than
  `secret_sum:F` per tree).

Either one is a new `AuthValueXxx` type.

### 1a. Decide the storage

A carrier is a struct. It stores its data in one of two shapes:

```cpp
// sVOLE-style (val + mac).
struct AuthValueXxx {
    using F = ...;
    F val;
    F mac;
    ...
};

// RCOT-style (mac only — no per-leaf value).
struct AuthValueXxx {
    using F = ...;
    F mac;
    ...
};
```

Keep `val` first. Everything else follows that order, including
callers that rely on `val` sitting at offset 0.

### 1b. Required members

The full contract is below, in the order the generic code uses it. For
working examples, see `emp-ot/svole/f2k_vole.h` (`AuthValueF2k`) and
`emp-ot/svole/fp_vole.h` (`AuthValueFp`).

```cpp
struct AuthValueXxx {
  using F = ...;                                                // (a)
  /* val, mac storage as above */                               // (b)

  // (c) Field arithmetic
  static F f_zero();
  static F f_add(F, F);
  static F f_sub(F, F);
  static F f_mul(F, F);
  static bool f_canonical(F);   // kHasSecretSum: may a peer's F be used as received
  struct MacSum {               // kHasSecretSum: Σ mac over one tree
    void add(F);
    F value() const;
  };

  // (d) Wire-format traits
  static constexpr bool          kHasSecretSum;
  static constexpr bool          kClearLeafLSB;
  static constexpr ChiFoldFlavor kChiFoldFlavor;  // F2kPacked | FTyped

  // (e) cGGM-leaf-to-element
  static AuthValueXxx auth_from_block(block leaf);

  // (f) Chi-fold helpers
  static void expand_chi(block chi_seed, F* chi_out, int64_t sz);
  static void accumulate_VW(F& VW_slot, const F* chi,
                            const AuthValueXxx* leaves, int64_t sz);

  // (g) LPN ops (for Lpn<AuthValueXxx, 10>): unit matrix entries ...
  static constexpr int kLpnSafeAddsPerReduce;
  static void auth_add_into(AuthValueXxx&, const AuthValueXxx&);
  static void auth_partial_reduce(AuthValueXxx&);
  static void auth_final_reduce  (AuthValueXxx&);
  // ... or, for a {block val; block mac;} carrier over GF(2^128):
  static constexpr bool kLpnCoefficients = true;

  // (h) sVOLE protocol hooks  (only if used with Svole<>)
  static constexpr char kLpnSeedDomain[];
  static constexpr int delta_holder_party();
  static F resolve_delta(Ferret*);
  static void on_set_delta(F, Ferret*);
  struct Bootstrap {
    static void run(Svole<AuthValueXxx>&);
  };
};
```

Terms used in the notes:

- The *gadget* is `MultiPointGadget<>` in `common/mp_gadget.h`.
- *cGGM* is the tree-based puncturable PRF in `common/cggm.h`. Its
  leaves become the carrier's elements.
- α is the one leaf of a tree that the receiver cannot compute itself.
  It *α-fills* that leaf from the other leaves and a correction.
- The *chi-fold* is the malicious-mode check at the end of a round. It
  folds every leaf into one value under random coefficients `chi`.
- *FS* is the Fiat-Shamir transcript of the IO channel.

Notes:

- **(c) field arithmetic.** Define only what the gadget uses for your
  combination of wire-format traits.
  - `AuthValueFerret` defines only `f_zero` / `f_add`. The code that
    calls `f_mul` / `f_sub` is FTyped-only and is never instantiated
    for it (gated by `kChiFoldFlavor`).
  - A `kHasSecretSum` carrier also provides `f_canonical`. The gadget
    aborts on a received `secret_sum` or `x*` that it rejects, so a
    field whose arithmetic assumes a canonical encoding (F_p) never
    sees another one.
  - A `kHasSecretSum` carrier also provides `MacSum`, which the gadget
    uses to add up the macs of one tree.

- **(d) wire-format traits.** Pick all three carefully. They decide
  what the gadget puts on the wire.

  | Trait | `false` semantics | `true` semantics |
  |---|---|---|
  | `kHasSecretSum` | No per-tree `secret_sum` byte; receiver α-fills from cGGM LSB-clear closure (RCOT-style). | Sender ships `secret_sum:F` per tree; receiver α-fills via `triple_yz − secret_sum − Σ_{j≠α} mac`. |
  | `kClearLeafLSB` | cGGM `build_sender` / `eval_receiver` write leaves as-is. | cGGM clears the per-leaf LSB (RCOT choice-bit encoding). |

  | `kChiFoldFlavor` | Round-end check |
  |---|---|
  | `F2kPacked` | Ships `bool[128] x_prime + 2-block hash`. Uses Galois packing on a 128-COT chi-check region. |
  | `FTyped`    | The receiver ships `F x_star`, then an equality test (the sender's 2-block commitment, the receiver's `F va`, the sender's 1-block salt only on a match). Uses field-typed accumulators. |

  The current pairings:
  - Ferret-style: `kHasSecretSum=false`, `kClearLeafLSB=true`, `F2kPacked`.
  - Mpsvole-style: `kHasSecretSum=true`, `kClearLeafLSB=false`, `FTyped`.

  Other combinations *might* work but haven't been validated. Pick
  one of these two pairings unless you're also writing a new `run_end`
  body in `mp_gadget.h`.

- **(e) `auth_from_block`.** Only the gadget's `kHasSecretSum=true`
  branch calls it, on a leaf the gadget has already hashed
  (`hash_leaves` in `mp_gadget.h`). The hash is needed because every
  cGGM level XORs to the inner Ferret's Δ, so the receiver would know
  an unhashed leaf up to that Δ. A carrier with `kHasSecretSum=false`
  can omit `auth_from_block` (`AuthValueFerret` does).

- **(f) chi-fold helpers.** Both are used only in malicious mode.
  - `expand_chi` turns the FS chi seed into `chi[leave_n]`. Every
    existing carrier expands the seed with a PRG. Ferret and F2k fill
    blocks with `PRG(seed).random_block(...)`; Fp fills `uint64_t`s
    and reduces each mod p.
  - `accumulate_VW` computes `VW[idx] = Σ chi[i] · mac(leaves[i])`.
    Ferret uses the Galois inner product `vector_inn_prdt_sum_red`.
    F2k and Fp use a plain loop that reduces once at the end.

- **(g) LPN ops.** A carrier takes one of two forms.
  - *Unit matrix entries.* `kLpnSafeAddsPerReduce` is the number of
    `auth_add_into` calls between `auth_partial_reduce`s. For F_2
    (XOR-only, no carry) set it to `INT_MAX`. For Mersenne F_p (~8-add
    carry budget) it's 5, giving a 5+5 split with d=10.
    `auth_partial_reduce` / `auth_final_reduce` are no-ops on XOR
    fields and real reductions on F_p.
  - *Field coefficients.* A GF(2^128) carrier declares
    `kLpnCoefficients` instead and supplies none of the above. `Lpn`
    then multiplies every entry by its own pseudorandom field element
    (see `common/lpn.h`), and `Svole<>` has the Δ-holder fold its mac
    half only.

- **(h) sVOLE hooks.** Needed only if the carrier is used with
  `Svole<>`. RCOT-only carriers (like `AuthValueFerret`) skip them.
  - `kLpnSeedDomain` is the random-oracle (RO) domain of the public
    LPN-matrix seed, `RO(kLpnSeedDomain, sid)`, e.g.
    `"emp-ot:f2kvole:lpn-seed"`. Give each protocol its own, so
    protocols that share a session id (sid) get independent matrices.
  - `delta_holder_party()` returns `ALICE` or `BOB`: the party that
    holds Δ in the outer protocol. The convention is BOB for F_2k and
    ALICE for F_p. The choice also decides the inner Ferret's role.
  - `resolve_delta(Ferret*)` gives the holder's default Δ, used if the
    user doesn't call `Svole::set_delta`. F_2k takes the block Δ that
    Ferret sampled. F_p samples a canonical nonzero field element.
  - `on_set_delta(F, Ferret*)` passes Δ on to the inner Ferret if the
    two need to share it.
    - F_2k splits the F-typed Δ into bits and forwards them to
      `Ferret::set_delta` (requires `LSB(Δ) = 1`).
    - F_p checks that Δ is canonical and nonzero but does not pass it
      on. Fp's Δ is independent of Ferret's and has no LSB constraint.
  - `Bootstrap::run(svole)` is the setup body, run lazily. It owns the
    seed sVOLE pairs of the first round. The two existing flavors are
    in `f2k_vole.h` (Galois packing with optional nested Svole) and
    `fp_vole.h` (COPE + Base_svole + pre-stage MPFSS+LPN).

### 1c. Wire it up

```cpp
// emp-ot/svole/myfield_vole.h
#include "emp-ot/common/mp_gadget.h"   // for ChiFoldFlavor
#include "emp-ot/svole/svole.h"

namespace emp {

struct AuthValueMyField {
  /* ... all of (a)–(h) above ... */
};

// Optional: domain-named alias matching the existing F2kVOLE/FpVOLE pattern.
template <typename AuthValue = AuthValueMyField>
using MyFieldVOLE = Svole<AuthValue>;

} // namespace emp
```

That's it for the type. Add `#include "emp-ot/svole/myfield_vole.h"`
wherever consumers need it (the test, the `emp-ot.h` umbrella).

### 1d. Why this works without touching the gadget / Lpn / Svole

`Svole<AuthValue>`, `MultiPointGadget<AuthValue>` and
`Lpn<AuthValue, d>` see the carrier only through its compile-time
trait constants and static methods. If your carrier satisfies the
contract above, the templates instantiate cleanly. `if constexpr`
branches inside `mp_gadget.h` pick the wire shape from your trait
values.

---

## 2. New OT extension (RCOT-style)

A new RCOT construction (a new IKNP-flavor extension, say) is a class
with the `RandomCOT` API that uses base OTs to produce many RCOTs. To
add one, subclass `OTExtension`.

### 2a. Decide your dispatch shape

Subclasses override `begin / next / end` directly; there is no
separate hook layer. You choose how to structure the overrides:

- **Inline party-dispatch.** `begin/next/end` start with
  `if (is_ot_sender())` and delegate to private non-virtual helpers
  (`send_begin_/send_next_/send_end_` and the receiver's three). Choose
  this when the sender and receiver bodies are different protocols
  (e.g. IKNP, SoftSpoken).

- **Unified body.** `begin/next/end` contain one body each, and private
  per-stage helpers branch on the party. Choose this when the sender
  and receiver bodies have the same shape up to a party test (e.g.
  Ferret).

In both shapes the overrides must:
1. Call `enter_session_()` at the top of `begin()`.
2. Call `expect_in_session_()` at the top of `next()` and `end()`.
3. Call `mark_chunk_unchecked_()` after `next()` successfully produces its
   whole backend chunk. This is one update per chunk, not per RCOT.
4. Call `mark_chunks_checked_()` only after `end()` has successfully completed
   its extension and deferred base-OT checks.
5. Call `exit_session_()` at the bottom of `end()`.

These are protected helpers:

- The three session helpers come from `StreamingExtension`. They enforce
  the session rules, such as no `next()` outside a session.
- The two mark helpers come from `OTExtension`. Its public `check()`
  uses them to avoid regenerating or rechecking a `next_n()` tail that
  is already certified.

Missing the `next()` mark is a security bug: `check()` would treat new
outputs as already certified.

### 2b. Boilerplate

```cpp
// emp-ot/ot_extension/myiknp.h
#include "emp-ot/ot_extension/ot_extension.h"
#include "emp-ot/base_ot/csw.h"   // your chosen base OT

namespace emp {

using MyIKNPBaseOT = CSW;   // pick a malicious-secure base OT

class MyIKNP : public OTExtension {
public:
    explicit MyIKNP(int party, IOChannel* io, bool malicious = true,
                    std::unique_ptr<OT> base_ot = nullptr)
        : OTExtension(party, io, malicious,
                      base_ot ? std::move(base_ot)
                              : std::unique_ptr<OT>(new MyIKNPBaseOT(io))) {}

    int64_t chunk_size() const override { return /* per-next() batch */; }

    using OTExtension::begin;  // retain the inherited counted overload
    void begin() override {
        enter_session_();
        if (is_ot_sender()) send_begin_();
        else                recv_begin_();
    }
    void next(block* out) override {
        expect_in_session_();
        if (is_ot_sender()) send_next_(out);
        else                recv_next_(out);
        mark_chunk_unchecked_();
    }
    void end() override {
        expect_in_session_();
        // Optional for a backend whose empty begin-state needs no teardown:
        // if (can_close_checked_continuation_()) {
        //     mark_checked_continuation_closed_();
        //     exit_session_();
        //     return;
        // }
        if (is_ot_sender()) send_end_();
        else                recv_end_();
        mark_chunks_checked_();
        exit_session_();
    }

private:
    void send_begin_();
    void send_next_(block* out);
    void send_end_();
    void recv_begin_();
    void recv_next_(block* out);
    void recv_end_();
};

} // namespace emp
```

**`check()`.** `OTExtension::check()` has a correct default. It calls
these virtual `end()` / `begin()` bodies and keeps `StreamingExtension`'s
buffered cursor across them.

**The idle-close branch.** The commented-out branch in `end()` above is
optional. A backend may use it to skip an empty final consistency
exchange right after `check()`. If `begin()` changes persistent round
state, the branch must first undo that empty `begin()`, and nothing
else. Ferret, for example, restores its carry-buffer swap, so a later
ordinary `begin()` sees the same certified next-round base. Do not use
the shortcut unless that invariant is explicit.

**Backends that check in `begin()`.** A backend that authenticates its
material before returning from `begin()` (the SilentFerret shape)
deliberately does **not** call `mark_chunk_unchecked_()` from the paths
that hand out that material without touching the wire. Its inherited
`check()` is therefore a no-op for that already-certified prepared
range.

### 2c. Lazy bootstrap

The protocol first runs in `send_begin_` (or in the unified `begin`
body, for Ferret-shape protocols). Run the bootstrap there on the first
call, and set `setup_done` to true:

```cpp
void MyIKNP::send_begin_() {
    if (!setup_done) {
        // fix the session id first: unless set_sid() ran, this takes the
        // channel's next session id and forwards a child to base_ot
        fix_sid_();
        // run the bootstrap: base_ot->send/recv, seed PRGs, etc.
        // (use `delta_bool[]` for the Δ side and `prg` for the
        // receiver's randomness — both are inherited from OTExtension)
        if (malicious && !io->fs_enabled())
            io->enable_fs(/*send_first=*/is_ot_sender());
        setup_done = true;
    }
    // per-session reset
    if (malicious) /* reset chi-fold accumulators */;
}
```

The `io->fs_enabled()` guard makes this safe when an outer protocol has
already enabled FS (the channel's Fiat-Shamir transcript). The sender
and receiver branches must reach `enable_fs` with a `send_first` value
that agrees across the two parties. The standard choice is
`is_ot_sender()`.

### 2d. Use cGGM / Lpn / MultiPointGadget if you can

Most new RCOT constructions have two steps: build a puncturable PRF,
then amplify with LPN. The shared building blocks are:

- `namespace emp::cggm` (`common/cggm.h`) — Half-Tree cGGM (puncturable
  PRF over `block`). Builders write to `block*` directly.
- `MultiPointGadget<AuthValueXxx>` (`common/mp_gadget.h`) — wraps cGGM
  + per-tree wire correction + malicious-mode chi-fold. Templated on
  the carrier.
- `Lpn<AuthValueXxx, d>` (`common/lpn.h`) — d-sparse LPN amplifier.

A new RCOT with this multi-point-then-LPN shape has the same structure
as Ferret. See `emp-ot/ot_extension/ferret/ferret.cpp` for the
begin/next/end pattern with five protected helpers.

---

## 3. New base OT (chosen-input)

A base OT subclasses `OT` (or `RandomCOT`, if you want native RCOT
output). The existing ones (`CO`, `CSW`, `PVW`, and the `BMM`,
`BMMFrodo` and `AESOPOT` families) all subclass `OT` and provide:

```cpp
class MyBaseOT : public OT {
public:
    explicit MyBaseOT(IOChannel* io, /* whatever else you need */);

    void send(const block* data0, const block* data1, int64_t length) override;
    void recv(block* data, const bool* b, int64_t length) override;

    bool is_malicious_secure() const override { return true; }  // or false
};
```

That's the whole API.

If your protocol is RCOT-native (it produces correlated outputs without
a chosen-input phase), inherit from `RandomCOT` instead and override
`rcot(block*, int64_t)`. This is the one RCOT entry point on
`RandomCOT`; both roles call it, and the object knows its own role. The
`send_cot` / `recv_cot` and `send_rot` / `recv_rot` helpers then come
from the base classes.

If you want an OT extension to default to your base OT, set the alias
next to the extension:

```cpp
// emp-ot/ot_extension/myiknp.h
using MyIKNPBaseOT = MyBaseOT;
```

The extension's constructor falls back to `MyIKNPBaseOT` when the
caller passes `base_ot = nullptr`.

---

## 4. (Rare) Adding a new chi-fold flavor

The two existing flavors (`F2kPacked`, `FTyped`) are the values of the
`ChiFoldFlavor` enum in `common/mp_gadget.h`. To add a third:

- Extend the enum.
- Add a third `run_end_<flavor>` method on both
  `MultiPointGadgetSender` and `MultiPointGadgetReceiver`, gated by
  the new flavor's `static_assert`.
- Add the wire/algebra details for the new check.
- Pick which existing carriers (if any) should opt in.

This is invasive: a new flavor is a new consistency-check protocol for
the end of a round. Add one only if the two existing flavors can't
express what you're implementing. If you do, also regenerate the
trace-hash baselines (see
[`wire-trace-hashes.md`](wire-trace-hashes.md)); the new flavor's hash
will differ.

---

## 5. Cross-cutting changes any new protocol needs

Do these once the type is defined and tests pass locally.

A *trace hash* is a digest of the bytes a protocol puts on the wire.
The checked-in digests are the *baseline*: a change to a protocol's
bytes changes its row.

### 5a. Register a trace-hash entry

Open `test/trace_hash.cpp` and add a `measure(...)` call alongside
the existing ones:

```cpp
measure(party, anchor.get(), "MyIKNP " + mode, rcot_sf, [&](NetIO* io){
    run_rcot(io, party, rcot_len,
        [&](IOChannel* x, bool m) {
            return std::unique_ptr<MyIKNP>(new MyIKNP(party, x, m));
        }, mali);
});
```

For sVOLE carriers:

```cpp
measure(party, anchor.get(), "MyFieldVOLE " + mode, myfield_sf, [&](NetIO* io){
    run_svole<MyFieldVOLE<>>(io, party, svole_len, mali,
        [](auto& sv){ sv.set_delta(/* deterministic non-zero */); });
});
```

`measure` enables FS on the channel before the protocol runs. Pick its
`send_first` argument to match the value the protocol passes to its own
`enable_fs` (RCOT: `is_ot_sender()`; sVOLE: `is_delta_holder()`), so the
early enable changes nothing.

### 5b. Update the baselines

1. Verify with `./run ./build-det/trace_hash` in a deterministic-mode
   tree ([wire-trace-hashes.md](wire-trace-hashes.md)).
2. Regenerate `test/trace_hash.baseline`. The `trace_hash_baseline` CI
   gate diffs against it.
3. Paste the new line into the table under `## Wire-trace hashes` in
   [`README.md`](../README.md).

Future refactors are compared against these baselines.

### 5c. Write a correctness test

- **OT extension.** Follow `test/test_iknp.cpp` or
  `test/test_ferret.cpp`: run the sender and the receiver, then verify
  the COT correlation (`K = m ⊕ b·Δ`) with `verify_rcot` from
  `test/test.h`.
- **sVOLE carrier.** Follow `test/test_f2k_vole.cpp` or
  `test/test_fp_vole.cpp`: run the streaming path and the one-shot
  path, then run the authenticated-triple check (`K = mac + Δ·val`).
  Each of those files has its own `check_triple` helper.

### 5d. Register the test in CMake

```cmake
# test/CMakeLists.txt
add_test_case_with_run(test_my_protocol)
```

`add_test_case_with_run` builds the binary and registers it with
`ctest` as a two-party run through the `run` script.

### 5e. Optional: add to `emp-ot.h` umbrella

If consumers should get your header through the umbrella
`#include "emp-ot/emp-ot.h"`, add the include line there.

---

## Quick reference: what files to touch

| Adding... | Header(s) | Test additions | Baseline |
|---|---|---|---|
| sVOLE carrier | `emp-ot/svole/<myfield>_vole.h` (new) | `test/test_<myfield>_vole.cpp` + CMakeLists entry; one line in `trace_hash.cpp` | `trace_hash.baseline` + README table |
| OT extension | `emp-ot/ot_extension/<myiknp>.{h,cpp}` (new) + CMake source list | maybe `test/test_<myiknp>.cpp`; one line in `trace_hash.cpp` | `trace_hash.baseline` + README table |
| Base OT | `emp-ot/base_ot/<mybase>.h` (new) | a `bench/bench_base_ot.cpp` row; one line in `trace_hash.cpp` | `trace_hash.baseline` + README table |
| Chi-fold flavor | `emp-ot/common/mp_gadget.h` (extend) + all carriers that opt in | trace_hash will catch it | `trace_hash.baseline` + README table (all affected protocols' rows change) |

## See also

- [`class-organization.md`](class-organization.md) — the class layout
  the templates rest on.
- [`streaming-api.md`](streaming-api.md) — the begin/next/end
  lifecycle your subclass plugs into.
- [`wire-trace-hashes.md`](wire-trace-hashes.md) — how the baseline
  is used to catch wire-format regressions.
