# R374 Card B — SUMMARY

## Verdict: H2 (mixed entries / heterogeneous callback list)

These 280 unique registered values are **not** a coherent table of callable function entries
reached by direct E8 calls: **0/280 have any confirmed E8/E9 xref** to their exact VA.
They are also not a vtable/RTTI array: **0 vtable groups** show four consecutive `.text` dword slots
or type-descriptor-like adjacent fields. Instead the set is dominated by one-instruction `mov` stubs
(220), a large block of bare `ret` / padding-adjacent addresses (52 `ret` first bytes;
175 entries lie within 32 bytes after an alignment/nop or ret boundary), and only
276/280 entries decode at an exact resynchronized instruction start (4 land mid-instruction:
`0x48db70`, `0x6291d0`, `0x62d760`, `0x648340`). This is a heterogeneous callback/entry list, not a
function table or object-model vtable.

## Strongest exact byte evidence

- File `ra2bench/gamemd.exe`, sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`, size 4825360, image base `0x400000`.
- Positive control `0x40ad80` at file offset `0xad80` = `b9a8e88700e9a6530100` PASS (an exact `mov ecx,0x87e8a8; jmp` sequence, i.e. a registered thunk target, not a standard prologue).
- Positive control `0x77b8c0` at file offset `0x37b8c0` first 16 bytes = `ff25d0157e0090909090909090909090` PASS (`jmp dword ptr [0x7e15d0]` + nop padding).
- Positive control helper body `0x7c978a` at file offset `0x3c978a` = `ff742404e879ffffff` PASS.
- Registered entry `0x7c978a` present in R373's push set: **NO** (R373 targets `0x7c978a` but pushes the 280 values, none equals `0x7c978a`).
- Independent raw scan finds 336 E8 calls to `0x7c978a` (the helper), and 0 E8 calls to any of the 280 pushed entry VAs — they are *data operands* of `push`, not call targets.
- Negative controls: `0x40ad81` bytes `a8e88700` (mid-instruction), `0x7c970d` bytes `e8af2700`, `0xdeadbeef` unmapped, fake symbol `R374_FAKE_ENTRY_SYMBOL` 0 hits — all zero exact operands. One-past-section-end `0x7e038d` rejected.
- Boundary evidence: 175 entries within 32 bytes after an alignment/nop/ret boundary, 89 linear-interior after a preceding boundary, 16 with no boundary found within 64 KB; nearest preceding `ret` detected for 264/280 entries.
- Vtable check: 34 proximity groups (≤1024 B), but **0** contain 4 consecutive `.text` dword slots and none show type-descriptor-like adjacent fields. `symbols.json`: 0 scalar hits, 0 vfunc memberships among the 280 entries.

## Missing evidence for H3

To upgrade to H3 we would need dword arrays at the group bases whose first four slots are consecutive
`.text` VAs plus adjacent negative-offset fields resembling RTTI type descriptors / COL / vftable.
Observed dword sequences are code bytes (e.g. `0x87e8a8b9`, `0x53a6e900`, `0x90909090`) and the
`symbols.json` vfunc membership is 0 for all entries. No such structure exists in the evidence.

## Invariants

All 9 invariants PASS (unique/push-site sum, first-class sum, xref partition, boundary partition,
vtable group count, positives, negatives, rejected mapping, symbol counts).

## Method notes

- Only static t628 evidence; no gamemd.exe launch, no dynamic inference.
- VA→file offset uses the exact R373 mapping `value - 0x400000` (validated by three positive controls).
  A naive PE VA→raw mapping would map `0x77b8c0` to `0x77b8c0` instead of the correct `0x37b8c0`;
  this card follows the byte-verified R373 convention.
- Byte-resynchronized start check: **276/280 (98.6%)** entry VAs coincide with an exact instruction start in the global 64 KB chunk/64 B overlap disasm set; only 4 are mid-instruction (`0x48db70`, `0x6291d0`, `0x62d760`, `0x648340`; e.g. `0x48db70` bytes `c3909090...`, `0x648340` bytes `c3909090...` preceded by starts at `0x64833b`/`0x648341`). All 10 invariants now PASS.
- `disasm_lite` in 64 KB chunks with 64-byte overlap and address dedup (1,156,506 instruction starts) for xrefs;
  `detail=True` only on 32-byte windows at each entry; backward scan capped at 64 KB.

## Harness turn count

Actual harness turns consumed by this card: **11** (1 initial probe, 2 structure probes, 1 control probe,
1 PE/control probe, 2 script writes/edits, 3 runs+diagnostics, 1 final summary write).
