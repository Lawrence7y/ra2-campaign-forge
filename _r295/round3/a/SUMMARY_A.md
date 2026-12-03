# Card A — R295 round3 (static, t628)

## Hypotheses
- **H1**: The object used at `0x7ac571` (`call dword ptr [esi]`) is the same object initialized by the sole immediate store `mov dword ptr [esi], 0x7ee350` at `0x5c1530` (one store, one propagating chain).
- **H2**: The object at `0x7ac571` comes from a distinct store or another origin (no sole-store/shared direct-caller path).

## Verdict: **H2**

## Evidence (exact numbers, from `cardA.txt`)
- PE sha256 `73201cc0...67476` = expected; corpus sha256 `3677ef4c...555bd6e` = expected; line count `1392706` = expected; 0 malformed lines.
- All corpus lines with `mov*` and operand literal `0x7ee350`: **1**; class counts: `immediate_store_to_memory: 1`, all others 0. The sole store is `L=630477 VA=0x5c1530 c70650e37e00 mov dword ptr [esi], 0x7ee350`.
- Function boundary of the store (nearest preceding exact `c3/5bc3/5fc3/c9c3`): `L=630403 VA=0x5c1465 c3`, so function start `L=630404 VA=0x5c1466` (the card's `0x5c1470` is 10 bytes into it). Nearest preceding int3 padding: `L=538210 VA=0x57ccd9 cc`.
- 80-line window before the call: nearest `esi` write is `L=1313942 VA=0x7ac563 8bb780000000 mov esi, dword ptr [edi + 0x80]` — the object pointer is reloaded from field `+0x80` of `edi`, not carried from the initializer's `esi`. Literal `0x7ee350` occurrences in window: **0**. Direct E8 calls to initializer entries in window: **0**.
- Caller function boundary: `L=1313886 VA=0x7ac4f0 c3` → function start `L=1313887 VA=0x7ac4f1`.
- Direct E8/E9 edges decoded: **71538** records, **8536** distinct targets. Into `0x5c1470`: **1** caller (`0x5d82e1`, `e88a91feff`, `L=666546`). Into `0x7ac4f1`: **0**. Common direct callers: **0**.
- Controls: POS-C1 PASS, POS-C2 PASS, NEG-C1 (VA `0x12345678`: 0 corpus lines, 0 aligned PE dwords) PASS, NEG-C2 (vtable `0x7ee354`: 0 immediate stores) PASS; SHA/line-count all PASS. Script exit `0`, no orphan processes.

## Interpretation
Only one immediate store of `0x7ee350` exists, but there is no static direct-call path shared by the initializer and the `0x7ac571` caller; the call site's `esi` is freshly loaded from `[edi+0x80]` inside the caller's own function, with no `0x7ee350` literal in its 80-line backward window. Under the card's discriminating observation, H1 is not supported; the pointer must reach the call through a distinct store/propagation path (H2).

Script ends with `DONE-A H2`.
