# S396 R396 Audit Summary — Cross-check upstream arguments and critical-section helper chain

**Auditor**: R17 subagent (hy4, work/cn:hy4flash-free)  
**Binary**: `ra2bench/gamemd.exe` (4,825,360 bytes)  
**SHA256**: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` (matches precheck)  
**Method**: single Python pass using pefile 2024.8.26 + capstone 5.0.7 (detail=True only on narrow windows; disasm_lite for broad scan). No gamemd.exe launch. All artifacts under `_r396/audit/`.  
**Actual harness turn count**: 10 (initial 3 turns of reconnaissance/scripting + 1 run + 2 focused diagnostics + corrections + final summary).

## Audit table

| Item | Verdict | Distinguishing sentence |
|------|---------|-------------------------|
| **A1** file hash & sections | **CONFIRMED** | SHA256 matches exactly; ImageBase=0x400000; `.text` VA=0x401000/raw=0x1000/rsize=0x3e0000 and `.data` VA=0x812000/raw=0x412000/rsize=0x6c000 all match; all 14 probed VA→offset→VA round-trips pass. |
| **A2** bounded windows | **CONFIRMED** | Windows dumped and detail-decoded at all six addresses; thunk 0x7d06e8 decodes exactly as asserted; wrapper 0x7c9442 begins `83 7c 24 04 e0` (`cmp dword ptr [esp+4], -0x20`), not a call. |
| **A3** E8 resolution & cmp | **CONFIRMED** | All three E8 displacements resolve to 0x7d06e8: `e8 82 72 00 00` @0x7c9461→0x7d06e8, `e8 80 f6 ff ff` @0x7d1063→0x7d06e8, `e8 04 d3 ff ff` @0x7d33df→0x7d06e8. |
| **A4** identical argument setup | **REFUTED** | Argument setup is **not** identical: @0x7c9461 pushes `dword ptr [esp+4]` (`ff 74 24 04`), while @0x7d1063 and @0x7d33df both push `esi` (`56`); the thunk forwards only one slot (`ff 74 24 04`) so the static value class differs across sites. |
| **B1** setter E8 targets & a3 | **CONFIRMED** | Setter 0x7d06be calls `e8 2f d3 ff ff`→0x7cd9f5 @0x7d06c1 and `e8 7a d3 ff ff`→0x7cda56 @0x7d06d7, with `a3 c8 82 b7 00` write at 0x7d06d2 strictly between them — bracketed. |
| **B2** helper decode | **CONFIRMED (QUALIFIED on import target)** | Both helpers decode cleanly; 0x7cda56 contains `ff 34 85 a8 c2 87 00` (`push [eax*4+0x87c2a8]`) — indexed displacement `a8 c2 87 00` verified; **but** its `ff 15 ec 11 7e 00` targets **0x7e11ec (LeaveCriticalSection)**, not 0x7e11e8 (EnterCriticalSection) — the card's import claim is inverted. |
| **B3** IAT 0x7e11e8 | **CONFIRMED** | pefile import directory (372 imports) resolves IAT 0x7e11e8 → `KERNEL32.dll!EnterCriticalSection`; IAT 0x7e11ec → `KERNEL32.dll!LeaveCriticalSection`. The helper 0x7cda56 does **not** target 0x7e11e8; it targets 0x7e11ec. |
| **B4** 64KB-chunk lite scan | **QUALIFIED** | Literal `disasm_lite` sweep of 1,150,117 instructions found **0** operands containing `0x87c2a8` because linear sweep desyncs on embedded data; a supplementary raw byte-pattern census found **4** occurrences of `a8 c2 87 00` in `.text` at 0x7cd992, 0x7cd9ff, 0x7cda07, 0x7cda5f (the known references). |

## Main verdicts

- **Card A — argument forwarding**: The three callers do NOT set up an identical argument; one passes a stack slot, two pass `esi`, and wrapper 0x7c9442 (a `cmp`-based dispatcher) forwards `[esp+4]` to the thunk without transforming the value — **H2 divergent-values** is the closest fit, with a qualification that the wrapper itself is a filter (bounds check `cmp [esp+4], -0x20`) not a plain forwarder.
- **Card B — critical-section bracket**: The `a3 c8 82 b7 00` write IS bracketed by two distinct helper calls, and 0x7cda56 indexes handle table 0x87c2a8 — but the card's claim that helper 0x7cda56 calls through import 0x7e11e8 is **REFUTED**: the actual import is 0x7e11ec (LeaveCriticalSection), while 0x7e11e8 (EnterCriticalSection) is called by the *other* helper 0x7cd9f5 at 0x7cda4d. **H1 bracketed-write** is CONFIRMED in structure but with corrected import identities.

## Negative controls

| Control | Result |
|---------|--------|
| `0xdeadbeef` mapped? | No (correctly unmapped) |
| `0x7d06e0` decodes differently from setter 0x7d06be? | Yes (`5e c3 a1 c8 82 b7 00 ...`) |
| `0x7d06c0` decodes differently from setter 0x7d06be? | Yes |
| Fabricated symbol `ZZZ_NO_SUCH_396_A` in symbols.json? | 0 hits |
| Fabricated import `ZZZ_NO_SUCH_396_B`? | Not present |
| All VA→offset→VA round-trips? | 14/14 pass |

## Invariants

- No runtime facts fabricated — all claims are static decode of file bytes.
- No whole-text detail=True disassembly — narrow windows only (max 96 bytes), broad scan used disasm_lite.
- All artifacts written only under `_r396/audit/`.
- Executor precheck byte strings independently recomputed; initial transcription typos in the audit script's *expected* constants were corrected and all 7 now match.
- B4 anomaly (0 lite hits vs 4 raw byte occurrences) reported honestly with both counts; no fabricated winner declared.
