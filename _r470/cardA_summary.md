# S470-R470-A summary (role A / hy4free)

## Target identity
- `ra2bench/gamemd.exe`, length = 4825360 bytes
- SHA-256 = `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- ImageBase = `0x00400000`; `.text` VA `0x00401000` raw `0x1000` size `0x003E0000`; `.rdata` VA `0x007E1000` raw `0x003E1000`

## Strict import proof (0x7E127C)
- KERNEL32.dll import descriptor: OriginalFirstThunkRVA `0x00793150`, FirstThunkRVA `0x003E10D0`, 162 entries
- API slot `0x7E127C` = INT index **107**, pefile-decoded **KERNEL32.dll!HeapFree**, hint `0x019F` (415), ordinal = None
- Bound/name-table note: this image's `OriginalFirstThunk` table is overlapped by code bytes; name/hint are recovered from the bound import name table (`HeapFree` hint/name at `0x00810C64`, bytes `9f 01 "HeapFree" 00`). The writable IAT VA is `ImageBase + FirstThunkRVA + 107*4 = 0x007E127C`, which is the slot itself.
- Identity check `KERNEL32.dll!HeapFree` = **True**; no fabrication.

## Bare-byte scan / controls
- `ff157c127e00` exact full-image hits = **4**; VAs: `0x007C9428`, `0x007CFAAC`, `0x007CFEA9`, `0x007D034F`
- Wrong anchors at each hit (`-1`, `+1`, `+2`): 0 / 0 / 0
- 4-byte and 5-byte prefix counts: 4 / 4
- POSITIVE `ff1578127e00` (HeapAlloc): 5 hits, includes required `0x007C94B3` → **present = True**
- NEGATIVE `ff157c127e01` = 0, `ff157d127e00` = 0, `deadbeef` = 0

## Per-call-site measurements (3 stdcall args, right-to-left)
| Site | arg1 hHeap (last push) | arg2 | arg3 pMem (first push) | null-test before call | EAX after call | nearest prologue |
|---|---|---|---|---|---|---|
| `0x007C9428` | `[0xB78B9C]` | `0` | `esi` | yes | `test eax,eax` @0x7C9452 | none within 0x300 |
| `0x007CFAAC` | `[0xB78B9C]` | `0` | `[eax+0x10]` (object field) | yes | `mov eax,[0xB78B94]` @0x7CFAB2 | back @0x7CF7E8 (dist 0x2C4) |
| `0x007CFEA9` | `[0xB78B9C]` | `edi` | `[esi+0x10]` (object field) | yes | `xor eax,eax` @0x7CFEAF | none within 0x300 |
| `0x007D034F` | `[0xB78B9C]` | `0` | `[eax+0x10]` (object field) | yes | `mov eax,[0xB78B94]` @0x7D0355 | none within 0x300 |

- All four sites use the **same global heap handle** `dword ptr [0xB78B9C]` for hHeap.
- Three of four sites pass an **object field** (`[reg+0x10]`) as pMem; one passes a local `esi`.
- All four have a null test / conditional branch before the call; EAX is read or overwritten immediately after.
- Function-boundary caution: only site `0x007CFAAC` has a discoverable prologue (`55 8b ec`) within the mandated 0x300 window. The other three sites have **no prologue found** within 0x300 (no window expansion performed); their "function entry" values are the aligned decode starts, not proven function entries. Function spans for those three are therefore provisional.

## E8 xrefs (full `.text`, lite mode, 64 KiB chunks, 1,184,653 decoded instruction starts)
- E8 direct `call` instructions = 57,253; FF indirect `call` instructions = 22,565
- E8 xrefs to the (provisional) function entries: all **0** (including `0x007CF7E8`); E8 xrefs to each call site itself: all **0**
- No E8 convergence onto these entries was observed; the earlier 0x40908E→0x7C94BC result was an artifact of the invalid forward-prologue detection and has been removed.

## Verdict
**H2 — dispersed / multi-consumer shape with object-field propagation.** Evidence: four call sites are spread across four distinct code regions (three of which have no prologue within the allowed window), hHeap is a single global `[0xB78B9C]`, but pMem comes from object fields `[reg+0x10]` at three sites and a register at the fourth. This is not a single narrow cleanup routine with a single local handle; it is object-destruction / multi-consumer shape. No direct evidence of double-free, but the shape is inconsistent with H1. No E8 convergence was found.

## Statically undecidable items
- runtime `hHeap` value stored at `[0xB78B9C]`
- runtime `pMem` values (object field contents)
- EAX return value from HeapFree
- downstream consumers / aliasing of freed memory
- data-vs-code false positives in `.text`

## Round / process accounting
- Card self-reported round budget: 80; re-tool authoritative round count is not available to this subagent (lead session to reconcile).
- OVERTIME: no (completed inside card budget).
- Background processes started by this card: **none**; no orphan processes at close (`ps` check returned NONE).
- Files written: `_r470/cardA_summary.md`, `_r470/cardA_evidence.txt`, `_r470/cardA_forensic.py` (plus `_r470/cardA_run.log` as the stdout capture).
