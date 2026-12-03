# R295 round9 cross-family audit — cards A (S1070) and B (S1071)

Auditor: deepseek (read-only). Reproduce everything with one command:

```bash
cd /home/t628/projects/ra2-campaign-forge && timeout 280 python3 _r295/round9/audit/audit.py | tee _r295/round9/audit/audit.txt
```

Full transcript: `_r295/round9/audit/audit.txt` (192 lines, CR=0, LF only).
No gamemd.exe launch, no injection, no `md.disasm`, no invariant file written.
Inputs re-hashed this run: PE `73201cc0…7476`, corpus `3677ef4c…55bd6e`, 1,392,706 lines.

| Checkpoint | Verdict | Deciding value |
|---|---|---|
| P1 PE + corpus sha256 + line count | **PASS** | all three match |
| P2 67 direct E8 callers, both anchors | **PASS** | byte-decoded 67 == corpus-set 67; 0x5d76a9, 0x4f1fe1 present |
| P3 four known vt writes, exact bytes | **PASS** | all four byte- and operand-exact |
| P4 vt-writing enclosing functions → 10 | **PASS** | audit 10 == card A 10 (2 functions, 4 sites) |
| P5 family verdict H1 vs H2 | **PASS (H2 confirmed)** | init path band disjoint from VT4 |
| P6 last esi write per 40-insn window | **PASS** | `[esp+0x6c]` vs `[esp+0x24]` |
| P7 three consumer calls, last ret, 0x526d90 | **FAIL** | card B map wrong; 0x526d90 DOES call 0x7b5440 |
| P8 card verdicts supported | **FAIL** | card B's map is contradicted; its control data is right |
| **Overall** | **AUDIT_VERDICT=PARTIAL** | |

## P1 — PASS

`sha256(gamemd.exe)` and `sha256(_r281_lead/insn.tsv)` equal the card values, corpus is
1,392,706 lines, and the parsed instruction count is also 1,392,706.

## P2 — PASS

Decoded independently from raw bytes, never by trusting result files: for every corpus row
whose hex bytes are `e8` + rel32, `tgt = addr + 5 + int32le(bytes[2:10])`. That byte-level
set has exactly 67 members and is identical to the corpus `call`-target set for 0x528c00.
All 67 are `call` (0 jmp), and both anchors 0x5d76a9 / 0x4f1fe1 are in the set.

## P3 — PASS

Read straight off the corpus at the four addresses:

| Address | Bytes | Operands |
|---|---|---|
| 0x5cf94e | `c70754eb7e00` | `dword ptr [edi], 0x7eeb54` |
| 0x5cf967 | `c70634eb7e00` | `dword ptr [esi], 0x7eeb34` |
| 0x5cf987 | `c7450014eb7e00` | `dword ptr [ebp], 0x7eeb14` |
| 0x5cee2f | `c7464454ea7e00` | `dword ptr [esi + 0x44], 0x7eea54` |

All four are byte-exact and operand-exact.

## P4 — PASS

The 67 callers collapse onto 32 distinct enclosing functions by the `fstart`/`fend` rule in
`_r295/lib295.py`. Exactly **10** callers sit in functions whose body contains one of the four
values in the operand field — matches card A's claim of 10. The 10 callers are
`0x5cf9f0 0x5cfa65 0x5cfaf0 0x5cfb63 0x5cfbef 0x5cfcf4 0x5cfd69 0x5cfe50 0x5cffb5 0x76c555`,
in two functions, covering only **4 distinct vt-write sites** (`0x5cf94e`, `0x5cf967`,
`0x5cf987`, `0x76c3c1`) — the 9 callers in 0x5cf8e0 share the same three sites.
Note: card A's `VT_HIT_TOTAL=28` is a per-caller row count, not a site count; 4 is the correct
site number and card A's prose ("the four vt values … in functions 0x5cf8e0 and 0x76c393")
is consistent with it.

## P5 — PASS (H2 confirmed), deciding addresses

None of 0x5c1470, 0x5d5b60, 0x5c5a30 writes any of the four values. Their own vtable writes are:

| Function | Site | Bytes | Write |
|---|---|---|---|
| 0x5c1470 | 0x5c14a5 | `c70670e37e00` | `[esi] = 0x7ee370` |
| 0x5c1470 | 0x5c1530 | `c70650e37e00` | `[esi] = 0x7ee350` |
| 0x5c1470 | 0x5c1540 | `c7077ce27e00` | `[edi] = 0x7ee27c` |
| 0x5d5b60 | 0x5d5be1 | `c70660ed7e00` | `[esi] = 0x7eed60` |
| 0x5c5a30 | 0x5c5a48 | `c70690e37e00` | `[esi] = 0x7ee390` |

Family-A sites: `0x5cf94e`, `0x5cf967`, `0x5cf987`. Family-B site: `0x76c3c1`
(`c7450054ea7e00`, `[ebp] = 0x7eea54`). All four VT4 values live at 0x7eeb54/0x7eeb34/0x7eeb14/0x7eea54;
the init path band is `0x7e1668, 0x7e16b0, 0x7e1af4, 0x7e4e78, 0x7ee27c, 0x7ee350, 0x7ee370, 0x7ee390, 0x7eed60`
— no overlap. Neither 0x5cf8e0 nor 0x76c393 calls 0x5c1470/0x5d5b60/0x5c5a30 directly, nor
within two call levels. **H2 (distinct family) is confirmed.** The verdict is a static
code-pattern statement only; no runtime object identity or C++ class name is asserted.
An independent consistency check also supports it: the sibling constructor 0x5cedd0 writes
`0x7eea94`/`0x7eea74`/`0x7eea54` to `[esi]`/`[edi]`/`[esi+0x44]`, i.e. the 0x7eeaxx band
adjacent to 0x7eea54, which is consistent with 0x7eea54 belonging to the 0x7eeaxx-Family-A
contiguous vtable chain and not to the 0x7eebxx chain that Family A uses.

## P6 — PASS

Raw bytes confirmed: `0x5d76a9 = e85215f5ff`, decoded target `0x528c00`; `0x5d76a1 = 56 push esi`;
`0x4f1fde = 56 push esi`. Scanned backwards from each call, taking the last instruction that
writes `esi` as its destination:

| Call | Last write to esi | Bytes | Operand |
|---|---|---|---|
| 0x5d76a9 | **0x5d7655** | `8b74246c` | `mov esi, dword ptr [esp + 0x6c]` |
| 0x4f1fe1 | **0x4f1fcf** | `8b742424` | `mov esi, dword ptr [esp + 0x24]` |

The two last writes differ (addresses and operands). They are, however, in the same source
*kind* class (both memory displacement) — card B reported exactly this and did not claim a
class difference.

## P7 — FAIL (three separate facts)

Verified and in agreement:

- 0x528c00 spans 0x528c00–0x528dbd and its **last ret is `c21000` at 0x528dbd** (the only ret in the function).
- Exactly **three** calls to 0x7b5440: 0x528c13, 0x528c23, 0x528c35.
- **0x526d90 DOES call 0x7b5440**: `e89be62800` at **0x526da0** (decoded target 0x7b5440), inside
  0x526d90–0x526e6f. The checkpoint's premise and card B's mandated negative control are both
  factually wrong. Card B handled this correctly — it printed `CONTROL … FAIL` and withheld a verdict.

Disagreement — **the consumer map**. Card B's push-count method counted 4 pushes at all three
sites and then assumed 0 argument pushes had occurred, never accounting for `sub esp,0x418` at
0x528c00 nor for the `push edi` at 0x528c12 that lands between the first `mov ecx` and its call.
Exact per-instruction ESP arithmetic from function entry:

| Instruction | ESP delta |
|---|---|
| 0x528c00 `sub esp, 0x418` | -0x418 |
| 0x528c06 `push ebx` | -0x41c |
| 0x528c07 `push ebp` | -0x420 |
| 0x528c0a `push esi` | -0x424 |
| 0x528c0b `mov ecx,[esp+0x430]` → 0x528c13 | -0x424 ⇒ entry ESP + **0xc = arg3** |
| 0x528c12 `push edi` | -0x428 |
| 0x528c18 `mov ecx,[esp+0x430]` → 0x528c23 | -0x428 ⇒ entry ESP + **0x8 = arg2** |
| 0x528c28 `mov ecx,[esp+0x42c]` → 0x528c35 | -0x428 ⇒ entry ESP + **0x4 = arg1** |

Both maps, printed explicitly as the checkpoint demands:

```text
CONSUMER_MAP_AUDIT = 0x528c13:arg3 0x528c23:arg2 0x528c35:arg1
CONSUMER_MAP_CARD_B = 0x528c13:arg2 0x528c23:arg2 0x528c35:arg3   (wrong)
CONSUMER_MAP_ROUND8 = 0x528c13:arg3 0x528c23:arg2 0x528c35:arg1   (correct, matches audit)
```

Card B is wrong at 0x528c13 and 0x528c35. The round-8 frame-simulation map is reproduced
independently and is correct — so card B's question "can the mapping be reproduced by a method
independent of the round8 ESP-depth simulation" is answered **no** with its own method; the
round-8 numbers were not an unverified assumption but the correct result.

## P8 — FAIL

Card A: fully supported. All three deliverables present (`evidence_a.py`, `result_a.txt`,
`SUMMARY_A.md`; 154-line result, CR=0). Its `FAMILY_VERDICT=H2`, the 67-caller count, the 10
vt-writer count, the four byte-exact sites, the two enclosing functions, and the control set all
reproduce. Re-running the script here gives byte-identical key lines. `SUMMARY_A.md` correctly
hedges that no runtime identity or class name is asserted.

Card B: **partially supported**. All six deliverables present, all input hashes and the 67-caller
list correct, its anchor bytes and both last-write operands correct, its three consumer call sites
and `c21000` correct, and its control handling is exemplary — the negative control really does
fail and it refused to issue H1/H2. But:

1. Its consumer map `0x528c13:arg2 / 0x528c35:arg3` is **contradicted** by exact ESP arithmetic;
   the correct map is `arg3 / arg2 / arg1`.
2. Consequently `CONSUMER_MAP=` was emitted **empty**, so the checkpoint's requirement to
   "reproduce the push-count-based consumer mapping" is not met — no mapping was produced at all.
3. The checkpoint premise naming 0x526d90 as free of 0x7b5440 calls is false (0x526da0); not
   card B's error, but the S1071 card text should be corrected before reuse.

Pedagogical note: card B's push-count method is structurally unsound for this function. Push
count alone is insufficient whenever the frame contains a `sub esp,N` or a push between the
last `mov ecx` and the call — both occur here. ESP-delta tracking (or pairing each `mov ecx`
with its nearest following consumer call) is required.

## Scope and hygiene

- No invariant file written: `S1070.md`, `S1071.md`, `insn.tsv`, `gamemd.exe` mtimes unchanged.
- No `kill`/`pkill` used; no background jobs launched.
- Zero orphan processes matching `evidence_a.py|evidence_b.py|audit.py`.
- All parsing streamed from the TSV; no `md.disasm(detail=True)` anywhere.
- Card A deliverables were still being written when the audit started (18:16); all six files
  were present by 18:17 and were audited in their final state.

DONE-AUDIT
AUDIT_VERDICT=PARTIAL
