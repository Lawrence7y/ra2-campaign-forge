# R299-AUD · cross-family read-only audit (deepseek, provider=magpie-anthropic)

- Card: `lead/next_re_20261117_r14/_cards/R299-AUD.md`
- Role: auditor, family=deepseek, model=work/cn:deepseek-v4.1-flash
- Scope: **read-only**. Writes confined to `_r299/audit/`. No `R14_COMMON`/`LEAD_LOCK`/`LEDGER`/`STATUS_BOARD`/`BOARD_ARCHIVE` edits. No `gamemd.exe` execution, no subagents, no Capstone `detail=True`.
- Method: one self-contained script, static bytes only, two streaming passes over the 1.39 M-row TSV. No executor artifact was read.

## Reproduction (minimum command)

```
python3 _r299/audit/AUDIT_RECODE.py all      # ~12 s, prints all V1..V8 evidence + SUMMARY
python3 _r299/audit/AUDIT_RECODE.py V3       # single item
```

- Script sha256: `071a0a200e91324b80be52bf510db5fb7890e018b25894faf5e33fe8d9fd8758`
- Full captured output: `_r299/audit/_run_all.log`
- Inputs: `ra2bench/gamemd.exe`, `_r281_lead/insn.tsv`, `out/reverse/symbols.json`
- TSV convention: VA-based (image base included), 4 columns `addr \t hex \t mnemonic \t operand`.

## AUDIT_FINAL: **PARTIAL**

V1, V4, V5, V6, V7, V8 hold as stated. V2 holds on addresses but fails on one stored value. V3 is refuted on its instruction count.

| Item | Verdict | One-line reason |
|---|---|---|
| V1 | **PASS** | all 3 sha256 and the 1 392 706 line count match; 0 malformed rows |
| V2 | **PARTIAL** | 10/11 sub-claims PASS; `[0xb78b8c]` receives **eax (=0)**, not literal 1 |
| V3 | **REFUTED** | byte string is exact but the body is **14 instructions / 43 bytes**, not 11 |
| V4 | **PASS** | every cited field and the shr-4-minus-1 idiom located at exact addresses |
| V5 | **PASS** | all 8 histogram bins, 2832 total, 136 distinct immediates, `0xabed14`×2 |
| V6 | **PASS** | 0 strict-window pushes of `0x7c8d20`; 527 direct E8 callers; both fakes 0 |
| V7 | **PASS** | 5 positive and 2 negative controls all behave as claimed |
| V8 | **UNMAPPED** | no top-12 immediate is a vtable VA; all `c7 /0` stores are size scalars |

---

## V1 — input identity — **PASS**

| Artifact | Recomputed sha256 | Claim | Result |
|---|---|---|---|
| `ra2bench/gamemd.exe` | `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` | same | MATCH |
| `_r281_lead/insn.tsv` | `3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e` | same | MATCH |
| `out/reverse/symbols.json` | `4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688` | same | MATCH |

- Physical lines **1 392 706** = parsed 4-column rows **1 392 706**, malformed **0**.
- Address span `0x401000 .. 0x7e038c`; 94 776 `call` rows total.
- Cross-check: `.text` sha256 over `SizeOfRawData` = `c0368a17…14eb738`, equal to `symbols.json:text_sha256`. (Convention verified: `VirtualSize` gives a different, non-matching digest — the atlas uses raw size.)

Distinct TSV elsewhere in the tree exists (`_r281/insn2.tsv`, 1 394 186 lines, different sha) — correctly **not** the card's input. Correctly excluded.

## V2 — heap-globals init bodies — **PARTIAL** (addresses right, one value wrong)

`0x7cf77f` body, decoded (headers `.text`), with the success path:

```
0x7cf77f  6840010000         push  0x140
0x7cf784  6a00               push  0
0x7cf786  ff359c8bb700       push  dword ptr [0xb78b9c]
0x7cf78c  ff1578127e00       call  dword ptr [0x7e1278]
0x7cf792  85c0               test  eax, eax
0x7cf794  a3988bb700         mov   dword ptr [0xb78b98], eax
0x7cf799  7501               jne   0x7cf79c
0x7cf79b  c3                 ret
0x7cf79c  8325908bb70000     and   dword ptr [0xb78b90], 0
0x7cf7a3  8325948bb70000     and   dword ptr [0xb78b94], 0
0x7cf7aa  6a01               push  1
0x7cf7ac  a38c8bb700         mov   dword ptr [0xb78b8c], eax
0x7cf7b1  c705848bb70010000000 mov dword ptr [0xb78b84], 0x10
0x7cf7bb  58                 pop   eax
0x7cf7bc  c3                 ret
```

`0x7cf6b1` body:

```
0x7cf6b1  33c0               xor   eax, eax
0x7cf6b3  6a00               push  0
0x7cf6b5  39442408           cmp   dword ptr [esp + 8], eax
0x7cf6b9  6800100000         push  0x1000
0x7cf6be  0f94c0             sete  al
0x7cf6c1  50                 push  eax
0x7cf6c2  ff1598127e00       call  dword ptr [0x7e1298]
0x7cf6c8  85c0               test  eax, eax
0x7cf6ca  a39c8bb700         mov   dword ptr [0xb78b9c], eax
```

| # | Sub-claim | Evidence | Result |
|---|---|---|---|
| 1 | `0x7cf77f` begins `push 0x140` | bytes `6840010000` | PASS |
| 2 | calls IAT `[0x7e1278]` | `ff1578127e00` @ `0x7cf78c` | PASS |
| 3 | writes eax to `0xb78b98` | `a3988bb700` @ `0x7cf794` | PASS |
| 4 | zeroes `0xb78b90` | `and dword ptr [0xb78b90], 0` @ `0x7cf79c` | PASS |
| 5 | zeroes `0xb78b94` | `and dword ptr [0xb78b94], 0` @ `0x7cf7a3` | PASS |
| 6 | writes **1** to `0xb78b8c` | `mov dword ptr [0xb78b8c], eax` @ `0x7cf7ac` | **FAIL** |
| 7 | writes `0x10` to `0xb78b84` | `c705848bb70010000000` @ `0x7cf7b1` | PASS |
| 8 | `0x7cf6b1` calls IAT `[0x7e1298]` | `ff1598127e00` @ `0x7cf6c2` | PASS |
| 9 | heap handle to `0xb78b9c` | `a39c8bb700` @ `0x7cf6ca` | PASS |

**Corrected sub-claim 6.** The store at `0x7cf7ac` moves **eax**, not an immediate. On the only path reaching it, `test eax,eax` (`0x7cf792`) → `jne 0x7cf79c` falls through only when `eax == 0`, so `[0xb78b8c]` receives **0**, not 1. The literal `1` at `0x7cf7aa` is the function's **return value** — `push 1` … `pop eax` … `ret`. Accurate wording: *"on success it zeroes `0xb78b90`/`0xb78b94` and `0xb78b8c`, writes `0x10` to `0xb78b84`, then returns 1."*

Scoping note (no verdict impact): `[0x7e1278]` and `[0x7e1298]` are inside the IAT directory (`0x7e1000+0x608`) but are **not** among the 372 named static imports; their thunks resolve to in-image VAs `0x410c70`/`0x410ce2`. They are late-bound slots. The card's wording "IAT" is structurally correct; no import name can be asserted.

Entry-point context (supports function boundaries, refutes nothing): each of `0x7cf6b1`, `0x7cf77f`, `0x7cf7bd`, `0x7cf7e8` is immediately preceded by a `ret`. `0x7cf77f` has exactly one caller (`0x7cf6d1`); `0x7cf6b1` has exactly one (`0x7cd868`).

## V3 — function `0x7cf7bd` — **REFUTED** (instruction count only)

The card's quoted byte string is **exactly correct** — 43 bytes, PE-identical, re-verified against file bytes at `0x7cf7bd`:

```
a1948bb700 8d0c80 a1988bb700 8d0c88 3bc1 7314 8b542404 2b500c
81fa00001000 7207 83c014 ebe8 33c0 c3
```

But it is **not 11 instructions**. It is **14**:

| # | Address | Bytes | Instruction |
|---|---|---|---|
| 1 | `0x7cf7bd` | `a1948bb700` | `mov eax, dword ptr [0xb78b94]` |
| 2 | `0x7cf7c2` | `8d0c80` | `lea ecx, [eax + eax*4]` |
| 3 | `0x7cf7c5` | `a1988bb700` | `mov eax, dword ptr [0xb78b98]` |
| 4 | `0x7cf7ca` | `8d0c88` | `lea ecx, [eax + ecx*4]` |
| 5 | `0x7cf7cd` | `3bc1` | `cmp eax, ecx` |
| 6 | `0x7cf7cf` | `7314` | `jae 0x7cf7e5` |
| 7 | `0x7cf7d1` | `8b542404` | `mov edx, dword ptr [esp + 4]` |
| 8 | `0x7cf7d5` | `2b500c` | `sub edx, dword ptr [eax + 0xc]` |
| 9 | `0x7cf7d8` | `81fa00001000` | `cmp edx, 0x100000` |
| 10 | `0x7cf7de` | `7207` | `jb 0x7cf7e7` |
| 11 | `0x7cf7e0` | `83c014` | `add eax, 0x14` |
| 12 | `0x7cf7e3` | `ebe8` | `jmp 0x7cf7cd` |
| 13 | `0x7cf7e5` | `33c0` | `xor eax, eax` |
| 14 | `0x7cf7e7` | `c3` | `ret` |

**Corrected number: 14 instructions, 43 bytes.** The card under-counted by 3.

The *semantics* the card asserts are all confirmed once counted correctly:
- base + count·4·5 — `lea ecx,[eax+eax*4]` then `lea ecx,[eax+ecx*4]` (`0x7cf7c2`, `0x7cf7ca`).
- 0x14-byte records — `add eax, 0x14` (`0x7cf7e0`).
- pointer field at `+0xc` — `sub edx, dword ptr [eax+0xc]` (`0x7cf7d5`).
- upper bound `0x100000` — `cmp edx, 0x100000` (`0x7cf7d8`).

Three direct callers of `0x7cf7bd`: `0x7c93f9`, `0x7d0f88`, `0x7d108a`.

## V4 — function `0x7cf7e8` — **PASS**

Entry `55` = `push ebp`; body `0x7cf7e8..0x7cf888` (first `ret` not reached in dump range).

| Clause | Instruction | Address | Result |
|---|---|---|---|
| reads `[ecx+0x10]` | `mov eax, dword ptr [ecx+0x10]` | `0x7cf7f6` | PASS |
| reads `[ecx+0xc]` | `sub esi, dword ptr [ecx+0xc]` | `0x7cf7fb` | PASS |
| bitfield at `[0x44]` | `and dword ptr [eax+esi*4+0x44], edi` | `0x7cf85f` | PASS |
| bitfield at `[0xc4]` | `and dword ptr [eax+esi*4+0xc4], edi` | `0x7cf881` | PASS |
| index `shr 4` | `sar ecx, 4` | `0x7cf82f` | PASS |
| index minus 1 | `dec ecx` | `0x7cf834` | PASS |
| chain field `+4` | `mov ecx, dword ptr [ebx+edx+4]` | `0x7cf840` | PASS |
| chain field `+8` | `cmp ecx, dword ptr [ebx+edx+8]` | `0x7cf844` | PASS |

Two wordings worth recording, neither contradicting the card:
- The shift is **`sar`** (arithmetic), not `shr` — it runs after `test cl,1`/`jne`, so the low bit is known clear and both agree here.
- The card says the index is "shr 4 minus 1": `dec` (`0x7cf834`) follows `sar` (`0x7cf82f`) but is applied to a value then clamped against `0x3f` (`push 0x3f` / `pop edi` / `cmp ecx,edi` / `jbe`, `0x7cf832`–`0x7cf83b`). The `[0x44]`/`[0xc4]` choice is then a `cmp ecx, 0x20` / `jae` split at `0x7cf84d`–`0x7cf850`, and the mask is `0x80000000 >> cl` (`0x7cf852`, `0x7cf871`). Confirmed as a two-word bitfield (`0x44` for indices <32, `0xc4` for ≥32).

## V5 — strict-window histogram — **PASS** (all bins reproduce)

Rule: strict contiguous window ending at the call row, max **16** rows, terminated (exclusive) by `ret`/`jmp` or any address gap; classify by the nearest preceding `push`; if the pushed operand is a register, walk back for its producer. Re-implemented independently from the TSV.

| Bin | Recomputed | Claim | Result |
|---|---|---|---|
| callers (total) | **2832** | 2832 | MATCH |
| exact_immediate | **1681** | 1681 | MATCH |
| register_derived | **1039** | 1039 | MATCH |
| stack_parameter | **22** | 22 | MATCH |
| global_memory | **2** | 2 | MATCH |
| this_field | **9** | 9 | MATCH |
| register_or_call | **26** | 26 | MATCH |
| unknown | **53** | 53 | MATCH |
| other | **0** | 0 | MATCH |
| distinct immediates | **136** | 136 | MATCH |
| unique global | `0xabed14` × **2** | `0xabed14` × 2 | MATCH |

- All 2832 call rows are `E8 rel32` (0 indirect) — so "direct E8 callers" is exact, not an approximation.
- Top-12 immediates: `0x10`×232, `8`×176, `0x1c8`×150, `0xc`×132, `4`×82, `0x18`×67, `0x28`×66, `0x20`×50, `0x14`×34, `0x100`×29, `0x85`×29, `0x24`×27.
- `unknown` breakdown: `no-push` 38, `no-writer` 12, `in` 1, `lodsd` 1, `cycle` 1 (note: `in`/`lodsd` denote a producer instruction found by the backward walk, not the classifier class).

**Window-cap sensitivity** (reported because the numbers depend on the agreed cap of 16):

| cap | exact_immediate | register_derived | stack_parameter | global_memory | this_field | register_or_call | unknown |
|---|---|---|---|---|---|---|---|
| 8 | 1621 | 1033 | 14 | 2 | 9 | 25 | 128 |
| 12 | 1671 | 1039 | 22 | 2 | 9 | 26 | 63 |
| **16** | **1681** | **1039** | **22** | **2** | **9** | **26** | **53** |
| 24 | 1693 | 1039 | 23 | 2 | 9 | 26 | 40 |
| 32 | 1700 | 1039 | 23 | 2 | 9 | 26 | 33 |

The card's figures are exactly the cap-16 row, and the rule is stable in `register_derived`/`global_memory`/`this_field`/`register_or_call` from cap 12 upward. No discrepancy.

## V6 — boundary negatives — **PASS**

| Claim | Recomputed | Result |
|---|---|---|
| no strict window of a `0x7c8e17` caller pushes `0x7c8d20` | **0** windows; 0 operand-text matches | PASS |
| whole-TSV direct E8 callers of `0x7c8d20` | **527** (all E8) | PASS |
| direct callers of fake `0x7c8e18` | **0** | PASS |
| direct callers of fake `0x7cf7be` | **0** | PASS |

Stronger finding, offered as an addition rather than a refutation: the whole corpus contains **531** references to `0x7c8d20` — the 527 calls plus **4** `push 0x7c8d20` (`0x4013b1`, `0x4015c3`, `0x7348d2`, `0x734e89`). The card's claim is about *strict windows*, so it stands; but two of those pushes do sit in the same ret-bounded region as `0x7c8e17` call sites (`0x4013b1` shares a 280-insn region with callers at `0x4011d5`/`0x4012c5`/`0x401341`; `0x7348d2` shares a 178-insn region with `0x73482a`/`0x73486a`/`0x73489a`), at distances of 13–163 instructions. This is **not** a 16-row window and does **not** falsify V6, but "no caller pushes `0x7c8d20`" should be read as *"no caller pushes it within its strict argument-setup window"*, not *"never pushes it anywhere near"*.

## V7 — controls — **PASS**

| Control | Check | Result |
|---|---|---|
| pos: `0x5d85b6` | row = `call 0x7c8e17`, bytes `e85c081f00`, rel32 resolves | PASS |
| pos: `0x5d8752` | row = `call 0x7c8e17`, bytes `e8c0061f00`, rel32 resolves | PASS |
| pos: `0x7cf794` | `mov dword ptr [0xb78b98], eax`, bytes `a3988bb700` | PASS |
| pos: `0x7cf7a3` | `and dword ptr [0xb78b94], 0`, bytes `8325948bb70000` | PASS |
| pos: `0x7cf7e8` | entry byte `55` = `push ebp` | PASS |
| neg: `0xdeadbeef` | no section, no file offset, no TSV row; outside `SizeOfImage 0x796000` | PASS (fails mapping, as required) |
| neg: `0x7cf7be` | 0 callers | PASS |

`0x7cf7be` is the byte after the `ret` at `0x7cf7bc`… note precisely: `0x7cf7bd` is the `mov` at the start of the next function, and `0x7cf7be` is its second byte (`94`), which is why it has no callers. Both positive and negative controls are meaningful (not vacuous, not trivially-true).

## V8 — top-12 immediate identity — **UNMAPPED**

- `symbols.json`: 988 classes, **954** distinct `vtable_va`, all ≥ image base, range `0x7e1668 .. 0x7fa498`.
- Top-12 strict-window immediates are all small scalars (`0x10, 8, 0x1c8, 0xc, 4, 0x18, 0x28, 0x20, 0x14, 0x100, 0x85, 0x24`). **None** equals any `vtable_va` (0 matches). No RTTI can be attached.
- `c7 /0` store scan, decoded by ModRM rather than by card wording:
  - `c7 06` (mod=00, rm=110) is **`[disp32]`, an absolute address**, not a register-relative field — the card's "`c706` into a register-relative field" conflates two encodings. With a top-12 immediate there are **0** such stores, which is why the `c706` half of the V8 test yields nothing.
  - The register-relative form is `c7 46/86/45/85 …` (mod=01/10, rm=110). With a top-12 immediate: **102** stores, writing exactly the distinct value set `{4, 8, 0xc, 0x10, 0x14, 0x18, 0x20, 0x24, 0x28, 0x85, 0x100}`. Every one is a size/scalar (`[esi+0x1c], 4`; `[esi+0x1c], 0x10`; `[esi+0x1dc], 8`), i.e. allocation/constructor sizing constants — none is a vtable VA.
- Also checked: `0x7c8e17`, `0x7cf7e8`, `0x7cf77f`, `0x7cf7bd`, `0x7cf6b1` appear in **no** class `vfuncs` list.
- **UNMAPPED.** No runtime identity inferred — none is available from these bytes alone.

---

## Findings list

1. **V1 PASS** — inputs identical; 1 392 706 lines, 0 malformed; `.text` raw-size sha matches the atlas.
2. **V2 PARTIAL** — sub-claim 6 wrong in **value**: `[0xb78b8c]` ← `eax`, which is provably 0 on the only reaching path; the `1` is the return value. All other addresses/values correct. Corrected wording supplied above.
3. **V3 REFUTED** — bytes exact, but **14 instructions / 43 bytes**, not 11. Semantics (×0x14 stride, `+0xc` pointer, `0x100000` bound) confirmed.
4. **V4 PASS** — `[ecx+0x10]`@`0x7cf7f6`, `[ecx+0xc]`@`0x7cf7fb`, `sar 4`@`0x7cf82f`, `dec`@`0x7cf834`, `[+0x44]`@`0x7cf85f`, `[+0xc4]`@`0x7cf881`, chain `+4`@`0x7cf840` / `+8`@`0x7cf844`. (Shift is `sar`, not `shr`.)
5. **V5 PASS** — all 8 bins, 2832, 136, `0xabed14`×2 reproduce exactly at cap 16; cap sensitivity table given.
6. **V6 PASS** — 0 / 527 / 0 / 0 as claimed; note 4 whole-corpus `push 0x7c8d20` exist outside any 16-row window.
7. **V7 PASS** — 5 positive + 2 negative controls all correct.
8. **V8 UNMAPPED** — 0 top-12 immediates are vtable VAs; the 102 register-relative `c7 /0` stores carrying a top-12 immediate write only `{4, 8, 0xc, 0x10, 0x14, 0x18, 0x20, 0x24, 0x28, 0x85, 0x100}`. `c706` is absolute, not register-relative, and contributes 0.

**AUDIT_FINAL: PARTIAL** — 6 of 8 items fully hold; V2 is right on every address but one stored value; V3's byte string is right but its instruction count is wrong (14, not 11). Both corrections are stated numerically above and are reproducible from the single command at the top.
