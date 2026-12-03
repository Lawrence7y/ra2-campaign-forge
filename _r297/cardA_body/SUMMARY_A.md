# R297-A · BODY evidence summary

**Scope:** static bytes only. `gamemd.exe` was never launched. No invariant / FACT_INDEX / gate / four-piece file was modified.

## Input fingerprints

| artifact | sha256 |
|---|---|
| `ra2bench/gamemd.exe` | `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` |
| `_r281_lead/insn.tsv` | `3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e` |
| `_r297/cardA_body/evidence.py` | `1aefad15487e723eb3504fb1ff6d0b68fe2b8442c1efb71b7683b3ddaa20e7fa` |
| `_r297/cardA_body/result.txt` | `118b7f03f049e364695e6ebb159a31f28071472e0f6b6f1eacdd85760accdeb9` |

(symbols.json sha256 `4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688`)

## 1. Instruction counts and body bytes

PE `ImageBase=0x400000`; `0x7c8d20` maps to file offset `0x3c8d20`, section `.text`; raw bytes `55 8b ec` (positive control 1 passes from both PE and TSV).

- **Card-mandated window** (stop at 3 `ret` boundaries, cap 200): **114 instructions**, **3 rets**, 261 bytes, **0 PE byte mismatches**.
- **Important segmentation:** the first `ret` is at **`0x7c8def`**. Only the **85 instructions** from `0x7c8d20` through `0x7c8def` constitute the function entered at `0x7c8d20`. The remaining 29 instructions (starting with a fresh `push ebp / mov ebp,esp` at `0x7c8df0`, and a third mini-stub at `0x7c8e17`) are *adjacent, independently entered functions* that the raw sequential window crossed. All body/verdict judgments below use the **85-instruction first-ret function ("FUNC1")**.

FUNC1 bytes (208 bytes, from TSV, each byte verified against PE raw bytes):

```
558bec5756538b750c8b7d088d059882b70083780800753bb0ff8bff0ac0742e8a06468a274738c474f22c413c1a1ac980e12002c1044186e02c413c1a1ac980e12002c1044138e074d21ac01cff0fbec0eb78f0ff05a48bb700833da08bb700007f046a00eb15f0ff0da48bb7006a13e8604c0000c7042401000000b8ff00000033db900ac074278a06468a1f4738d874f25053e8aa2200008bd883c404e8a022000083c40438c374da1bc083d8ff8bd8580bc07509f0ff0da48bb700eb0a6a13e8704c000083c4048bc35b5e5fc9c3
```

Full per-instruction listing with addresses, raw bytes, mnemonics, operands and PE byte-verification flags is in `result.txt` §(1).

## 2. Argument-consumption evidence

FUNC1 prologue `55 8b ec` establishes an EBP frame and pushes `edi/esi/ebx`. Stack-slot reads:

| slot | address(es) | use |
|---|---|---|
| `[ebp+8]` | `0x7c8d29` | `mov edi, [ebp+8]` — first string pointer |
| `[ebp+0xc]` | `0x7c8d26` | `mov esi, [ebp+0xc]` — second string pointer |
| `[esp+0]` | `0x7c8d95` | `mov [esp], 1` after a pushed error-code arg (write, not a read) |

The body dereferences those two pointers as byte strings: `mov al,[esi]` / `mov ah,[edi]` at `0x7c8d40`/`0x7c8d43`, then loops `0x7c8d3c`–`0x7c8d6a` implement a case-folding comparison (`sub al,0x41; cmp al,0x1a; sbb cl,cl; and cl,0x20; add al,cl`) and a second comparison loop at `0x7c8da4`–`0x7c8dcf` using calls to `0x7cb063`. The tail returns `movsx eax,al` / `sbb` results (0 or nonzero) and cleans up with `pop ebx/esi/edi; leave; ret`. This is a coherent callee consuming two stack arguments (typically `(const char* a, const char* b)` → int comparison result); the global `[0xb78298]`, `[0xb78ba0]`, `[0xb78ba4]` accesses are a case-sensitivity/global-state guard. No runtime identity or allocator semantics are asserted.

**Caller protocol match:** at indirect call `0x7c8e62` and `0x7c8ea1`, body `0x7c8e25` pushes two arguments (`push esi`/`push [ebp+8]` and `push [ebp+0xc]`/`push [ebp+8]`) immediately before `call [ebp+0x18]`. Those are exactly the two argument slots FUNC1 reads (`[ebp+8]`/`[ebp+0xc]` in the callee frame = the two pushed dwords), so the callee and caller protocols are consistent for a two-argument function. The fifth argument `0x7c8d20` passed to `0x7c8e25` from `0x4015c3` and `0x734e89` is installed into `[ebp+0x18]` (the indirect-call target slot), i.e. it is used as a **function pointer**, not as opaque data.

## 3. Reference counts (whole TSV / PE)

| category | count | notes |
|---|---|---|
| `call` instructions decoding to `0x7c8d20` | **527** | all `E8 rel32`; arithmetic independently recomputed for all 527 rows, 0 mismatches |
| `jmp` instructions decoding to target | **0** | |
| rows with literal `7c8d20` in operands | **531** | 527 calls + 4 pushes |
| `push 0x7c8d20` instructions | **4** | `0x4013b1`, `0x4015c3`, `0x7348d2`, `0x734e89` |
| self-originating refs inside body window | **0** | no false positives to exclude |
| raw LE bytes `20 8d 7c 00` in PE | **4** | file offsets `0x13b2`, `0x15c4`, `0x3348d3`, `0x334e8a` → VA `0x4013b2`, `0x4015c4`, `0x7348d3`, `0x734e8a` (the dwords immediately after each push opcode) |

## 4. Symbol lookups

`symbols.json` is a class/vtable symbol map (top-level keys `source`, `image_base`, `text_sha256`, `diagnostics`, `classes`); it has no flat address→name table in the examined fields.

- `0x7c8d20` — **NONE**
- direct call targets inside the body: `0x7cd9f5`, `0x7cb063` (×2), `0x7cda56`, plus `0x7c9442` in the over-extended window — all **NONE**

No symbol-name evidence either for or against the function; the verdict rests on bytes and callers.

## 5. Controls

- **CTRL+1** (prologue `55 8bec` at target): PE `True`, TSV `True`. (The first script pass had checked only the first row's bytes; corrected to require both TSV rows.)
- **CTRL+2** (card sites): `0x4015d2` and `0x734e93` are calls to `0x7c8e25`; the pushes of `0x7c8d20` immediately preceding them are at `0x4015c3` and `0x734e89`. All four rows verified, control `True`. (The first pass had looked for pushes at the *call* addresses; corrected.)
- **CTRL−** (fake address `0x7c8d21`): 0 call/jmp targets, 0 literal operand rows; clean. A raw TSV row exists there (`8bec`) because the corpus covers every byte — mere row presence is *not* a function-start oracle. Negative control `True`.
- **SELFCHECK:** cited address count 677; PE byte mismatch count 0.

## 6. Verdict

H1 (real callable function) is supported: the entry has a proper frame, reads precisely the two stack arguments left by the indirect-call protocol, executes a coherent string-comparison routine, and ends in `leave; ret`; 527 direct callers and 4 push-as-function-pointer sites confirm it is treated as callable code. It is not a callback table (it starts with executable prologue, not pointer rows), not a size/flags constant disguised as code (it has 208 bytes of self-consistent code with internal branches and calls), and the fifth argument is a function pointer rather than an opaque numeric constant.

**BODY_VERDICT: REAL_FUNCTION**

Static-only caveat: the exact runtime semantic identity (e.g. which library routine this mirrors) is not established by symbols; the judgment is limited to byte-level callability and argument consumption. Avoid asserting a specific runtime return value — the `return 1` branch lies in the adjacent `0x7c8e17` chunk, not inside FUNC1; FUNC1's tail returns `movsx eax,al` / `sbb`-derived values.

## 7. Cross-family audit

An independent read-only audit (deepseek family) confirmed: 85-instruction / 208-byte first-ret function; 0 PE byte mismatches; all three corrected controls pass; 527 E8 calls / 0 jmps / 531 literal rows / 4 pushes / 4 raw LE occurrences; all symbol lookups NONE; verdict REAL_FUNCTION. The auditor also confirmed the three original control bugs and independently recomputed `0x406382 + 5 + 0x3c2999 = 0x7c8d20`.
