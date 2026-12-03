# R297-AUD · Cross-family read-only audit (deepseek family, provider=magpie-anthropic, model=work/cn:deepseek-v4.1-flash)

Scope: ra2bench/gamemd.exe (4,825,360 B) + `_r281_lead/insn.tsv` (1,392,706 rows).
Method: 5 self-contained python3 scripts, single streaming pass each, `pefile` VA→file-offset mapping for raw bytes, all counts recomputed from the TSV and from raw PE bytes. No file outside `_r297/audit/` was written. No `gamemd.exe` launch. No subagents dispatched (MAX_SUBAGENTS=4, used 0). All scripts/inputs are byte-frozen by the sha256 block at the bottom.

## Verdict table

| # | Verdict | Recomputed value | Claim vs. actual |
|---|---|---|---|
| V1 | PASS | bin `73201cc0…fcf67476`, tsv `3677ef4c…b3555bd6e` | exact match |
| V2 | PASS | 85 insns incl. 0x7c8d20..0x7c8def, single `c3` at 0x7c8def | exact match |
| V3 | **REFUTED** | raw dword hit at **4** mapped VAs: 0x4013b2, 0x4015c4, 0x7348d3, 0x734e8a | card said "exactly two" |
| V4 | PASS | 2832 / 4498 / 527; all three pairwise ∩ = 0 | exact match |
| V5 | PASS | 4 insns `ff742404 / e8a2080000 / 59 / c3`, bare `ret` ⇒ cdecl | exact match |
| V6 | PASS (detail corrected) | 2× `ff5518` at 0x7c8e62 & 0x7c8ea1; pushes = `push esi` @0x7c8e5e then `push [ebp+8]` @0x7c8e5f | card's push guess wrong for 1st |
| V7 | PASS | 0x5d874a / 51 / 52; 0x5d8795 / 98 / 99 / a1; base 0x5d85b6 / 0x5d8606 | exact match |
| V8 | PASS | 0x5c59a8 & 0x5c59cb → 0x7c8b3d; zero @0x5c59b0 ([esi+4]), @0x5c59c1 ([esi+8]); 24 insns, ends `c20400` @0x5c59d6 | exact match |
| V9 | PASS | 5 top keys, 988 classes, 0 literal hits, 0 exact-address hits among 13,204 vfunc slots | exact match |
| V10 | PASS (compatible) | see §V10 | B and Lead not in contradiction |

`AUDIT_FINAL` for the card set: **PARTIAL** — one refuted sub-claim (V3), one corrected detail (V6), zero substantive body/structure errors.

## V1 — hashes

```
bin_sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
tsv_sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
image_base 0x400000
SEC .text    va=00001000 vsz=003df38d raw=003e0000 ptr=00001000 ch=60000020
SEC .rdata   va=003e1000 vsz=00030074 raw=00031000 ptr=003e1000 ch=40000040
SEC .data    va=00412000 vsz=00367be4 raw=0006c000 ptr=00412000 ch=c0000040
SEC .rsrc    va=0077a000 vsz=00018128 raw=00019000 ptr=0047e000 ch=40000040
SEC .detour  va=00793000 vsz=00002718 raw=00003000 ptr=00497000 ch=c0000040
```
Both hashes equal the card values. **PASS.**

## V2 — 0x7c8d20 is a real case-insensitive string-compare function

- Instruction count in `[0x7c8d20, 0x7c8def]` inclusive = **85** (first row is `0x7c8d20 55 push ebp`, last is `0x7c8def c3`). Exactly one `ret` in the run; no `int3` gaps.
- Prologue raw 8 bytes at 0x7c8d20: `55 8b ec 57 56 53 8b 75` → `push ebp; mov ebp,esp; push edi; push esi; push ebx`.
- Second byte pointer: `0x7c8d29 8b7d08 mov edi,[ebp+8]`; `0x7c8d26 8b750c mov esi,[ebp+0xc]`. Two pointers read from the two stack args. ✓
- ASCII case-fold constants: `sub al,0x41` @0x7c8d4a & 0x7c8d59, `add al,0x41` @0x7c8d55 & 0x7c8d64, `cmp al,0x1a` @0x7c8d4c & 0x7c8d5b, `and cl,0x20` @0x7c8d50 & 0x7c8d5f, plus `sbb cl,cl`. This is the canonical `(c-0x41 < 0x1a) ? c|0x20 : c` fold. ✓
- Call multiset: `0x7cb063` ×2 (0x7c8db4, 0x7c8dbe), `0x7cd9f5` ×1 (0x7c8d90), `0x7cda56` ×1 (0x7c8de1). Nothing else. ✓
- Two distinct compare loops (fast path 0x7c8d40 with `__pctype`-style table probe at `[0xb78298+8]`, slow path 0x7c8da8 via `0x7cb063` locale `tolower`), both terminating in `movsx eax,al` / `sbb` normalisation. Return value in `eax`, `pop ebx/esi/edi; leave; ret`.
→ Callable, pointer-consuming, locale-aware `stricmp`. Not an opaque constant. **PASS.**

## V3 — REFUTED on the "exactly two" clause

| Claim | Recomputed |
|---|---|
| E8 direct callers of 0x7c8d20 | **527** (527 distinct rows) ✓ |
| TSV operands containing literal 0x7c8d20 | **531** = 527 `call` + 4 `push` ✓ |
| raw `20 8d 7c 00` at mapped VAs | **4**, not 2 |

Raw-dword occurrences (whole file, `bytes.find` loop, all mapped into `.text`):

```
off=000013b2 va=0x4013b2  .text   immediate of push 0x7c8d20 @0x4013b1
off=000015c4 va=0x4015c4  .text   immediate of push 0x7c8d20 @0x4015c3
off=003348d3 va=0x7348d3  .text   immediate of push 0x7c8d20 @0x7348d2
off=00334e8a va=0x734e8a  .text   immediate of push 0x7c8d20 @0x734e89
```

Each hit sits at dword offset 1 inside a `68 20 8d 7c 00` (`push imm32`) instruction. **Rule D corrected number: 4 mapped VAs, 0 unmapped.** The two the card lists (0x7348d3, 0x734e8a) are correct but incomplete; the 0x40xxxx push-immediates were missed. Hit count and operand count are consistent: 527 calls + 4 pushes.

Surviving sub-claims (both true):
- `0x4015d2`: `e84e783c00 call 0x7c8e25` — not a call to 0x7c8d20. Preceded by `0x4015c3 68 20 8d 7c 00 push 0x7c8d20`.
- `0x734e93`: `e88d3f0900 call 0x7c8e25` — not a call to 0x7c8d20. Preceded by `0x734e89 push 0x7c8d20`.
- Call sites of 0x7c8e25: exactly {0x4015d2, 0x734e93} — both pass 0x7c8d20 as the 5th argument to a qsort/bsearch-style routine. This is a function-pointer use, not a call edge, and is why the "531 operands vs 527 calls" gap exists.

## V4 — caller sets

```
E8 callers 0x7c8e17 = 2832
E8 callers 0x7c8b3d = 4498
E8 callers 0x7c8d20 =  527
|17∩3d| = 0   |17∩20| = 0   |3d∩20| = 0   union = 7857
```
Universe check: no site calls two of the three (a caller of 0x7c8e17 could in principle also call the others; none does, because 2832+4498+527 = 7857 = |union|). **PASS.**

Controls (same scan, same predicate):
- Positive: `0x5c59a8 e890312000 call 0x7c8b3d` resolves correctly (validates the rel32 decoder).
- Negative: `0x7c8d21` → 0 callers; `0x7c8b3e` → 0 callers. Off-by-one targets are not silently matched. Decoder is not over-permissive.

## V5 — 0x7c8b3d

```
007c8b3d ff742404   push dword ptr [esp + 4]
007c8b41 e8a2080000 call 0x7c93e8
007c8b46 59         pop  ecx
007c8b47 c3         ret
```
4 instructions, next function starts at 0x7c8b48. Bare `ret` (no imm16) ⇒ the original `[esp+4]` argument is **not** popped by this function; it is caller-cleanup (cdecl), exactly as the card says. The `push [esp+4]` + `pop ecx` pair is pure argument forwarding to the cdecl callee 0x7c93e8. Behaviour: `if (p) { _lock(9); _free_dbg(p); _unlock(9); }` — 0x7c93e8 body: `push esi; mov esi,[esp+8]; test esi,esi; je …; push 9; call 0x7cd9f5; push esi; call 0x7cf7bd; …`. Generic `operator delete`. **PASS.**

## V6 — body 0x7c8e25, order verified (card's own guess was wrong)

Both `ff5518` sites confirmed, and both really are `call dword ptr [ebp+0x18]`:

```
007c8e62 ff5518   call dword ptr [ebp + 0x18]
007c8ea1 ff5518   call dword ptr [ebp + 0x18]
```
The second is not in the same linear run as the first: the function's first `ret` is `0x7c8e92 c3` (path returns `eax=0` / `eax=esi`), and `0x7c8ea1` belongs to the tail branch reached at `0x7c8e97`. Both are inside the body; the body is 51 instructions to first `ret` and ends at first `ret` 0x7c8e92. (The linear window my first pass used stopped at 0x7c8e93 = 49 insns; the inclusive-to-ret count is 51, first row `0x7c8e25 55 push ebp`.)

**Argument push order at the first call — card guess corrected:**

```
007c8e5c 8bf0      mov  esi, eax              ; esi = base + k*width  (key pointer)
007c8e5e 56        push esi                   ; <-- push #1, NOT [ebp+8]
007c8e5f ff7508    push dword ptr [ebp + 8]   ; <-- push #2, the key argument
007c8e62 ff5518    call dword ptr [ebp + 0x18]
007c8e65 59        pop  ecx
007c8e66 85c0      test eax, eax
007c8e68 59        pop  ecx
```
So at call time the callee sees arg1 (nearest) = `[ebp+8]`, arg2 = `esi`. The card's "arguments pushed at 0x7c8e5e (dword [ebp+8]) and 0x7c8e5f?" is REFUTED in detail: 0x7c8e5e is `push esi`, 0x7c8e5f is `push dword ptr [ebp+8]`. Ordering is cdecl, so the last push is the first parameter. Second site mirrors it: `0x7c8e9b ff750c push [ebp+0xc]`, `0x7c8e9e ff7508 push [ebp+8]`, `0x7c8ea1 call [ebp+0x18]` — also arg1 = `[ebp+8]`.

**`[ebp+0x18]` = 5th stack argument: confirmed.** Prologue is `push ebp; mov ebp,esp` (2 bytes, `55 8b ec`), so `[ebp+8]`=arg1, `[ebp+0xc]`=arg2, `[ebp+0x10]`=arg3, `[ebp+0x14]`=arg4, `[ebp+0x18]`=arg5. Observed use: arg1 key, arg2 base, arg3 count (`shr ebx,1` binary search split), arg4 width/stride (`imul`), arg5 comparator. This is the MSVC `bsearch` skeleton verbatim; the comparator is a function pointer passed by the caller. Core claim **PASS**, one detail corrected.

## V7 — setter 0x5d8730 and base 0x5d8590

Allocation path (0x5d8730), exact:
```
005d8742 c6460c00         mov byte [esi+0xc], 0
005d8746 85db             test ebx,ebx
005d8748 7514             jne 0x5d875e
005d874a 8d04ad00000000   lea eax,[ebp*4]        ✓
005d8751 50               push eax               ✓
005d8752 e8c0061f00       call 0x7c8e17          ✓
005d8757 83c404           add esp,4
```
Free path, exact:
```
005d878e 8a460d           mov al,byte [esi+0xd]
005d8791 84c0             test al,al
005d8793 7413             je 0x5d87a8
005d8795 8b4604           mov eax,dword [esi+4]  ✓
005d8798 50               push eax               ✓
005d8799 e89f031f00       call 0x7c8b3d          ✓
005d879e 83c404           add esp,4
005d87a1 c7460400000000   mov dword [esi+4],0    ✓
```
Base setter 0x5d8590 mirror: alloc `lea eax,[ebp*4]` @0x5d85ae, push @0x5d85b5, `call 0x7c8e17` @**0x5d85b6** ✓; free `mov al,[esi+0xd]` @0x5d85fb, `mov eax,[esi+4]` @0x5d8602, push @0x5d8605, `call 0x7c8b3d` @**0x5d8606** ✓, then `mov dword [esi+4],0` @0x5d860e. Whole-function call inventory (0x5d8590..0x5d863f): exactly three calls — 0x5d85b6→0x7c8e17, 0x5d8606→0x7c8b3d, 0x5d8632→`dword ptr [edx+0xc]` (vcall in the `ebp==0` path). **PASS.**

## V8 — destructor 0x5c5990

```
005c5991 8bf1             mov esi,ecx
005c5993 8b4604           mov eax,[esi+4]
005c5996 c706b0e37e00     mov dword [esi],0x7ee3b0
005c599c 85c0             test eax,eax
005c599e 7417             je 0x5c59b7
005c59a0 8a4e0d           mov cl,[esi+0xd]
005c59a3 84c9             test cl,cl
005c59a5 7410             je 0x5c59b7
005c59a7 50               push eax
005c59a8 e890312000       call 0x7c8b3d        ✓
005c59ad 83c404           add esp,4
005c59b0 c7460400000000   mov dword [esi+4],0  ✓
005c59b7 8a442408         mov al,[esp+8]
005c59bb c6460d00         mov byte [esi+0xd],0
005c59bf a801             test al,1
005c59c1 c7460800000000   mov dword [esi+8],0  ✓
005c59c8 7409             je 0x5c59d3
005c59ca 56               push esi
005c59cb e86d312000       call 0x7c8b3d        ✓
005c59d0 83c404           add esp,4
005c59d3 8bc6             mov eax,esi
005c59d5 5e               pop esi
005c59d6 c20400           ret 4                ✓
```
24 instructions in `[0x5c5990,0x5c59d6]` inclusive, ends `c20400` (`ret 4` = scalar-deleting-destructor flag), two free calls both to 0x7c8b3d. Field zeroing: `[esi+4]` at 0x5c59b0 (after the gated free), `[esi+8]` at 0x5c59c1 (ungated, next to the `test al,1`). **PASS.**

## V9 — symbols.json

```
top_keys      ['classes','diagnostics','image_base','source','text_sha256']
image_base    00400000
text_sha256   c0368a179f6e1a0f85bf94ebeb3a3e62efc8b1a2000abe164e5e1c61714eb738
classes       dict, 988 entries, kind histogram {'V': 962, 'U': 26}
literal hits  '7c8d20': 0   '7c8e17': 0   '7c8b3d': 0   '7c8e25': 0   (case-insensitive substring over the whole file)
exact-address hits over vtable_va/col_va/type_descriptor_va and all 13,204 vfunc slots: []
```
Shape is class-based exactly as claimed; no flat-name map exists, and — as the card requires — no exact match for any of the four addresses in any vtable slot, so no name may be inferred from a vfunc table for them. **PASS.**

## V10 — executor conflict: compatible, with a boundary

Recomputed sequences are in §V7 / §V8 and they match the Lead's description exactly:

- setter 0x5d8730: alloc `[esi+4]` via `0x7c8e17` @0x5d8752; free `[esi+4]` via `0x7c8b3d` @0x5d8799 gated by `[esi+0xd]` (`0x5d878e`/`0x5d8791`/`0x5d8793`); re-store `[esi+4]=edi` @0x5d87aa; `[esi+0xd] = (ebx==0)` @0x5d87b5.
- base setter 0x5d8590: same shape, alloc @0x5d85b6, free @0x5d8606, flag @0x5d8622.
- destructor 0x5c5990: free `[esi+4]` via 0x7c8b3d @0x5c59a8 gated by `[esi+0xd]`, zero @0x5c59b0; zero `[esi+8]` @0x5c59c1; deleting-free @0x5c59cb; `ret 4`.

Are Card B and the Lead compatible? **Yes, and they are answers to different questions.**

- Card B is right at the *function* level: 0x7c8e17 and 0x7c8b3d are generic CRT-style `new`/`delete` wrappers (0x7c8e17 = `push 1; push size; call 0x7c9442; pop; pop; ret` — `operator new(size,1)`-shaped; 0x7c8b3d = cdecl delete forwarding to 0x7c93e8). 2832 / 4498 call sites, three pairwise-disjoint caller sets, no type descriptor or vtable argument anywhere in either body. Nothing in either body knows about `[esi+4]`, `[esi+0xd]`, or any class.
- The Lead is right at the *field* level: within these three functions the same field `[esi+4]` is filled by 0x7c8e17 and drained by 0x7c8b3d under the same `[esi+0xd]` guard. That is a genuine paired interface — but it is a pairing of *call sites in a container implementation*, not a dedicated type-specific allocator interface. Generic utilities routinely form such caller-level pairs; the pairing is evidence about the container, not about the utilities.
- Therefore neither verdict refutes the other, and static bytes **cannot** prove a dedicated type-specific interface: no type token is passed at 0x5d8752 / 0x5d8799 / 0x5c59a8 / 0x5c59cb, and the two utilities each serve thousands of unrelated call sites in disjoint sets. Static bytes also cannot tell which runtime caller uses which callback; the 527/2832/4498 sets only bound usage, they do not attribute it.

One honest constraint on the Lead's wording, from V9 cross-check (not a refutation, and **not** to be promoted to a symbol claim): the setters and the destructor live in *different template instantiations* — 0x5d8590 is slot2 of `?$VectorClass@PAVMultiplayerGameMode@@`, 0x5d8730 is slot2 of `?$DynamicVectorClass@PAVMultiplayerGameMode@@`, while 0x5c5990 is slot0 of `?$DynamicVectorClass@PAVCoopCampaignClass@@` (its `mov dword [esi],0x7ee3b0` writes the `?$VectorClass@PAVCoopCampaignClass@@` vtable, which symbols.json does hold). So the pairing is by *shared layout and template family* (+4 data, +8 count, +0xc own-flag, +0xd free-flag), not within one concrete class. That is the strongest statement the bytes support.

## Negative / positive controls

| Control | Expectation | Result |
|---|---|---|
| pos `0x5c59a8` | resolves to `call 0x7c8b3d` | `e890312000` → 0x7c8b3d ✓ |
| pos `0x7c8e17` | is a call target, body has `call 0x7c9442` | 2832 callers ✓ |
| pos `0x7c8b3d` | is a call target | 4498 callers ✓ |
| neg `0x7c8d21` | 0 callers | 0 ✓ |
| neg `0x7c8b3e` | 0 callers | 0 ✓ |
| neg raw-dword count | must not exceed operand count | 4 ≤ 531 ✓ |
| sanity | 2832+4498+527 = union | 7857 = 7857 ✓ |

## Rule-D corrected numbers

| Refuted item | Card value | Corrected value |
|---|---|---|
| V3 raw `20 8d 7c 00` mapped VAs | 2 (0x7348d3, 0x734e8a) | **4** (0x4013b2, 0x4015c4, 0x7348d3, 0x734e8a), all push-immediates |
| V6 first-call push at 0x7c8e5e | `push dword [ebp+8]` | **`push esi`** (`56`); `push dword [ebp+8]` is at 0x7c8e5f |

No other sub-claim required correction. V2's 85, V3's 527/531, V4's 2832/4498/527 and all-zero intersections, V7's six addresses, V8's 24/`c20400`, V9's zero hits, all reproduce exactly.

## Reproduce (one command per item, no state carried)

```
python3 _r297/audit/audit.py      # V1,V2,V3,V4,V5,V6-partial,V7,V8,V9  -> audit_out.txt
python3 _r297/audit/audit2.py     # structural dumps, dword containment, ret census -> audit2_out.txt
python3 _r297/audit/audit3.py     # operand decomposition, new/delete bodies, destructor fields -> audit3_out.txt
python3 _r297/audit/audit4.py     # base-setter free path, 0x7c8d20 contiguity, callee census -> audit4_out.txt
python3 _r297/audit/audit5.py     # symbols.json exact-address scan / template owners -> audit5_out.txt
python3 _r297/audit/recheck_v3.py # V3 re-derived WITHOUT pefile (raw struct header parse)
```
`recheck_v3.py` is a deliberately independent second implementation of the V3 refutation: it parses the PE headers with `struct` (no pefile) and locates the needle `20 8d 7c 00` with a plain `bytes.find` loop. Result, identical to `audit.py`:

```
total_hits 4      mapped 4      push_imm32_7c8d20_count 4
off=000013b2 va=0x4013b2 .text
off=000015c4 va=0x4015c4 .text
off=003348d3 va=0x7348d3 .text
off=00334e8a va=0x734e8a .text
ctrl_absent -1    (absent-needle control returns -1: no false positives)
```

So the V3 refutation does not depend on pefile's section mapping. A shell-quoted `python3 -c` one-liner is **not** a valid reproduction here — backslash escapes in `b'\x20\x8d…'` get mangled by the shell and the pattern degenerates; use the file, as above.

## Artifact hashes (sha256)

```
1ad2f80dd754f0c6cb8670cb28a9390201eae39299f33847635acc9acb4de777  _r297/audit/audit.py
5163d471ab0b3665c9056839b41a14aeb929f3d8620a2fd6e0fcb85cb516c242  _r297/audit/audit2.py
b522ab4f8b854909c967939f7a1dab59c6cc7f8bef304b143703f0ddd46b70c8  _r297/audit/audit3.py
541cbf82e9680d9e76d05663a59ae7d6c37a2491c0435124a25642906356a50d  _r297/audit/audit4.py
e85ff18433eae48222fd068211af0cd4f0d1b2b18327507e63ef720b2311bedb  _r297/audit/audit5.py
df95040f3bbfadc8725cf172125a3aaf8419ebf7c9e1f5abd9164a4aa3000715  _r297/audit/audit_out.txt
18a677a1381c605fd112885d2ffc5bf012469c1e00f2220a527b31c1efec3126  _r297/audit/audit2_out.txt
611f98b5b705de7b27e815c24e21b6a1714a744e70db85e6d2d71486ec927245  _r297/audit/audit3_out.txt
3cfd8131219ccaab74936de6c5c402f934ca3a6207b2da17bd84f2779206a135  _r297/audit/audit4_out.txt
7af6bd5177c6e0eaef9cc4a8257f344870d7a56bf7dc45ff84861efd13bb9177  _r297/audit/audit5_out.txt
```

AUDIT_FINAL: PARTIAL
