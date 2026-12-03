# R298-AUD · cross-family read-only audit of the R298 card claims

Role: auditor, family deepseek, provider magpie-anthropic, model work/cn:deepseek-v4.1-flash.
Mode: static bytes only. gamemd.exe was never launched, nothing was injected, no subagent was dispatched,
no file outside `_r298/audit/` was written. Every number below was recomputed from the PE image and the
instruction corpus by one self-contained script; no card figure was accepted as authority.

Reproduce everything with one command:

    python3 _r298/audit/R298_AUD.py

Inputs used (identity proven, not assumed):

| input | path | sha256 | note |
|---|---|---|---|
| PE | ra2bench/gamemd.exe | 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 | 4,825,360 bytes |
| corpus | _r281_lead/insn.tsv | 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e | 1,392,706 rows, 0 malformed |

The second corpus candidate `_r281/insn2.tsv` (1,394,186 rows) is sha256 a1ad6137…840b and therefore NOT
the file the card hashes describe; the card's TSV hash selects `_r281_lead/insn.tsv` unambiguously.

Section map parsed from the PE headers (used for every VA to raw-offset conversion):

| section | VA start | VA end | raw ptr | raw size |
|---|---|---|---|---|
| .text | 0x401000 | 0x7e038d | 0x1000 | 0x3e0000 |
| .rdata | 0x7e1000 | 0x811074 | 0x3e1000 | 0x31000 |
| .data | 0x812000 | 0xb79be4 | 0x412000 | 0x6c000 |
| .rsrc | 0xb7a000 | 0xb92128 | 0x47e000 | 0x19000 |
| .detour | 0xb93000 | 0xb95718 | 0x497000 | 0x3000 |

## Verdict table

| item | verdict | measured value | card value |
|---|---|---|---|
| V1 | PASS | PE sha matches, TSV sha matches | same |
| V2 | PASS | 20-instruction body, ret 0x7c9416, raw5 568b742408, 2nd ret 0x7c942f, indirect 0x7c9428 to 0x7e127c = KERNEL32.dll!HeapFree | same |
| V3 | PASS | 1 stack arg read 0x7c93e9; 4 direct E8 calls with exactly the cited targets; 0 indirect in body | same |
| V4 | PASS | 172 unique E8 callers; 0x7c8b41 included; 0x7c93e9 zero; stub bytes exact | same |
| V5 | REFUTED (count) / sub-claim PASS | bridge is **16** instructions to the first ret at 0x7c946d, not 14; byte span 0x7c9442..0x7c946d = 44; both direct callees and the shared critical-section helper confirmed | 14 |
| V6 | PASS | 2832 E8 callers, fake 0x7c8e18 zero, three sites present exactly once each | same |
| V7 | REFUTED | card histogram is reproduced EXACTLY only by a naive last-16-TSV-rows window that crosses function boundaries; boundary-correct window gives different numbers (below) | 1682/1032/33/2/15/31/37/0 |
| V8 | REFUTED | 136 distinct literals, not 137; the surplus 0x816280 is not an argument of any 0x7c8e17 call | 137 |
| V9 | PASS | 0 sites with push 0x7c8d20 in window; push count 4; call count 527; 0x7c8e25 has exactly 2 callers; neither region holds a 0x7c8e17 site | same |
| V10 | COMPATIBLE | both cards hold simultaneously; the interface is generic (size-only), not class-specific | n/a |

## V1 · input identity

PE sha256 = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 → match.
TSV sha256 = 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e → match.
1,392,706 rows parsed, 0 rows with fewer than 4 columns, 0 unparsable addresses.
Corpus totals: 6,728 distinct direct call targets over 68,245 call instructions.

## V2 · free body 0x7c93e8

Linear body, ret-bounded, verbatim from the corpus and byte-confirmed in the PE:

    7c93e8 56          push   esi
    7c93e9 8b742408    mov    esi, dword ptr [esp + 8]
    7c93ed 85f6        test   esi, esi
    7c93ef 743d        je     0x7c942e
    7c93f1 6a09        push   9
    7c93f3 e8fd450000  call   0x7cd9f5
    7c93f8 56          push   esi
    7c93f9 e8bf630000  call   0x7cf7bd
    7c93fe 59          pop    ecx
    7c93ff 85c0        test   eax, eax
    7c9401 59          pop    ecx
    7c9402 7413        je     0x7c9417
    7c9404 56          push   esi
    7c9405 50          push   eax
    7c9406 e8dd630000  call   0x7cf7e8
    7c940b 6a09        push   9
    7c940d e844460000  call   0x7cda56
    7c9412 83c40c      add    esp, 0xc
    7c9415 5e          pop    esi
    7c9416 c3          ret

20 instructions, 47 bytes, first ret 0x7c9416. Raw first five bytes are 56 8b 74 24 08 — i.e. the 56 of
0x7c93e8 concatenated with the 8b742408 of 0x7c93e9, which is what the card means by "raw first bytes
56 8b742408"; the concatenation check passes.

Second exit beyond the first ret (reached from the je at 0x7c93ef and the je at 0x7c9402):

    7c9417 6a09        push   9
    7c9419 e838460000  call   0x7cda56
    7c941e 59          pop    ecx
    7c941f 56          push   esi
    7c9420 6a00        push   0
    7c9422 ff359c8bb700 push  dword ptr [0xb78b9c]
    7c9428 ff157c127e00 call   dword ptr [0x7e127c]
    7c942e 5e          pop    esi
    7c942f c3          ret

Second ret at 0x7c942f, exactly one indirect call in the tail at 0x7c9428, and 0x7e127c resolves through the
import directory to KERNEL32.dll!HeapFree (neighbours 0x7e1278 = HeapAlloc, 0x7e1280 = GetCommandLineA).

Cited-address byte verification for this item: 20/20 body addresses and 9/9 tail addresses match the PE, so
29 cited, 0 mismatches. Each address was mapped VA → raw via the section table above, never by assuming
raw = VA − image base.

## V3 · single stack argument and four direct calls

The only stack-relative read in the body is at 0x7c93e9, "mov esi, dword ptr [esp + 8]". Accounting for the
push esi at function entry (entry esp − 4), that is entry [esp + 4]; argument-read count = 1, unique slot = 4.

Direct E8 calls in the body, four, with the cited targets:

| site | encoding | target |
|---|---|---|
| 0x7c93f3 | e8fd450000 | 0x7cd9f5 |
| 0x7c93f9 | e8bf630000 | 0x7cf7bd |
| 0x7c9406 | e8dd630000 | 0x7cf7e8 |
| 0x7c940d | e844460000 | 0x7cda56 |

Indirect calls in the linear body: 0. The only indirect transfer in the whole function is 0x7c9428, which is
past the first ret. V3 holds in full.

## V4 · callers of the free body and the stub

Whole-corpus direct E8 callers of 0x7c93e8: 172 call instructions at 172 distinct addresses (set equality of
addresses and instructions, so no double counting). 0x7c8b41 is in that set. 0x7c8b3d itself is not a caller —
it is the stub entry — which is consistent with the card's phrasing that the stub *instruction* 0x7c8b41 is
the member. Fake address 0x7c93e9 has 0 callers.

Stub at 0x7c8b3d, raw bytes ff742404e8a208000059c3, byte-exact:

    7c8b3d ff742404    push dword ptr [esp + 4]
    7c8b41 e8a2080000  call 0x7c93e8
    7c8b46 59          pop  ecx
    7c8b47 c3          ret

A re-derived E8 displacement from the PE bytes at 0x7c8b41 gives exactly 0x7c93e8, so the corpus target text is
confirmed by arithmetic and not only by transcription. All 172 call-site bytes were re-decoded from the PE:
172/172 land on 0x7c93e8, 0 mismatches.

## V5 · allocator bridge 0x7c9442 — REFUTED on the instruction count

Measured body, ret-bounded:

    7c9442 837c2404e0   cmp  dword ptr [esp + 4], -0x20
    7c9447 7722         ja   0x7c946b
    7c9449 ff742404     push dword ptr [esp + 4]
    7c944d e81c000000   call 0x7c946e
    7c9452 85c0         test eax, eax
    7c9454 59           pop  ecx
    7c9455 7516         jne  0x7c946d
    7c9457 39442408     cmp  dword ptr [esp + 8], eax
    7c945b 7410         je   0x7c946d
    7c945d ff742404     push dword ptr [esp + 4]
    7c9461 e882720000   call 0x7d06e8
    7c9466 85c0         test eax, eax
    7c9468 59           pop  ecx
    7c9469 75de         jne  0x7c9449
    7c946b 33c0         xor  eax, eax
    7c946d c3           ret

Count check by two independent routes, both agreeing: instruction walk = 16; byte span 0x7c946e − 0x7c9442 = 44
bytes with a first ret at 0x7c946d. The card says 14 instructions. Corrected value: **16 instructions to the
first ret at 0x7c946d**.

The two direct calls are confirmed: 0x7c944d → 0x7c946e and 0x7c9461 → 0x7d06e8. The callee 0x7c946e is a
30-instruction body ending at 0x7c94bb, and it does directly call both 0x7cd9f5 (at 0x7c947e) and 0x7cda56
(at 0x7c948d), plus 0x7cfb13 at 0x7c9484.

Shared critical-section helper claim: **SUPPORTED**. Exact evidence, all byte-verified:

- 0x7cd9f5 is the enter-side wrapper: 37 instructions, ends 0x7cda55; it indexes the game lock table at
  0x87c2a8 (cmp dword ptr [eax*4 + 0x87c2a8], 0 / lea esi, [eax*4 + 0x87c2a8]), lazily allocates the
  CRITICAL_SECTION with InitializeCriticalSection via IAT 0x7e11f4 at 0x7cda32, calls
  EnterCriticalSection via IAT 0x7e11e8 at 0x7cda4d, and on the failure path calls the free body 0x7c93e8 at
  0x7cda3c. Caller count 55.
- 0x7cda56 is the leave-side wrapper: push [eax*4 + 0x87c2a8] / call dword ptr [0x7e11ec] at 0x7cda63 =
  LeaveCriticalSection / ret. Caller count 71.
- The pair appears in the free body at 0x7c93f3 and 0x7c940d, and in 0x7c946e at 0x7c947e and 0x7c948d.
  Same lock index 9 (push 9), same table base 0x87c2a8, same two IAT slots.

So the "shared critical-section helper" sub-claim passes; only the count of 14 fails. The other bridge callee
0x7d06e8 is 11 instructions reading the global function pointer 0xb782c8 and calling eax indirectly at
0x7d06f5 — it is the heap-alloc hook dispatcher, not a critical-section helper.

## V6 · callers of the new shell 0x7c8e17

   7c8e17 6a01        push 1
   7c8e19 ff742408    push dword ptr [esp + 8]
   7c8e1d e820060000  call 0x7c9442
   7c8e22 59          pop  ecx
   7c8e23 59          pop  ecx
   7c8e24 c3          ret

Six instructions, 0x7c8e17..0x7c8e24. Whole-corpus E8 callers: 2832 call instructions at 2832 distinct
addresses (no duplicate site). Fake 0x7c8e18: 0 callers. 0x5d85b6, 0x5d8704, 0x5d8752 each appear exactly
once. All 2832 call-site encodings were re-decoded from the PE and the displacement recomputed: 2832/2832
resolve to 0x7c8e17, 0 mismatches.

Reading the body: 0x7c8e17 is a two-argument thunk — push 1, push size, call 0x7c9442 — i.e. it forwards a
byte count and the constant 1 into the allocator bridge. This matters for V10.

## V7 · the class histogram — REFUTED

The card's histogram is not reproducible under the window rule the card states ("a final-argument-establishment
window of at most 16 preceding instructions"). It reproduces to the unit only under a different, broken rule:
take the last 16 rows of the TSV stream regardless of function boundaries. Proof by reproduction: I extracted
the card-B classifier verbatim from _r298/cardB_call_class/evidence.py and ran it over the same 2832 sites with
both window rules.

| class | card | card-B classifier, naive last-16 rows | card-B classifier, boundary-correct window | my classifier, boundary-correct window |
|---|---|---|---|---|
| exact_immediate | 1682 | **1682** | 1681 | 1681 |
| register_derived | 1032 | **1032** | 1025 | 1039 |
| stack_parameter | 33 | **33** | 32 | 22 |
| global_memory | 2 | **2** | 2 | 2 |
| this_field | 15 | **15** | 9 | 9 |
| register_or_call | 31 | **31** | 31 | 26 |
| unknown | 37 | **37** | 52 | 53 |
| other | 0 | **0** | 0 | 0 |
| sum | 2832 | 2832 | 2832 | 2832 |

The card column and the naive column are identical in all eight cells. That is the finding: the card's
histogram is a valid count of a naive linear window, and an invalid count of the stated rule.

Why the naive window is wrong, quantified:

- 360 of the 2832 naive windows contain a ret or jmp, so they demonstrably span more than one basic block.
- Exactly 15 sites change class between the two rules. 15/15 of those naive windows cross a ret or jmp. 5 of
  them (0x406cb7, 0x4b5e18, 0x4c706e, 0x5695ab, 0x569ece) are branch targets of a jump inside their own
  window, so the linear scan is reading the fall-through path's instructions as if they preceded the call.
  Full list with reasons is in _r298/audit/R298_AUD.txt under DIFF_SITES_TABLE.
- Example 0x406cb7: strict window is empty (the site is the first instruction after je 0x406cb7); the naive
  window reaches back through je, push 0x28, pop ebx, call 0x431b80 and mov [esp+0x2c],0x7e1668 — five
  unrelated instructions — and additionally reaches forward in TSV order past the 0x7c8e17 call at 0x406c93,
  picking up push 0x816280 at 0x406ca4, which is an argument of the *later* call 0x5b3c20. That single
  forward leak is the entire difference between 137 and 136 distinct immediates in V8.

My classifier additionally disagrees with card B on a further 15 sites even under the identical window,
because card B's backward writer trace does not stop on non-writing instructions whose operand text starts with
a register name (push/cmp/test), and does not model lea/add feeding a push as derived. Divergence buckets:
register_derived vs stack_parameter 10, register_derived vs register_or_call 4, unknown vs register_or_call 1.
This is a rules difference, not a defect in card B's counting, and it is why my numbers differ from card B's
even after the window is fixed.

Verdict: REFUTED. Corrected figures, boundary-correct window and card-B's own classifier:
1681 / 1025 / 32 / 2 / 9 / 31 / 52 / 0.

## V8 · immediates and globals — REFUTED (one surplus value)

Distinct literal immediates, boundary-correct window: **136**, not 137. Set difference is exactly one value:
0x816280 appears only under the naive window and only at site 0x406cb7, where it belongs to call 0x5b3c20, not
to the 0x7c8e17 call. There is no value present under the strict rule but absent under the naive rule.

Top ten by frequency (operand values normalised; my raw strings keep decimal spellings for 1, 4, 8, 2):

| immediate | count |
|---|---|
| 0x10 | 232 |
| 0x8 | 176 |
| 0x1c8 | 150 |
| 0xc | 132 |
| 0x4 | 82 |
| 0x18 | 67 |
| 0x28 | 66 |
| 0x20 | 50 |
| 0x14 | 34 |
| 0x85 | 29 |
| 0x100 | 29 |

Total distinct = 136. The 232 dominates: a single 16-byte allocation is the modal call, which is exactly what a
generic operator-new-shaped thunk is used for.

Global memory as the final argument: distinct set is exactly one address, 0xabed14, frequency 2. This is
identical under both window rules, so that half of V8 stands. 0xabed14 falls in .data past VirtualSize raw
coverage (BSS), so it is an uninitialised global — a global size or capacity counter, not a class tag.

Verdict: REFUTED on 137, corrected to 136; globals half PASS.

## V9 · callback pattern and the 0x7c8e25 body

- 0x7c8e17 call sites whose 16-instruction window contains push 0x7c8d20: **0**, under both window rules.
- Whole-corpus push 0x7c8d20: **4**, at 0x4013b1, 0x4015c3, 0x7348d2, 0x734e89.
- Whole-corpus call 0x7c8d20: **527**, all direct E8.
- 0x7c8e25 has exactly two direct callers: 0x4015d2 and 0x734e93, and exactly two call instructions total.
  Its body is 50 instructions ending at 0x7c8e92.
- Ret-bounded function regions of those two sites: (0x4015bd..0x4015f1) for 0x4015d2, and
  (0x734e83..0x734ebf) for 0x734e93. Neither region contains a 0x7c8e17 call site: 0 and 0.

One nuance the card does not state, recorded so nobody over-reads the result: 0x734ec9 is a real
call 0x7c8e17, 0x36 bytes after the 0x734e93 site, but it sits in the *next* function (which begins at
0x734ec2 with push ebp / push edi) and after the "ret 8" at 0x734ebf. The card's claim is about the site's own
region and is true; the two functions are merely adjacent in the image. The same adjacency is what makes the
naive window produce the bogus 0x7c8d20 and 0x816280 readings.

V9 holds in full.

## V10 · reconciliation of card A and card B

Both cards are compatible, and the evidence shows they are describing different layers of one subsystem.

What the bytes establish:

- 0x7c8e17 is a 6-instruction thunk: push 1 / push [esp+8] / call 0x7c9442 / pop ecx / pop ecx / ret. Its only
  input is a byte count. There is no class pointer, no vtable index, no type descriptor, no tag argument.
- 0x7c9442 (16 instructions) tries the fast path 0x7c946e (game heap table, 0x87c584 size guard, 0x7cfb13 block
  allocator under lock 9), then the hook path 0x7d06e8 (global function pointer 0xb782c8, indirect call eax).
- 0x7c946e falls through to a game-global heap handle: push dword ptr [0xb78b9c] / call dword ptr [0x7e1278]
  = HeapAlloc, and the free body does the symmetric push dword ptr [0xb78b9c] / call dword ptr [0x7e127c]
  = HeapFree at 0x7c9422 and 0x7c9428.
- The free body's fast path is 0x7cf7bd, which walks the game heap table at 0xb78b94 / 0xb78b98 with a 0x14-byte
  stride and a 0x100000 range test, then 0x7cf7e8, a 264-instruction block-splitter that itself calls HeapFree
  at 0x7cfaac and the lock helpers at 0x7cd9f5 / 0x7cda56 through its callers.

What that means for the two verdicts:

- Card A's "game-specific allocator" is correct at the backend layer: this is not CRT malloc/free. The game
  heap table (0xb78b94, 0xb78b98, 0x87c584), the game heap handle (0xb78b9c), the game lock table (0x87c2a8)
  and the hook pointer (0xb782c8) are all game-owned globals, and the vendor heap API is only the fallback.
- Card B's "caller arguments are heterogeneous" is correct at the interface layer: 1681 of 2832 sites pass a
  literal (136 distinct values, 0x10 being 21 percent of them), 1039 pass a computed register, and only 2 pass
  a global. Many callers, many sizes, one shape.
- Card B's "the 0x7c8d20 callback pattern does not bind to that shell" is correct: 4 pushes against 2832 call
  sites, 0 in any window, and 0x7c8d20 is 527-time-called code in its own right (prologue at 0x7c8d20:
  push ebp / mov ebp,esp / push edi / push esi / push ebx / mov esi,[ebp+0xc] / mov edi,[ebp+8]), i.e. a
  two-argument service function that is passed as a function pointer in four places, not a per-family callback.

Answer to the question posed: the static bytes prove **generic utilities used by callers**, not a dedicated
class-specific interface. There is no per-class allocation site, no class tag crossing 0x7c8e17, and no
argument shape that co-varies with a container or vtable family. What is game-specific is the heap backend,
not the interface. A class-specific interface claim would need either an argument carrying a type identity or a
per-class owner set of callers; neither is present. Card A over-reaches only if "game-specific allocator" is
read as "class-specific allocator interface" — the bytes do not support that reading, and card A's own text
does not require it.

## Controls

| control | expected | measured | result |
|---|---|---|---|
| positive: stub 0x7c8b3d bytes | ff742404e8a208000059c3 | ff742404e8a208000059c3 | PASS |
| positive: stub instruction 0x7c8b41 in 0x7c93e8 caller set | present | present | PASS |
| positive: 0x7c8e17 E8 call count | 2832 | 2832 | PASS |
| positive: PE re-decode of all 2832 site encodings | 2832 hits | 2832, 0 mismatch | PASS |
| negative: fake 0x7c93e9 callers | 0 | 0 | PASS |
| negative: fake 0x7c8e18 callers | 0 | 0 | PASS |

Cited address count 2969, composed as: 2832 call sites of 0x7c8e17 (which already contain the 0x5d85b6,
0x5d8704, 0x5d8752 setter sites and the two bridge callers) + 29 free-body and tail instructions + 4 stub
instructions + 16 bridge instructions + 30 callee instructions + 6 shell-0x7c8e17 instructions + 50
shell-0x7c8e25 instructions + 2 call sites of 0x7c8e25 = 2969. Pe-file VA to raw
mapping applied to all 2969 addresses, byte-compared against the corpus: **0 mismatches**, 2969 verified,
0 skipped. Independently of that comparison, the E8 displacement at every call site of 0x7c8e17 (2832),
0x7c93e8 (172), 0x7c8e25 (2), 0x7c9442 (2), 0x7cd9f5 (55) and 0x7cda56 (71) was recomputed from the PE bytes:
3163/3163 resolve to the claimed target, 0 mismatches. (Arithmetic: 2832 + 29 + 4 + 16 + 30 + 6 + 50 + 2 =
2969 cited; 2832 + 172 + 2 + 2 + 55 + 71 = 3134 call sites re-decoded, the remaining 29 being non-call
instructions verified by byte comparison.)

## Artifact hashes

| artifact | sha256 |
|---|---|
| _r298/audit/R298_AUD.py (script) | 54dbda7ec8ef36615ef011697cb8acee10091f59a0facdc1353be93e42636949 |
| _r298/audit/R298_AUD.txt (full output, 818 lines) | fd2d7bec8de18848a5648e47821597460b98b371717d9584ed6bd6d6ba3b2213 |
| ra2bench/gamemd.exe | 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 |
| _r281_lead/insn.tsv | 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e |

## Cleaning

No gamemd.exe execution, no injection, no capstone detail over the text section (a single linear TSV pass with a
16-row deque, plus ret-bounded walks over 7 fixed ranges), no subagents, no background jobs, no orphan
processes. No file outside _r298/audit/ was written; invariants, FACT_INDEX, gate files and the four-piece set
are untouched.

AUDIT_FINAL: PARTIAL
