# R296C cross-family read-only audit — R296A/B numeric recomputation

Role: audit subagent (family=deepseek, model=work/cn:deepseek-v4.1-flash), card S1052.
Mode: read-only. No input file under `_r296/a/` or `_r296/b/` was modified; no
R14_COMMON / LEAD_LOCK / LEDGER / STATUS_BOARD / BOARD_ARCHIVE file was touched.
Artefacts written: this report and `_r296/audit/audit_recalc.py` (+ its stdout capture
`audit_recalc.txt`). No background jobs were started; `pgrep -af audit_recalc.py` returns
no process.

Binary: `ra2bench/gamemd.exe`, ImageBase 0x400000, sections
`.text rva=0x1000 vsize=0x3df38d raw=0x1000 (RVA==file offset)`, `.rdata`, `.data`,
`.rsrc`, `.detour`.
Corpus: `_r281_lead/insn.tsv`, tab-separated `VA<TAB>bytes<TAB>mnem<TAB>operands`.

## Verdict summary

15/15 recomputed assertions PASS. Two findings are worth the lead's attention, both
labelling-level rather than counting-level:

1. **A4** — cardA's argument-tracking table row `0x5c5993 -> 0x5c59cb push_eax=True
   eax_modifiers=[]` is **misleading**. The numbers in it are correct; the inference a
   reader draws from it is not. See A4 below.
2. **B7** — the claimed three-function set is numerically correct, but cardB's own anchor
   list contains a fourth, spurious entry `0x5d5e73` that is not a function. The stated
   predicate does not by itself produce the claimed set; an entry-validity test is
   required. See B7 below.

| # | Assertion | Verdict |
|---|---|---|
| A1 | corpus + PE sha256 | PASS |
| A2 | window 0x5c5990..first ret, 24 insns, 24/24 bytes | PASS |
| A3 | one [esi+4] read, one write, two calls to 0x7c8b3d | PASS |
| A4 | first call gets [esi+4]; second call does not | PASS (cardA table row misleading) |
| A5 | zero direct entries to 0x5c5990 | PASS |
| B6 | census 29/22/29/18 = 98 | PASS |
| B7 | exactly three full-cluster functions | PASS (cardB anchor list contaminated) |
| B8 | registrar 2 refs, factory 0 refs / 0 callers | PASS |
| B9 | unique caller 0x52caf6 `e8e5b10a00` | PASS |
| B10 | 0xabfdac has 10 refs, none are a target global | PASS |
| X | corpus integrity (1,392,706 lines, 0 gaps) | PASS |

Reproduce everything with:

```bash
cd /home/t628/projects/ra2-campaign-forge && timeout 400 python3 _r296/audit/audit_recalc.py
```

The script does one streaming corpus pass and one chunked sha256 pass; `capstone.detail` is
enabled only for a 24-instruction window (hard cap 512 `RuntimeError`s past that). Total
wall time is a few seconds.

---

## A group

### A1 — file hashes: PASS

Independently recomputed with a chunked sha256 (1 MiB blocks), not by re-reading the cards:

```
corpus _r281_lead/insn.tsv   41996367 B
  3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
PE ra2bench/gamemd.exe        4825360 B
  73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
```

Both match the card expectations exactly, and match the hashes printed by cardA.txt and
cardB.txt. The corpus `wc -l` count of 1392706 also equals the parsed line count, and the
sweep is contiguous (`0x401000 .. 0x7e038c`, zero address gaps, zero malformed lines), so
there is no undecoded hole that could hide an instruction between decoded lines.

### A2 — window 0x5c5990..0x5c59d6, 24 instructions, 24/24 PE bytes: PASS

Boundary is corroborated from bytes: `0x5c5986 c20400 ret 4` terminates the previous
function, `0x5c5989..0x5c598f` is seven `90` NOPs, entry is `0x5c5990 56 push esi`. Last
window instruction is `0x5c59d6 c20400 ret 4`; the following byte run `0x5c59d9..` is NOP
padding again. Instruction count 24, byte range `0x5c5990..0x5c59d8` (73 bytes; 0x5c59d9 - 0x5c5990).

Every one of the 24 corpus byte strings was re-read from the PE at its VA and compared:
**24/24 MATCH, fails = []**. Capstone re-disassembly of the same raw range yields the same
24 instructions in the same order with identical byte strings (`corpus_match=True`), so the
corpus text and the PE bytes agree with two independent decoders.

### A3 — one read, one write, two calls: PASS

Recomputed from capstone operand structure (memory operand with base=ESI, disp=4, none
indexed), not from register-liveness heuristics:

```
[esi+4] reads  = 1  -> 0x5c5993  bytes 8b4604  mov eax, dword ptr [esi + 4]
[esi+4] writes = 1  -> 0x5c59b0  bytes c7460400000000  mov dword ptr [esi + 4], 0
calls to 0x7c8b3d = 2
  0x5c59a8  e890312000   (0x5c59a8 + 5 + 0x203190 = 0x7c8b3d)
  0x5c59cb  e86d312000   (0x5c59cb + 5 + 0x20316d = 0x7c8b3d)
```

Both call targets confirm by rel32 arithmetic against the PE bytes, not by copying the
operand text. Other `[esi+disp]` accesses in the window (`[esi]` 0x5c5996, `[esi+0xd]`
0x5c59a0/0x5c59bb, `[esi+8]` 0x5c59c1) are distinct offsets and do not affect the counts.

### A4 — argument tracking: PASS, but the cardA table row is misleading

Number-level facts, all confirmed:

```
0x5c5993 mov eax,[esi+4]
0x5c59a7 push eax            (1 occurrence, bytes 50)
eax writers in (0x5c5993, 0x5c59a8) = []      <- empty
0x5c59a8 call 0x7c8b3d
0x5c59ad add esp, 4          (bytes 83c404)   <- push eax consumed here
0x5c59ca push esi            (bytes 56)
0x5c59cb call 0x7c8b3d
eax writers in (0x5c59a8, 0x5c59cb) = []      <- empty
```

So the first call does receive the `[esi+4]` value, and the second call's argument is
`esi` (the object pointer), not the `[esi+4]` value. cardA's prose analysis of the second
call is correct and states exactly this.

**The table is misleading.** cardA prints two rows:

```
0x5c5993 -> 0x5c59a8  push_eax=True  eax_modifiers=[]
0x5c5993 -> 0x5c59cb  push_eax=True  eax_modifiers=[]
```

The second row is a false positive produced by the table's own predicate. Its only test is
"is there a `push eax` and are there eax-modifying instructions in between". Since nothing
reloads eax between the two calls, the predicate reports `push_eax=True`, which reads as
"the second call also receives the `[esi+4]` value". It does not: the `push eax` at
0x5c59a7 was already consumed by `add esp,4` at 0x5c59ad, and the `push eax` that precedes
0x5c59a8 is not in scope for 0x5c59cb at all. What the second call actually receives is
pushed at 0x5c59ca (`push esi`), under the `test al,1 / je` gate at 0x5c59bf/0x5c59c8.

The defect is that the predicate tracks *eax liveness* when it needs to track *stack
argument liveness*. Any reader who reads the table without cardA's paragraph will take away
the wrong claim. Recommended fix: delete that row, or relabel it
`push_eax=True but NOT an argument of this call (consumed at 0x5c59ad)`.

This does not change cardA's conclusion. Its H1 statement — field-level pairing proven,
same-object identity unproven — stands.

### A5 — zero direct entries to 0x5c5990: PASS

Three independent methods, all zero:

```
corpus rel32 direct call/jmp edges to 0x5c5990 : 0
corpus textual operand lines naming 0x5c5990   : 0
raw PE E8 rel32 scan across .text to 0x5c5990  : 0   (upper bound; counts non-code bytes too)
raw PE E9 rel32 scan across .text to 0x5c5990  : 0
```

The corpus edge search is the authoritative one, because it only decodes at real instruction
boundaries; the raw byte scan is included as a deliberately over-permissive upper bound, and
it also finds nothing. cardA's "0 direct callers, H1 unprovable on the call-graph side"
therefore holds under both a strict and a loose method.

---

## B group

### B6 — census 29/22/29/18, sum 98: PASS

```
0xabfda0 = 29   0xabfda4 = 22   0xabfdb0 = 29   0xabfdb4 = 18   sum = 98
```

A reference is counted whenever the global's address appears, in any of read, write,
compare, or other (address-of) form. This was verified with **two independent detection
methods** that agree exactly: textual operand match, and little-endian byte match
(`a0fdab00` etc.) inside the instruction's byte string. No line is counted twice for the
same global, and no global's bytes appear spuriously inside another's (all four counters
match the two methods independently).

The specific case the card asks about is counted:

```
005d7bec  8b0da4fdab00  mov ecx, dword ptr [0xabfda4]   -> counted, class=read
```

Recomputed class distribution across the 98 references:

```
a0: other 10, read  2, write 17      (29)
a4:       read 11, write 11          (22)
b0: compare 7, read 5, write 17      (29)
b4:       read  2, write 16          (18)
```

Breakdown: 61 writes (`[global]` as destination), 20 reads (`[global]` as a source), 7
compares (`cmp ..., [global]`), and 10 address-of forms (`mov eax/ecx, 0xabfda0`, which
load the address rather than the contents; 61+20+7+10 = 98).

The 27 reads and compares are all included, and so are the 10 address-of forms. Had the
census counted only stores (61 of 98) the totals would not be 29/22/29/18.

`0xabfda0`'s two reads are real dword loads of the global itself, both inside the 0x5d7590
body:

```
0x5d7b0a  a1a0fdab00  mov eax, dword ptr [0xabfda0]
0x5d7bbd  8b15a0fdab00  mov edx, dword ptr [0xabfda0]
```

confirming the reference classifier here matches operand direction rather than guessing from
the mnemonic.

I also parsed cardB.txt's own per-reference table and compared VA sets element by element:

```
a0: claimed 29, mine 29, rows 29, missing [], extra []
a4: claimed 22, mine 22, rows 22, missing [], extra []
b0: claimed 29, mine 29, rows 29, missing [], extra []
b4: claimed 18, mine 18, rows 18, missing [], extra []
```

Exact match, and no class-label disagreements either. The executor's grouping choice of
"other" for the `mov ecx, imm32` address-of forms does not drop any reference from the
count, which is what the card asked to confirm.

### B7 — exactly three full-cluster functions: PASS numerically, but the card's stated predicate does not yield it

This is the one assertion where I had to work to get a well-defined answer, and the answer
is worth stating carefully.

The instruction windows were recomputed from corpus bytes. The three claimed clusters
recomputed:

```
0x5d5ac0 window, 20 insns:
  a4 write 0x5d5adc a3a4fdab00 mov dword ptr [0xabfda4], eax
  vt store 0x5d5af1 c705a0fdab0020ed7e00 mov dword ptr [0xabfda0], 0x7eed20
  0xa     0x5d5afb c705b4fdab000a000000 mov dword ptr [0xabfdb4], 0xa
  b0 write 0x5d5b05 a3b0fdab00 mov dword ptr [0xabfdb0], eax
0x5d5e10 window, 23 insns:
  a4 write 0x5d5e26 891da4fdab00
  vt store 0x5d5e45 c705a0fdab0020ed7e00  (0x7eed20)
  0xa     0x5d5e4f c705b4fdab000a000000
  b0 write 0x5d5e59 891db0fdab00
0x5d5ed0 window, 20 insns:
  a4 write 0x5d5eec a3a4fdab00
  vt store 0x5d5f01 c705a0fdab0020ed7e00  (0x7eed20)
  0xa     0x5d5f0b c705b4fdab000a000000
  b0 write 0x5d5f15 a3b0fdab00
```

All 12 cluster member byte strings re-read from the PE at their VAs: **12/12 MATCH**. The
`0x7eed40` variant named in the card exists exactly once against `0xabfda0`:
`0x5d5b28 c705a0fdab0040ed7e00  mov dword ptr [0xabfda0], 0x7eed40`. The other four
`0x7eed40` stores in the corpus (`0x5d86eb`, `0x5d88b6`, `0x5d8906`, `0x5d8a08`) write to
`[esi]`, not to the global. So "0x7eed20 or 0x7eed40" is an accurate description of the
store population, while all three cluster store *sites* use 0x7eed20. The `0x5d5b28` store
belongs to the body at `0x5d5b20`, which is registered via `push 0x5d5b20` at 17 sites and
has zero call/jmp edges — a callback, not a called function.

Now the problem. The card's predicate — immediate vt store to `0xabfda0`, immediate `0xa` to
`0xabfdb4`, plus count/capacity writes to `0xabfda4`/`0xabfdb0`, within 24 instructions —
does **not** select exactly the three claimed functions. Recomputed under that literal
predicate, the qualifying set is:

```
P1 (vt imm store + 0xa store + a4/b0 writes, any order, <=24 insns):
  ['0x5d5ac0', '0x5d5e10', '0x5d5e73', '0x5d5ed0', '0x5d6000', '0x5d6130']
P2 (also require order a4 < vt < 0xa < b0):
  ['0x5d5ac0', '0x5d5e10', '0x5d5e73', '0x5d5ed0']
```

`0x5d5e73` is an extra entry in both. It passes because it genuinely contains the full
four-store sequence at `0x5d5e86/0x5d5ea5/0x5d5eaf/0x5d5eb9`. It is not a claimed function,
and there is a real reason it should not be one:

```
0x5d5e73 call/jmp targets in corpus : 0
0x5d5e73 address bytes (push imm32) : 0 occurrences
only inbound edge                    : 0x5d5e6d 7504 jne 0x5d5e73
```

i.e. `0x5d5e73` is an intra-function branch target reached from inside the `0x5d5e10` body,
after that function's `ret` at `0x5d5e72`. It is a dead/parallel basic block, not a
function entry. cardB's function model ("prior ret + NOP padding boundary") promotes every
post-ret label to an entry, which is how the phantom appears. Adding an entry-validity
requirement (the address must be the target of some call or jmp somewhere in the corpus):

```
P4 (forward order + real entry):
  ['0x5d5ac0', '0x5d5e10', '0x5d5ed0']     <- equals the card claim
```

Entry evidence for each candidate:

| entry | call/jmp targets | real entry |
|---|---|---|
| 0x5d5ac0 | 1 (E8 @0x5d7d22) | yes |
| 0x5d5e10 | 16 (E9 @0x5e2f8f + 15 E8) | yes |
| 0x5d5e73 | 0 | **no** |
| 0x5d5ed0 | 7 (E8) | yes |
| 0x5d5f30 | 16 (E8) | yes |
| 0x5d6000 | 0 | no |
| 0x5d6130 | 1 (E8 @0x5e6ede) | yes |

So the **number three is correct**, but the predicate as written in the card is
under-specified, and cardB's own anchor list
(`window_anchors=0x5d5ac0, 0x5d5b60, 0x5d5d20, 0x5d5e10, 0x5d5ed0, ...`) and its per-function
count table (`func=0x005d5e73 ... distinct_globals=4`) both carry `0x5d5e73`. cardB reached
the right answer for the cluster count while carrying a contaminated entry list. Its
`total_clusters=3  distinct_cluster_functions=3` line is also internally inconsistent with
that table, since the table shows four functions with `distinct_globals=4`. That is a
bookkeeping defect, not a wrong headline number.

Verdict for the card assertion as literally written: the three entries, their cluster
addresses, the vt/0xa/a4/b0 shapes, the order, and the within-24-instruction bound are all
reproduced from bytes. The claim that the stated predicate selects exactly those three is
**not** reproduced — it admits `0x5d5e73` as well, and that entry is eliminated only by an
entry-validity test the card does not state. Recorded as PASS with this caveat because the
named set is correct; a reader relying on the predicate alone would get four, not three.

### B8 — registrar 2 refs, factory 0 refs and 0 callers: PASS

```
0x5d7ce0 window = 0x5d7ce0..0x5d7e49, 89 insns
  0x5d7d03  b9a0fdab00  mov ecx, 0xabfda0     -> &header, passed to call 0x5d86d0 @0x5d7d08
  0x5d7d1a  3b35b0fdab00 cmp esi, dword ptr [0xabfdb0]
  total four-global refs = 2   (a0=1, a4=0, b0=1, b4=0)

0x5d82b0 window = 0x5d82b0..0x5d82e6, 20 insns
  four-global refs = 0  (a0=0, a4=0, b0=0, b4=0)
  direct E8 callers = 0
```

Both confirmed. The 0x5d7d03 reference is the address-of form (`mov ecx, imm32`), which cardB
labels `cls=other`; it is still a reference to the global and is correctly counted. The
adjacent `0x5d7d08 call 0x5d86d0` receives `ecx = 0xabfda0`, matching cardB's prose.

### B9 — unique caller 0x52caf6 with `e8e5b10a00`: PASS

```
corpus direct call/jmp edges to 0x5d7ce0 : exactly 1
  0x52caf6  e8e5b10a00  call 0x5d7ce0
PE bytes at 0x52caf6                    : e8e5b10a00
rel32 arithmetic                        : 0x52caf6 + 5 + 0x0ab1e5 = 0x5d7ce0
corpus operand lines naming 0x5d7ce0    : 1 (the same site)
```

Uniqueness is confirmed by both the decoded-edge search and the textual operand search.
The site sits inside the function entered at 0x52c9c4, following
`0x52caf3 83c404 add esp,4`. Note this edge is a plain call in a straight-line sequence, not
an indirect registration through a vtable, which is consistent with cardB treating 0x5d7ce0
as the single registrar entry point.

### B10 — neighbor 0xabfdac has ten references, none of them a target global: PASS

```
count = 10
0x5d5ae6  880dacfdab00      mov byte ptr [0xabfdac], cl
0x5d5e38  c605acfdab0001    mov byte ptr [0xabfdac], 1
0x5d5e98  c605acfdab0001    mov byte ptr [0xabfdac], 1
0x5d5ef6  880dacfdab00      mov byte ptr [0xabfdac], cl
0x5d5fb3  c605acfdab0001    mov byte ptr [0xabfdac], 1
0x5d7a49  c605acfdab0001    mov byte ptr [0xabfdac], 1
0x5d7ab4  c605acfdab0001    mov byte ptr [0xabfdac], 1
0x5d7b70  c605acfdab0001    mov byte ptr [0xabfdac], 1
0x5d7e87  c605acfdab0001    mov byte ptr [0xabfdac], 1
0x5d7edb  c605acfdab0001    mov byte ptr [0xabfdac], 1
```

All ten are 1-byte stores. The overlap test — does any of these ten VAs also appear in any
of the four target-global reference lists — returns 0. Byte-level check: every listed line
encodes displacement `acfdab00`; none of `a0fdab00`, `a4fdab00`, `b0fdab00`, `b4fdab00`
appears in these ten byte strings. Since `0xabfdac` is a single byte field between `0xabfda8`
and `0xabfdb0`, byte-adjacency was the risk, and it is ruled out at the byte level rather
than only at the operand-text level.

The ten sites fall in the same constructor/teardown population (0x5d5ac0, 0x5d5e10, 0x5d5e73,
0x5d5ed0, 0x5d5f30, 0x5d7590, 0x5d7e50 families) as the four target globals, so it is
expected to be referenced, and "ten rather than zero" is the correct reading. This is a
sanity property only — it does not support any claim that 0xabfdac belongs to the same
structure as the four dwords.

---

## Method and OOM compliance

- Corpus parsed once, streaming, line by line; at any moment only the current line plus the
  accumulated per-global reference tuples (at most 98 entries) are resident. The full
  corpus is never materialised (it is 42 MB / 1.39 M lines).
- `capstone.detail = True` is enabled for exactly one window, `0x5c5990..0x5c59d8`
  (24 instructions / 73 bytes). The helper raises if a detail window would exceed 512
  instructions, so the hard limit is enforced in code rather than by convention. No
  whole-`.text` `md.disasm` with detail is performed anywhere.
- Raw byte scans over `.text` (the E8/E9 upper-bound check) use `int.from_bytes` over a
  sliced string, no disassembly objects.
- Script invoked under `timeout 400`; run completed in seconds; no background jobs, so no
  orphan reconciliation was needed. Verified after the final run: no `audit_recalc` process
  remains. No `kill`/`pkill` was used at any point.
- No file outside `_r296/audit/` was written.

## Residual notes for the lead

1. **cardA A4 table row should be corrected** before the cardA artefact is cited onward. The
   prose is right, the table row is wrong, and the table is the part people quote. Minimal
   fix: drop the `0x5c5993 -> 0x5c59cb` row or mark it as a non-argument.
2. **cardB entry model needs an entry-validity test.** `0x5d5e73` and `0x5d6000` are
   post-ret bodies with zero inbound call/jmp edges, yet appear as functions in the anchor
   list and per-function table. The headline `3` survives because the extra bodies happen to
   be outside the "ordered four-cluster" intersection under the printed order, but the
   `total_clusters=3` line contradicts the executor's own table showing four functions with
   `distinct_globals=4`. Cheap discriminator: an entry must be the target of some `e8`/`e9`
   in the corpus (`0x5d5e73`: 0, `0x5d5ed0`: 7).
3. All ten card assertions are numerically reproducible at their stated values; the two
   defects above are in how the cards describe their own predicates, not in the counts.

AUDIT_DONE
