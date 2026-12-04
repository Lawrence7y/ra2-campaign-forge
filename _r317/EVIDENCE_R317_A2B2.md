# R317 A2/B2 EVIDENCE — gamemd.exe static: global writers and callee bodies

## Questions and discriminating observations

Q1 (Card A2): do static writers exist for the size global 0x87cba0 or the private-table bound globals 0x87cb98 and 0x87cb9c, or are these read-only on-disk constants?
Discriminator: H1 requires at least one decoded write row whose destination equals one of the three addresses, or a concrete pointer initializer in .data/.rdata; H2 means every decoded row is a reader and no initializer exists.

Q2 (Card B2): are 0x7c9430 and 0x7d0a20 an allocator and a block copy by their own strict-body semantics, or only labeled from call-site shape?
Discriminator: H1 for 0x7c9430 requires an in-body size-to-allocator call or heap-pointer return; H1 for 0x7d0a20 requires rep movsd or rep movsb with stack-argument setup. Overall H1 requires both.

Prior context: R317 established the copy-on-write guard at 0x7d4888/0x7d488d/0x7d4890, with size [0x87cba0], allocator call 0x7c9430, memcpy call 0x7d0a20 and count 0x87cba4 having three reads and zero writes.

## Corpus integrity (lead rule-D, one streaming pass + bounded pefile reads)

- insn.tsv sha256 = 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e MATCH
- gamemd.exe sha256 = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 MATCH
- symbols.json sha256 = 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 MATCH
- physical TSV rows = 1392706; malformed = 0; blank = 0
- image base = 0x400000; sections .text va 0x401000 vsize 0x3df38d, .rdata va 0x7e1000 vsize 0x30074, .data va 0x812000 vsize 0x367be4, .rsrc va 0xb7a000, .detour va 0xb93000
- token predicate self-test: 0x87cba0 does not match 0x87cba00, exact tokens do match; selftest_ok true

## Q1 — GLOBAL WRITERS: VERDICT H2 (lead rule-D, executor 1883, auditor 1885 concurred)

Exact-token counts across the whole TSV: 0x87cba0 = 2, 0x87cb98 = 4, 0x87cb9c = 4. Fake tokens 0x87cba1, 0x87cb99, 0x87cb9d = 0 each.

Decoded rows for 0x87cb98 (all mov reads):
    7d4b0f 8b0d98cb8700 mov ecx, dword ptr [0x87cb98]   func_start 0x7d4a10
    7d4b31 8b1598cb8700 mov edx, dword ptr [0x87cb98]   func_start 0x7d4a10
    7d5952 8b1598cb8700 mov edx, dword ptr [0x87cb98]   func_start 0x7d58f0
    7d5976 8b3d98cb8700 mov edi, dword ptr [0x87cb98]   func_start 0x7d58f0
Decoded rows for 0x87cb9c (all mov reads):
    7d4b15 a19ccb8700 mov eax, dword ptr [0x87cb9c]    func_start 0x7d4a10
    7d4b37 8b3d9ccb8700 mov edi, dword ptr [0x87cb9c]   func_start 0x7d4a10
    7d5958 8b0d9ccb8700 mov ecx, dword ptr [0x87cb9c]   func_start 0x7d58f0
    7d597c 8b1d9ccb8700 mov ebx, dword ptr [0x87cb9c]   func_start 0x7d58f0
Decoded rows for 0x87cba0 (both push reads):
    7d4892 ff35a0cb8700 push dword ptr [0x87cba0]       func_start 0x7d482c
    7d48a9 ff35a0cb8700 push dword ptr [0x87cba0]       func_start 0x7d482c

All ten rows are readers; zero decoded rows have a write mnemonic with destination equal to any of the three globals. Per-global verdict H2 for each.

Bounded PE reads of .data: 0x87cb98 dword 0x3, 0x87cb9c dword 0x7, 0x87cba0 dword 0x78, 0x87cba4 dword 0xa. The 0x78 size equals 10 records times 12 bytes, matching the count 0xa and the 12-byte record schema from R315. A 4-byte-aligned bounded scan of .data and .rdata for dwords exactly equal to 0x87cba0, 0x87cb98 or 0x87cb9c returned zero hits.

Controls POS-A1 PASS (0x87cba0 has two rows), POS-A2 PASS (0x87cb98 has four rows), NEG-A1 PASS (fake 0x87cba1 zero), NEG-A2 PASS (zero writers to 0x87cba0).

Not established: how these globals receive their on-disk constants at runtime; indirect or unaligned writers outside the TSV; writers in other loaded modules.

## Q2 — CALLEE BODIES: VERDICT H2 (lead rule-D, executor 1884, auditor 1885 concurred)

Strict body of 0x7c9430: function start 0x7c9430, first ret 0x7c9441, exactly six rows:
    7c9430 ff35c482b700 push dword ptr [0xb782c4]
    7c9436 ff742408     push dword ptr [esp + 8]
    7c943a e803000000   call 0x7c9442
    7c943f 59           pop ecx
    7c9440 59           pop ecx
    7c9441 c3           ret
It contains one call row to a resolved code address 0x7c9442, but no in-body size-to-allocator-import call and no heap-pointer return. The allocator behavior of the R317 guard is therefore a thin wrapper forwarding to 0x7c9442 and through global 0xb782c4; the heap call itself is outside this strict body. Per-callee verdict H2.

Strict body of 0x7d0a20: lead rule-D start 0x7d0a20, first ret 0x7d0b7e, 121 rows; executor chose function start 0x7d0a1d (three int3 padding rows) and reported 124 rows. Both agree on 4 rep movsd rows, first at 0x7d0a53 bytes f3a5, and on stack-argument setup: 0x7d0a25 mov esi,[ebp+0xc] source, 0x7d0a28 mov ecx,[ebp+0x10] size, 0x7d0a2b mov edi,[ebp+8] destination. This is a block copy by its own body semantics. Per-callee verdict H1.

Direct call xrefs across the whole TSV: 0x7c9430 = 54, 0x7d0a20 = 11. Fake 0x7c9431 = 0 operand rows. Fake 0x7d0a21 = 0 operand rows under the published exact-token operand predicate; executor 1884 reported a NEG-B1 FAIL because it counted the real decoded instruction at address 0x7d0a21 (mov ebp, esp, a mid-byte of the 0x7d0a20 body) rather than an operand token. Lead rule-D resolved this as a predicate artifact, not a control failure of the corpus.

Controls POS-B1 PASS (rep movsd at 0x7d0a53), POS-B2 PASS (call 0x7c943a to 0x7c9442), NEG-B1 PASS under the published operand-token predicate, NEG-B2 PASS (fake 0x7c9431 zero).

Overall Q2 verdict H2: the memcpy body is confirmed, but the allocator body is a thin thunk and does not meet the strict in-body semantic criterion.

## Subagent accounting

- Executor 1883 (free HY4 Flash Free): Card A2 global writers, VERDICT H2 with per-global H2, hit rows 2/4/4, writer rows 0/0/0, fake tokens zero, POINTER_INITIALIZERS data 0 rdata 0; all numbers match lead rule-D.
- Executor 1884 (free HY4 Flash Free): Card B2 callee bodies, VERDICT H2, 0x7c9430 H2 with 6-row thunk and 0x7d0a20 H1 with 124 rows and 4 rep movsd; NEG-B1 FAIL is an address-vs-operand predicate artifact resolved by lead rule-D.
- Auditor 1885 (free HY4 Flash Free): Q1 H2 with per-global H2, Q2 H2 with per-callee 0x7c9430 H2 and 0x7d0a20 H1, all eight controls PASS, all numbers matching lead rule-D; it independently refuted executor 1884 NEG-B1 as an operands-field count artifact.
- Lead rule-D: reproduced three hashes, 1392706 rows, all token counts, writer classification, xref counts, strict body counts 6/121, rep rows, aligned pointer scan, PE anchors, eight controls and self-test.


## Authoritative subagent accounting (from re-tool wait_subagents)

- Executor 1883 (work/cn:hy4flash-free): 10 turns, 2.12 min, no overtime, Q1 H2 delivered. Its evidence.py had a one-time pefile RVA correction before a single successful run; deliverables result.txt and SUMMARY.txt are LF only, zero CR, zero backticks.
- Executor 1884 (work/cn:hy4flash-free): 11 turns, 3.03 min, no overtime, Q2 H2 with per-callee 0x7c9430 H2 and 0x7d0a20 H1. It added that the true heap path continues 0x7c9442 to 0x7c946e to the import slot 0x7e1278, outside the published strict body.
- Auditor 1885 (work/cn:hy4flash-free): 18 turns, 9.65 min, OVERTIME against 8.0 min budget, Q1 H2 and Q2 H2 with all eight controls PASS. It refuted executor 1884 NEG-B1 as an address-field versus operands-field predicate artifact and corrected the 124-row body count to the 121-row strict body from the named start.
- Q2 overall verdict resolution: the auditor noted that a literal POS-control reading would give H1 because POS-B1 and POS-B2 both pass, while the semantic-label reading gives H2. The card defines H1 as requiring both strict bodies to contain their semantic rows, and 0x7c9430 has no in-body allocator call or heap-pointer return. The verdict is therefore H2; POS-B2 only checks that a resolved call exists, not that it is an allocator.

Scope: static evidence only; no gamemd launch, no whole-text detail disassembly, no dynamic values, no gate or FACT_INDEX change, no orphan processes.


## Lead addendum: allocator continuation at 0x7c9442 (static only)

The 0x7c9430 wrapper calls 0x7c9442, whose strict body from 0x7c9442 to ret 0x7c946d is a bounded retry allocator:
    7c9442 837c2404e0 cmp dword ptr [esp + 4], -0x20
    7c9447 7722       ja 0x7c946b
    7c9449 ff742404   push dword ptr [esp + 4]
    7c944d e81c000000 call 0x7c946e
    7c9452 85c0       test eax, eax
    7c9454 59         pop ecx
    7c9455 7516       jne 0x7c946d
    7c9457 39442408   cmp dword ptr [esp + 8], eax
    7c945b 7410       je 0x7c946d
    7c945d ff742404   push dword ptr [esp + 4]
    7c9461 e882720000 call 0x7d06e8
    7c9466 85c0       test eax, eax
    7c9468 59         pop ecx
    7c9469 75de       jne 0x7c9449
    7c946b 33c0       xor eax, eax
    7c946d c3         ret
The size threshold is -0x20 interpreted unsigned, so only blocks up to 32 bytes reach the small allocator. 0x7c946e compares the size against a free-list bound [0x87c584] and calls 0x7cd9f5 and 0x7cfb13; on allocation failure 0x7d06e8 is called and the loop retries. The global 0xb782c4 pushed by 0x7c9430 has exactly three decoded operand rows: the push at 0x7c9430 and zero-tests at 0x7d1059 and 0x7d33d5. This establishes the allocator as a bounded small-block retry path by decoded rows one call deeper, while keeping the Q2 verdict H2 under the strict in-body predicate.
