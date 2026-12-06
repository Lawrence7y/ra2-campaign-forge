R335 INDEPENDENT AUDIT - HEAP API NAMING AND CALLERS
Static-only recomputation, t628, family hy4.

EXECUTOR OUTPUTS
  _r335/a/result.txt : MISSING (no file present at audit time)
  _r335/b/result.txt : PRESENT
  Executor A cannot be audited; no A-claims exist to score. Executor B is scored
  item by item below. All values below were recomputed by _r335/audit/recompute.py
  (one streaming pass over insn.tsv, one pefile pass over gamemd.exe, no
  whole-text md.detail disassembly, no gamemd.exe launch, no runtime inference).

TURN ACCOUNTING
  Harness turns used by this audit: 10 (Bash x6: initial card read, exploratory
  forensic pass, recomputation run, body-walker patch, VA-extraction patch,
  + final hygiene check; Write x4: one failed, script, log-producing run included
  in Bash, AUDIT.md; plus this accounting correction). Requested budget: 80.
  OVERTIME: NO.

A1 CORPUS AND PE IDENTITY
  AGREE (B) corpus_sha256 = 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
  AGREE (B) pe_sha256     = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
  AGREE (B) physical rows = 1392706, parse failures = 0
  AGREE (B) image_base = 0x400000
  Recomputed physical_lines=1392706 parse_failures=0 parsed_rows=1392706.

A2 PE IMPORT ROWS (five card-highlighted VAs)
  AGREE (B) 0x7e1278 KERNEL32.dll HeapAlloc   ordinal=- raw16=0x0c70 off=0x3e1278
  AGREE (B) 0x7e1298 KERNEL32.dll HeapCreate  ordinal=- raw16=0x0ce2 off=0x3e1278->0x3e1298
  AGREE (B) 0x7e1190 KERNEL32.dll HeapDestroy ordinal=- raw16=0xff5c off=0x3e1190
  AGREE (B) 0x7e127c KERNEL32.dll HeapFree    ordinal=- raw16=0x0c64 off=0x3e127c
  AGREE (B) 0x7e1294 KERNEL32.dll VirtualAlloc ordinal=- raw16=0x0cfe off=0x3e1294
  All five names and raw16 values match. Note: B wrote 0x7e1298 off=0x3e1278 in
  one summary line but the full import block shows off=0x3e1298 (correct); the
  audit uses the correct offset.

A3 DECODED ROWS FOR STRICT BODIES
  Body 0x7cf77f (strict, first decoded ret):
    0x7cf77f 6840010000   push 0x140
    0x7cf784 6a00         push 0
    0x7cf786 ff359c8bb700 push dword ptr [0xb78b9c]
    0x7cf78c ff1578127e00 call dword ptr [0x7e1278] -> KERNEL32.dll!HeapAlloc
    0x7cf792 85c0         test eax, eax
    0x7cf794 a3988bb700   mov dword ptr [0xb78b98], eax
    0x7cf799 7501         jne 0x7cf79c
    0x7cf79b c3           ret
    exact_range=0x7cf77f..0x7cf79b, row_count=8.
  Body 0x7cf6b1 (strict, first decoded ret):
    0x7cf6b1 33c0         xor eax, eax
    0x7cf6b3 6a00         push 0
    0x7cf6b5 39442408     cmp dword ptr [esp + 8], eax
    0x7cf6b9 6800100000   push 0x1000
    0x7cf6be 0f94c0       sete al
    0x7cf6c1 50           push eax
    0x7cf6c2 ff1598127e00 call dword ptr [0x7e1298] -> KERNEL32.dll!HeapCreate
    0x7cf6c8 85c0         test eax, eax
    0x7cf6ca a39c8bb700   mov dword ptr [0xb78b9c], eax
    0x7cf6cf 7415         je 0x7cf6e6
    0x7cf6d1 e8a9000000   call 0x7cf77f
    0x7cf6d6 85c0         test eax, eax
    0x7cf6d8 750f         jne 0x7cf6e9
    0x7cf6da ff359c8bb700 push dword ptr [0xb78b9c]
    0x7cf6e0 ff1590117e00 call dword ptr [0x7e1190] -> KERNEL32.dll!HeapDestroy
    0x7cf6e6 33c0         xor eax, eax
    0x7cf6e8 c3           ret
    exact_range=0x7cf6b1..0x7cf6e8, row_count=17.
  AGREE (B, on annotations) 0x7cf78c -> HeapAlloc and 0x7cf6c2 -> HeapCreate
  are exact. DISAGREE (B, completeness): B's A3-style discussion does not list
  the 0x7cf6e0 call dword ptr [0x7e1190] -> HeapDestroy inside the strict
  0x7cf6b1 body; recomputation shows it at 0x7cf6e0 with bytes ff1590117e00.

A4 ALL DECODED OPERAND REFERENCES TO THE THREE IAT ADDRESSES
  0x7e1278:
    0x7c94b3 ff1578127e00 call dword ptr [0x7e1278] class=call api=HeapAlloc
    0x7cf78c ff1578127e00 call dword ptr [0x7e1278] class=call api=HeapAlloc
    0x7cfe78 ff1578127e00 call dword ptr [0x7e1278] class=call api=HeapAlloc
    0x7d0ffa ff1578127e00 call dword ptr [0x7e1278] class=call api=HeapAlloc
    0x7d33c9 ff1578127e00 call dword ptr [0x7e1278] class=call api=HeapAlloc
  0x7e1298:
    0x7cf6c2 ff1598127e00 call dword ptr [0x7e1298] class=call api=HeapCreate
  0x7e1190:
    0x7ac596 8b2d90117e00 mov ebp, dword ptr [0x7e1190] class=other api=HeapDestroy
    0x7c85ba ff2590117e00 jmp dword ptr [0x7e1190] class=jmp api=HeapDestroy
    0x7cf6e0 ff1590117e00 call dword ptr [0x7e1190] class=call api=HeapDestroy
    0x7cf759 ff1590117e00 call dword ptr [0x7e1190] class=call api=HeapDestroy
  AGREE (B) on the 0x7e1278 and 0x7e1298 call rows. DISAGREE (B) on total
  decoded references to the three VAs: recomputed 10 rows (5 + 1 + 4), of which
  8 are calls, 1 is a jmp and 1 is a mov. B enumerates only the calls in its
  call-list and omits the 0x7e1190 rows from its window count.

A5 STRICT RET-BOUNDED BODY CONTAINING 0x7cd885
  Two defensible strict definitions:
   (a) enclosing function from prologue 0x7cd80f:
       exact_range=0x7cd80f..0x7cd90b inclusive, row_count=81,
       indirect_call_rows=4 (0x7cd835 GetVersion, 0x7cd895 GetCommandLineA,
       0x7cd8c0 UNRESOLVED 0x7e1264, 0x7cd8e3 UNRESOLVED 0x7e1240),
       direct_call_targets=13 (0x7cf6b1, 0x7cd93c twice at 0x7cd874 and
       0x7cd885, 0x7d1386, 0x7d3164, 0x7d5dc6, 0x7d5b79, 0x7d5ac0, 0x7cbdaf,
       0x7d5a68, 0x6bb9a0, 0x7cbddc, 0x7d58f0),
       EAX writes=3 (0x7cd81e, 0x7cd8bc, 0x7cd8f8),
       ECX writes=5 (0x7cd845, 0x7cd847, 0x7cd856, 0x7cd8fb, 0x7cd8fd),
       displacement 0x50 rows=0, named-object-family matches=0.
   (b) strict tail from 0x7cd885 itself:
       exact_range=0x7cd885..0x7cd90b inclusive, row_count=44,
       indirect_call_rows=3 (0x7cd895, 0x7cd8c0, 0x7cd8e3),
       direct_call_targets=10 (0x7cd93c, 0x7d3164, 0x7d5dc6, 0x7d5b79,
       0x7d5ac0, 0x7cbdaf, 0x7d5a68, 0x6bb9a0, 0x7cbddc, 0x7d58f0),
       EAX writes=2 (0x7cd8bc lea eax,[ebp-0x5c], 0x7cd8f8 mov eax,[ebp-0x14]),
       ECX writes=2 (0x7cd8fb, 0x7cd8fd), displacement 0x50 rows=0.
  AGREE (B) on definition (a): range, row_count=81, 4 indirect calls, 13 direct
  calls, 0 displacement-0x50 rows. B's EAX/ECX write accounting is implicit
  rather than itemised; recomputed values are given above.
  EAX from 0x7cd93c: the call at 0x7cd885 returns EAX that is tested only at
  earlier sibling 0x7cd87f (a different call). In both body definitions there
  is NO store to a field at displacement 0x50 and NO named config/object-family
  path in the body. AGREE (B) strict conclusion.

B1 COMPLETE IMPORT WINDOW 0x7e1270..0x7e12ac AND DECODED CALLS
  Imports recomputed: 16 rows in the 0x7e1270..0x7e12ac window
  (0x7e1270 GetConsoleMode, 0x7e1274 GetTimeZoneInformation,
  0x7e1278 HeapAlloc, 0x7e127c HeapFree, 0x7e1280 GetCommandLineA,
  0x7e1284 GetLocalTime, 0x7e1288 GetVersion, 0x7e128c ReadConsoleInputA,
  0x7e1290 VirtualFree, 0x7e1294 VirtualAlloc, 0x7e1298 HeapCreate,
  0x7e129c IsBadWritePtr, 0x7e12a0 HeapSize, 0x7e12a4 HeapReAlloc,
  0x7e12a8 LCMapStringW, 0x7e12ac TlsSetValue). Plus 0x7e1190 HeapDestroy
  below the window. AGREE (B) all 17 import rows and raw16 values.
  Decoded operand references to the window: count=55, calls=35, others=20.
  The 35 call rows are exactly the 35 listed by B. AGREE (B) on count=35 and
  each listed row. However the 20 "other" rows include two call-class rows at
  0x7e1190 that B excluded (0x7cf6e0, 0x7cf759) because 0x7e1190 is out of
  window; and 0x7ac596 mov / 0x7c85ba jmp also reference 0x7e1190. If the
  card's "every decoded call row to any of those IAT VAs" is read to include
  0x7e1190, the correct count is 37 calls, not 35.

B2 FEATURE COMPARISON 0x7cd885 vs 0x7cd87a
  Both addresses lie in the same strict function 0x7cd80f..0x7cd90b (81 rows).
  AGREE (B): identical_range_and_rows=YES; displacement 0x50 rows=0 for both;
  indirect calls through IAT = 4; direct call targets = 13; named object family
  matches = 0. Recomputed features match B's list exactly.
  If one instead uses the strict tail from each address, 0x7cd885 tail is
  0x7cd885..0x7cd90b (44 rows, 3 indirect, 10 direct) while 0x7cd87a tail is
  0x7cd87a..0x7cd90b (39 rows, 3 indirect, 9 direct); the first direct call in
  0x7cd87a tail is 0x7d1386 rather than 0x7cd93c. This is a boundary nuance,
  not a contradiction of B, since B explicitly used the enclosing function.

B3 PE RAW ANCHORS (16 bytes at each VA via pefile RVA-to-offset)
  AGREE (B) 0x7e1278  off=0x3e1278 bytes=700c4100640c4100b20c4100960c4100
  AGREE (B) 0x7e1298  off=0x3e1298 bytes=e20c41001c0d41002c0d41000e0d4100
  AGREE (B) 0x7e1190  off=0x3e1190 bytes=5cff40006aff40007eff40009efb4000
  AGREE (B) 0x7cf78c  bytes=ff1578127e0085c0a3988bb7007501c3
  AGREE (B) 0x7cf6c2  bytes=ff1598127e0085c0a39c8bb7007415e8
  AGREE (B) 0x7cf6e0  bytes=ff1590117e0033c0c36a0158c35333db
  AGREE (B) 0x7cd885  bytes=e8b20000005933f68975fce8cf580000
  All seven anchors match byte-for-byte.

B4 VERDICT SUPPORT
  AGREE (B) A H2: the deciding rows are real. 0x7e1278 = HeapAlloc,
  0x7e1298 = HeapCreate, 0x7e1190 = HeapDestroy, with decoded calls at
  0x7cf78c (HeapAlloc) and 0x7cf6c2 (HeapCreate), plus 0x7cf6e0 and 0x7cf759
  (HeapDestroy). The API naming is confirmed by PE import table and raw
  thunk bytes, not by symbol guesswork.
  AGREE (B) B H2: the 0x7cd885 body has 0 displacement-0x50 references and
  no named config/object-family path; the stricter tail-body reading gives the
  same zero counts. No stronger classification is supported by the decoded
  rows: the only field-like stores are [0xb781...]/[0xb78b...]/[ebp-0x..],
  none at displacement 0x50, and the two 0x7cd93c direct calls consume an
  immediate 0x1c/0x10 rather than an EAX-derived field pointer.

H1 OUTPUT HYGIENE
  This audit file and recompute.py contain zero CR bytes and zero backticks.
  No output was written outside _r335/audit. Gate and FACT_INDEX files were
  not touched. gamemd.exe was not launched.

OVERALL
  Executor B's substantive verdict (H2 for both A and B) is SUPPORTED.
  Two completeness discrepancies were found: (1) B's decoded-call enumeration
  omits the 0x7e1190 HeapDestroy call rows at 0x7cf6e0 and 0x7cf759, and the
  mov/jmp rows at 0x7ac596/0x7c85ba; (2) B's "strict body" for 0x7cd885 is
  the whole enclosing function from 0x7cd80f (81 rows), not the tail from
  0x7cd885 (44 rows). Neither changes the verdict. Executor A was absent and
  could not be audited.
