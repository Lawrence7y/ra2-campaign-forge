R334 INDEPENDENT AUDIT - STATIC ONLY
Family hy4 / role auditor / provider magpie-anthropic / model work/cn:hy4flash-free

SCOPE AND METHOD
Recomputed every executor claim from primary evidence only: one streaming pass
over _r281_lead/insn.tsv (line by line, bounded memory, no whole-text md.detail
disassembly) and one pefile read of ra2bench/gamemd.exe. No gamemd.exe launch,
no runtime inference, no gate/FACT_INDEX edits. Audit script retained at
_r334/audit/audit_r334.py; raw recomputation at _r334/audit/recompute.txt.

HARNESS TURNS: 7 (this is the 7th assistant turn; 3 Bash turns, 2 Write turns,
2 Edit turns are within it). OVERTIME: NO. Requested 80, used 7. Note: one
early Bash and one early Python run were killed by OOM (exit 137) before
producing output; the bounded-memory rewrite succeeded on the first run.

=== A1 CORPUS / PE / COUNTS ===
corpus_sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
pe_sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
physical_rows 1392706
parse_failures 0
image_base 0x00400000
AGREE A1: executor A and executor B corpus sha256, PE sha256, physical row
count 1392706 and parse failures 0 all match independent recomputation.

=== A2 PE TABLE BYTES 0x87cba8 THROUGH 0x87cc38 ===
RVA-to-raw: .data section VAddr 0x412000 / RawPtr 0x412000; VA 0x87cba8 maps
to RVA 0x47cba8 and file offset 0x47cba8. Range is 0x90 bytes = 18 stride-8
entries plus the 8-byte sentinel at 0x87cc38. All .data:RAW_OK.
Entry bytes (index: VA : first dword : second dword):
 00 87cba8 02 7f9bec   01 87cbb0 08 7f9bc0   02 87cbb8 09 7f9b94
 03 87cbc0 0a 7f9b70   04 87cbc8 10 7f9b44   05 87cbd0 11 7f9b14
 06 87cbd8 12 7f9af0   07 87cbe0 13 7f9ac4   08 87cbe8 18 7f9a8c
 09 87cbf0 19 7f9a64   10 87cbf8 1a 7f9a2c   11 87cc00 1b 7f99f4
 12 87cc08 1c 7f99cc   13 87cc10 78 7f99bc   14 87cc18 79 7f99ac
 15 87cc20 7a 7f999c   16 87cc28 fc 822050   17 87cc30 ff 7f998c
 87cc38 sentinel 00000000 00000000
stride-8 index 12 value = 0x1c; second column pointer at that entry = 0x7f99cc.
NOTE: executor A printed an index12_stride4 line claiming 0x12 at 0x87cbd8;
that is index 6 under stride 8, not the requested stride-8 index 12. Its
CONFIRM_INDEX12_0x1c PASS and 0x7f99cc claim are nonetheless correct.
AGREE A2 on substance: stride-8 index 12 value 0x1c, pointer 0x7f99cc,
19 row boundaries (18 entries plus sentinel), all bytes match.

=== A3 DECODED OPERAND REFERENCES ===
All decoded operand references to 0x87cba8 (4):
 7d5f3f b8a8cb8700 mov eax, 0x87cba8
 7d5f59 3b96a8cb8700 cmp edx, dword ptr [esi + 0x87cba8]
 7d608a b8a8cb8700 mov eax, 0x87cba8
 7d60a3 3b88a8cb8700 cmp ecx, dword ptr [eax + 0x87cba8]
All decoded operand references to 0x87cc38 (2):
 7d5f4c 3d38cc8700 cmp eax, 0x87cc38
 7d6097 3d38cc8700 cmp eax, 0x87cc38
Total table VA references = 6, matching executor A.
Negative control fake address 0x87cb00: recomputation found 2 real decoded
operand references, NOT zero:
 7d515e 3b0500cb8700 cmp eax, dword ptr [0x87cb00]
 7d5258 a300cb8700 mov dword ptr [0x87cb00], eax
Rows whose instruction address equals 0x87cb00: 0 (distinct from operand refs).
Negative control fake value 0x7ffffff0: 0 operand references.
AGREE A3 on table references; DISAGREE A3 on executor A NEG1 claim: it printed
NEG_FAKE_ADDR_ZERO FAIL, which honestly reports the failure, so the honest
negative control is present. The fake address is not clean: it has two real
references, exactly at 0x7d515e and 0x7d5258 as the card anticipated.

=== A4 STRICT RET-BOUNDED BODY OF 0x7d5f31 ===
Previous ret boundary: 0x7d5f30 (c3 ret). Body decoded rows from 0x7d5f31
through first ret at 0x7d6083 inclusive: 100 rows. First row:
 7d5f31 55 push ebp
Table compare rows:
 7d5f4c 3d38cc8700 cmp eax, 0x87cc38
 7d5f59 3b96a8cb8700 cmp edx, dword ptr [esi + 0x87cba8]
Stride-8 walk rows: 7d5f3f mov eax,0x87cba8; 7d5f44 cmp edx,[eax];
7d5f48 add eax,8; 7d5f4b inc ecx; 7d5f4c cmp eax,0x87cc38; 7d5f51 jl.
AGREE A4: body first 0x7d5f31, last 0x7d6083, row count 100, table compare
rows exactly as executor A reported.

=== A5 CALL SITES INTO 0x7d1386 AND EAX REACHABILITY ===
Decoded direct call sites into 0x7d1386: exactly 1.
 7cd87a e8073b0000 call 0x7d1386
Enclosing body (previous ret 0x7cd80e): 0x7cd80f through 0x7cd90b, 81 rows.
Rows around site:
 7cd872 6a1c             push 0x1c
 7cd874 e8c3000000       call 0x7cd93c
 7cd879 59               pop ecx
 7cd87a e8073b0000       call 0x7d1386
No row between 0x7cd93c and 0x7cd87a moves EAX into ECX or pushes EAX as an
argument. 0x7cd879 pops into ECX from the pushed 0x1c, not from EAX.
AGREE A5: 1 call site, EAX from 0x7cd93c does NOT reach ECX or arguments at
0x7cd87a.

=== B1 STRICT RET-BOUNDED WRITER BODIES ===
Writer 0x7cf6ca: previous ret 0x7cf6b0; body 0x7cf6b1 through 0x7cf6e8
inclusive; 17 decoded rows; first 0x7cf6b1 xor eax,eax; last 0x7cf6e8 ret.
Writer 0x7cf778: previous ret 0x7cf775; body 0x7cf776 through 0x7cf77e
inclusive; 4 decoded rows; first 0x7cf776 push 1; last 0x7cf77e ret.
AGREE B1: first/last addresses and row counts match executor B exactly.

=== B2 DECODED CALLS IN BODIES / CALL SITES INTO BODIES ===
Body 0x7cf6b1: 3 call mnemonics:
 7cf6c2 ff1598127e00 call dword ptr [0x7e1298]   (indirect)
 7cf6d1 e8a9000000   call 0x7cf77f               (direct)
 7cf6e0 ff1590117e00 call dword ptr [0x7e1190]   (indirect)
Direct call targets inside body: 1 (0x7cf77f). Call sites into 0x7cf6b1: 1,
at 7cd868 e8441e0000 call 0x7cf6b1.
Body 0x7cf776: 0 call mnemonics, 0 direct targets, 0 call sites into it.
AGREE B2 on counts and rows.

=== B3 EAX BACKWARD WRITES AND GLOBAL REFERENCES ===
Writer 0x7cf6ca, global 0xb78b9c, store at 7cf6ca a39c8bb700 mov [0xb78b9c],eax.
Backward source analysis: the value in EAX at the store comes from the indirect
call at 7cf6c2 (call dword ptr [0x7e1298]); 7cf6c8 test eax,eax does not write
EAX. Body entry 7cf6b1 xor eax,eax and 7cf6be sete al precede that call and do
not determine the stored value. Executor B listed 7cf6b1 xor eax,eax as the
last EAX write, which is true only if call-return definitions are ignored.
Global refs in body: 0xb78b9c WRITE at 7cf6ca; 0xb78b9c READ at 7cf6da
(ff359c8bb700 push dword ptr [0xb78b9c]).
Writer 0x7cf778, global 0x87c584, store at 7cf778 a384c58700 mov [0x87c584],eax.
No EAX write before the store inside the strict body (entry 7cf776 push 1
does not write EAX); EAX is defined by the caller. Global ref: 0x87c584 WRITE
at 7cf778. 7cf77d pop eax occurs after the store, not before.
DISAGREE B3 (minor): executor B EAX backward trace is incomplete because it
omits the call-return EAX definition at 7cf6c2. This does not change its H3
verdict, but the stated "shared source same register same last write NO"
reasoning should cite the call-return origin explicitly.

=== B4 PE ANCHORS ===
0x0087c584 RVA 0x0047c584 .data RAW_OK f8 03 00 00 00 00 00 00 (dword 0x3f8)
0x00b78b9c RVA 0x00778b9c .data RAW_OOB (past SizeOfRawData; no file bytes)
0x007cf778 RVA 0x003cf778 .text RAW_OK a3 84 c5 87 00 58 c3 68
0x007cf6ca RVA 0x003cf6ca .text RAW_OK a3 9c 8b b7 00 74 15 e8
Body entry 0x7cf6b1 RVA 0x003cf6b1 .text RAW_OK 33 c0 6a 00 39 44 24 08
Body entry 0x7cf776 RVA 0x003cf776 .text RAW_OK 6a 01 a3 84 c5 87 00 58
Fake 0x7ffffff4 RVA 0x7fbffff4 NO_SECTION RAW unavailable.
AGREE B4: all six anchors and the fake control match executor B.

=== B5 VERDICT SUPPORT ===
Q1 H2 supported. Recomputed evidence: table base load at 7d5f3f, end compare
at 7d5f4c, size-class compare at 7d5f59, stride-8 walk at 7d5f44/7d5f48,
PE index-12 value 0x1c with pointer 0x7f99cc, and a single call site into
0x7d1386 where 0x7cd872 pushes 0x1c as an argument and 0x7cd879 pops cleanup
into ECX. EAX from 0x7cd93c is not consumed as ECX or argument. Numeric
size classes paired with string pointers, no allocator-chain symbol mapping.
AGREE B5 Q1 H2.

Q2 H3 supported at the threshold stated by executor B: no named allocator or
configuration call target in the strict bodies, no shared source same register
same last write, plain store test FAIL. However, a stronger static
classification exists for the direct call target 0x7cf77f.
Exact decoded rows:
 7cf6d1 e8a9000000 call 0x7cf77f
 7cf77f 6840010000 push 0x140
 7cf784 6a00        push 0
 7cf786 ff359c8bb700 push dword ptr [0xb78b9c]
 7cf78c ff1578127e00 call dword ptr [0x7e1278]
Reason: 0x7cf77f reads the same global 0xb78b9c that writer 0x7cf6ca stores,
and passes it with constants 0x140 and 0 to an indirect API at 0x7e1278. This
is a global-state-consuming API wrapper (a named-API-shaped call path in
behavior), not an anonymous allocator/config call. It strengthens Q2 toward
a shared-global coupling classification, but statically it still does not name
an allocator or configuration API, so H3 remains the defensible verdict under
the executor's stated rules.
AGREE B5 Q2 H3 with the stronger 0x7cf77f classification noted.

=== H1 OUTPUT HYGIENE ===
Executor A result.txt: CR 0, backtick 0, non-ASCII 0.
Executor B result.txt: CR 0, backtick 0, non-ASCII 0.
Audit files written only under _r334/audit: AUDIT.md, audit_r334.py,
recompute.txt, recompute.stderr (empty). No writes to R14_COMMON, LEAD_LOCK,
LEDGER, STATUS_BOARD, BOARD_ARCHIVE, gate or FACT_INDEX files.

=== SUMMARY OF VERDICTS ===
AGREE A1, AGREE A2 (substance; note index12_stride4 label discrepancy),
AGREE A3 table refs with honest negative-control FAIL for 0x87cb00,
AGREE A4, AGREE A5, AGREE B1, AGREE B2,
DISAGREE B3 minor (call-return EAX definition omitted),
AGREE B4, AGREE B5 with stronger 0x7cf77f classification,
H1 hygiene PASS.
Overall: executor outputs are reliable for the verdicts; the auditor found no
fatal discrepancy. Requested turns 80, actual turns 7, OVERTIME NO.
