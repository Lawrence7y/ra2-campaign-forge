# R297 Independent Audit - executor cards A and B

Role: auditor (hy4, static only). Target: ra2bench/gamemd.exe.
Method: one consolidated Python3 command; pefile for section map, capstone disasm_lite for broad decode, detail=True only on bounded windows. All facts recomputed from bytes; executor summaries not trusted.

## 0 Binary and corpus identity

- bin sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- bin size: 4825360 bytes
- ImageBase: 0x00400000
- PE sections: .text VA 0x00401000 VSZ 0x003df38d RAW 0x00001000 RSZ 0x003e0000; .rdata VA 0x007e1000 VSZ 0x00030074 RAW 0x003e1000 RSZ 0x0031000; .data VA 0x00812000 VSZ 0x00367be4 RAW 0x00412000 RSZ 0x0006c000; .rsrc VA 0x00b7a000; .detour VA 0x00b93000. These match card A section 1 and card B header.

## 1 Card A audit

### A1 E8 direct-call census to comparator 0x007d0f45

Raw byte scan over the whole file: for each 0xe8 at file offset i, target = (VA(next IP) + signed rel32) & 0xffffffff. Exactly three E8 instructions decode to 0x007d0f45, all in .text:

- 0x007c9745, bytes e8fb770000, rel32 30715
- 0x007daaba, bytes e88664ffff, rel32 -39802
- 0x007daae2, bytes e85e64ffff, rel32 -39842

A1 verdict: CONFIRMED. The census is exactly the claimed set; no fourth call site exists anywhere in the file, including non-.text sections.

### A2 decode from claimed entries; last conditional branch and argument setup

detail=True decode from C1 entry 0x007c9705 to the call: 28 instructions reach 0x007c9745; call bytes e8fb770000 target 0x7d0f45.

- Last conditional branch: 0x007c9733 jae 0x007c9772, bytes 733d (matches A).
- Final instructions: cmp eax,esi at 0x007c9731; jae at 0x007c9733; push edx at 0x007c9735; call 0x7d107d at 0x007c9736; add eax,0x10 at 0x007c973b; push eax at 0x007c973e; push dword ptr [0xb78bc0] at 0x007c973f; call 0x007d0f45 at 0x007c9745. Argument setup: eax from call 0x7d107d plus 0x10, and absolute global [0xb78bc0]; register immediates add esi,4 at 0x007c972e and add eax,0x10 at 0x007c973b.

detail=True decode from C2/C3 claimed entry 0x007daa39: one linear instruction stream reaches both calls; 61 instructions reach 0x007daaba and 73 reach 0x007daae2.

- C2 call at 0x007daaba, bytes e88664ffff, target 0x7d0f45. Last conditional branch: 0x007daaa4 je 0x007daab1, bytes 740b (matches A). Final instructions: je 0x007daaa4; mov eax,[edi+4]; inc esi; mov [edi],eax; add edi,4; jmp 0x007daaa1; mov eax,esi; shl eax,2; push eax; push dword ptr [ebp-4]; call 0x007d0f45. Argument setup: eax = esi<<2 and [ebp-4]; register immediates add edi,4 at 0x007daaac and shl eax,2 at 0x007daab3.
- C3 call at 0x007daae2, bytes e85e64ffff, target 0x7d0f45. Last conditional branch: 0x007daad5 jge 0x007daad9, bytes 7d02 (matches A). Final instructions: test ebx,ebx; jne 0x007dab4d; test esi,esi; jge 0x007daad9; neg esi; lea eax,[esi*4+8]; push eax; push edi; call 0x007d0f45. Argument setup: eax = esi*4+8 and edi; register immediates neg esi at 0x007daad7 and lea eax,[esi*4+8] at 0x007daad9.

Note: C2 and C3 share one claimed entry (0x7daa39) and one linear decode stream; C3's last conditional branch is the one nearest to C3 on that stream, with an intervening call-result test at 0x007daac0. A's statement that they are two branch arms of a single body rather than two separate bodies is consistent with the bytes, but the entry 0x007daa39 is only reachable by forward decodability; no prologue at 0x007daa39 was verified in this audit.

A2 verdict: CONFIRMED for all three stated branches and the described argument setup.

### A3 controls

- Positive 0x007cfbdf: bytes e838020000, capstone decodes call 0x007cfe1c (rel32 568). Followed by mov ebx,eax; test ebx,ebx. CONFIRMED.
- Negative 0x007daab5: bytes 0250ff75fce8; first instruction decodes as add dl, byte ptr [eax-1] (bytes 0250ff), not a call, and the leading byte is 0x02 not 0xe8. The E8 at offset +4 is the real call at 0x007daaba misaligned by four bytes. CONFIRMED.

## 2 Card B audit

### B1 raw LE32 hit counts

Byte-pattern census over the whole binary, replacing the low byte with 0x94/0x98/0x9c/0x9d and the upper three bytes with 8b b7 00:

- 0x00B78B94 pattern 948bb700: 16 raw hits, all in .text
- 0x00B78B98 pattern 988bb700: 13 raw hits, all in .text
- 0x00B78B9C pattern 9c8bb700: 17 raw hits, all in .text
- 0x00B78B9D pattern 9d8bb700: 0 raw hits

Total 46 raw hits, all in .text. B1 verdict: CONFIRMED.

### B2 decoded instruction census and the 155215 vs 1394186 discrepancy

A single linear disasm_lite call over .text from 0x00401000 stops at the first undecodable byte after 155215 instructions (last decoded at 0x0046D0FD, lea ecx,[ecx]). It never reaches the region containing any of the three globals (all raw hits lie at VA 0x007c9424 and above). This is the naive count 155215 named in the audit card.

A resynchronizing sweep that at each invalid byte advances one byte forward and re-runs disasm_lite yields 1394120 decoded instructions, last_end 0x007e0fff, 66 resynchronization iterations. Within that sweep, decoded operand text referencing the three globals occurs exactly 16 / 13 / 17 times for 0xB78B94 / 0xB78B98 / 0xB78B9C; decoded E8 calls to 0x007d0f45 are exactly the same three call sites as A1. ret-prefixed instructions: 31084; int3: 883; total 31967, matching card B's ret_int3_count=31967.

Executor card B reports insn_count=1394186, which is 66 higher than the independently measured 1394120. The difference equals exactly the number of resynchronization iterations (66). This strongly indicates the executor re-counted the resynchronization boundary instruction (for example advancing past the last successful instruction but continuing the chunk from its start, or double-counting the first instruction after each invalid-byte skip). The count difference does not affect any hash, classification, B1/B3 counts, or verdict: all three operand-reference counts and ret/int3 totals reproduce exactly.

Card B does not mention 155215 at all; it labels 1394186 as a "LINEAR DISASM LITE SWEEP". That label is misleading: no single linear sweep can produce that count, because the truly linear sweep stops at 155215 instructions. The audit card's framing ("155215 naive linear instructions and executor's 1394186") is consistent with this finding: 155215 is the naive linear result, 1394186 is the executor's resynchronized result with a 66-instruction boundary overcount.

B2 verdict: CONFIRMED for decoded global references (16/13/17) and for the call census; DISCREPANCY FOUND in the raw instruction total (1394186 reported vs 1394120 recomputed, delta 66 = resync boundary count).

### B3 raw hit classification and ret-bounded bodies

Using detail=True only on small windows containing each raw hit, every one of the 46 .text occurrences falls inside a decoded instruction whose operand references the target global as an absolute disp32 (for example cmp dword ptr [0xb78b94],ebx at 0x007cf6f0; mov eax,[0xb78b98] at 0x007cf745; dec dword ptr [0xb78b9c] at 0x007cfaa7). Independently classified: 46 CODE_REF, 0 DATA. This matches card B's classification.

Ret-bounded bodies derived from the resync sweep's ret addresses: 15 distinct bodies contain the 46 code references. The body set is (0x7c9416,0x7c942f), (0x7c946d,0x7c94bb), (0x7cf6b0,0x7cf6e8), (0x7cf6ec,0x7cf761), (0x7cf77e,0x7cf79b), (0x7cf79b,0x7cf7bc), (0x7cf7bc,0x7cf7e7), (0x7cf7e7,0x7cfb12), (0x7cfb12,0x7cfe1b), (0x7cfe1b,0x7cfecc), (0x7d02bd,0x7d038e), (0x7d038e,0x7d0680), (0x7d0f44,0x7d107c), (0x7d107c,0x7d10c1), (0x7d3373,0x7d33fc). This matches card B's distinct_bodies=15.

B3 verdict: CONFIRMED.

### B4 result-file hashes, line counts and byte sizes

Both files end with a newline; "lines" below is the number of newline characters, which equals the line count reported by each executor.

- card_a_result.md: bytes 15069, lines 241, whole-file sha256 378a0e65901fba8a56c444d31eddfdd7489e71c17f8ed65e4724263404f13269. Executor-reported line 239 hash fffcf0cf6f139826c71d35a0df7652d618c0d77e20b41815de7074cf50ee9235 recomputes as sha256 of the first 239 lines without trailing newline: MATCH. Executor-reported line 240 hash e314aded02f1ed0761c3029e83b58559efdae69e184661099f9c820b132da5c0 recomputes as sha256 of the first 240 lines without trailing newline: MATCH. The binary sha256 73201cc0...76476 reported inside card A also matches the recomputed binary hash. No mismatch.
- card_b_result.md: bytes 97765, lines 1552, whole-file sha256 cfc0e900b36aea0b6cb364a481c6429eb8bd2c11b864a22ecd5c37d99ac59d8c. Executor-reported hash f687a0f100cb85c097aa3b7c429a5565ed5810f1a0623d6e80f0542691552e41 recomputes as sha256 of the first 1551 lines without trailing newline: MATCH. The reported "lines=1551" is the hash-block line index (the hash line itself is line 1552); no mismatch.

B4 verdict: CONFIRMED. Every executor-reported self-hash is reproducible under the stated prefix convention. Note that the reported hashes are prefix hashes, not whole-file hashes; this is consistent across both cards and not an error.

## 3 Compact machine-readable block

AUDIT_R297 {
  BIN_SHA256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
  BIN_SIZE=4825360
  A1_CALLS=0x7c9745,0x7daaba,0x7daae2
  A1_N=3
  A1_STATUS=CONFIRMED
  A2_C1_LAST_JCC=0x7c9733_jae_0x7c9772_733d
  A2_C2_LAST_JCC=0x7daaa4_je_0x7daab1_740b
  A2_C3_LAST_JCC=0x7daad5_jge_0x7daad9_7d02
  A2_STATUS=CONFIRMED
  A3_POS=call_0x7cfe1c_e838020000
  A3_NEG=add_dl_byte_ptr_eax-1_0250ff
  A3_STATUS=CONFIRMED
  B1_RAW_94=16
  B1_RAW_98=13
  B1_RAW_9C=17
  B1_RAW_9D=0
  B1_STATUS=CONFIRMED
  B2_NAIVE_LINEAR=155215
  B2_RESYNC_AUDITOR=1394120
  B2_RESYNC_EXECUTOR=1394186
  B2_DELTA=66
  B2_OPERAND_REFS=16,13,17
  B2_CALLS=0x7c9745,0x7daaba,0x7daae2
  B2_RET=31084
  B2_INT3=883
  B2_RET_INT3=31967
  B2_STATUS=PARTIAL_DISCREPANCY
  B3_CODE_REF=46
  B3_DATA=0
  B3_RET_BODIES=15
  B3_STATUS=CONFIRMED
  B4_A_BYTES=15069
  B4_A_LINES=241
  B4_A_WHOLE_SHA=378a0e65901fba8a56c444d31eddfdd7489e71c17f8ed65e4724263404f13269
  B4_A_REPORTED_PREFIX_HASHES_MATCH=True
  B4_B_BYTES=97765
  B4_B_LINES=1552
  B4_B_WHOLE_SHA=cfc0e900b36aea0b6cb364a481c6429eb8bd2c11b864a22ecd5c37d99ac59d8c
  B4_B_REPORTED_PREFIX_HASHES_MATCH=True
  B4_STATUS=CONFIRMED
  OVERALL=CONFIRMED_WITH_ONE_B2_COUNT_DISCREPANCY
}

## 4 Findings

1. All substantive claims in card A are reproducible from bytes: the three-call census, the three last conditional branches, all argument-setup instructions, and both controls.
2. All substantive claims in card B are reproducible from bytes: the raw hit counts 16/13/17 and negative zero, the decoded operand-reference counts, the 46 CODE_REF / 0 DATA classification, and the 15 ret-bounded bodies. Card B's H2 verdict follows from these facts.
3. One discrepancy: card B reports 1394186 linear disasm_lite instructions, while an independent resynchronizing sweep counts 1394120 and a truly linear sweep counts 155215. The 66-instruction gap equals the number of resync boundaries found by the auditor and is consistent with boundary double-counting in the executor. It does not change any classification, count of globals, call census, or verdict, but the number 1394186 should not be quoted as a verified instruction total.
4. Both result files' self-reported hashes are reproducible prefix hashes; no file-content mismatch was found. The executor line-count convention (hash line index, one less than newline count) is consistent and not an error.
