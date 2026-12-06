# R329 Q2 Field 50 Writes Summary B

Task ID: r329_q2_field50_writes
Role: executor
Family: hy4
Provider: magpie-anthropic
Model: work/cn:hy4flash-free

## Verdict

H1.

Both bounded record-array writer families reach their field 0x50 store base from the same object pointer through an exact decoded register copy. Family 1 uses the load at 0x7d4b26, mov edx, dword ptr [esi + 0x50], and writes through dword ptr [edx + eax - 4] at 0x7d4b2c. Family 2 uses the load at 0x7d596b, mov edi, dword ptr [esi + 0x50], and writes through dword ptr [ecx + edi - 4] at 0x7d5971. In both cases the index comes from the record-array globals 0x87cb98 and 0x87cb9c through a 12-byte stride computation. No redefinition of the propagated base register occurs between its load and the store, and no call or ret crosses that straight decoded sequence.

## Evidence groups

1. Corpus and PE controls passed. The TSV SHA256 is 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, row count is 1392706, and parse failures are 0. The PE SHA256 is 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, image base is 0x400000, and both hash checks match. The section table is emitted in result.txt.

2. The whole-corpus exact displacement scan emits 2501 rows with a memory operand whose final numeric displacement is 0x50. Four fall inside the two owner windows: two pushes of [esi + 0x50] and the two provenance loads listed below. No owner-window store has a literal [reg + 0x50] destination. The two actual field 0x50 store effects are the 12-byte record-array clears at 0x7d4b2c and 0x7d5971, reached via the propagated base registers.

3. Whole-corpus exact dword ptr [ecx + 0x50] loads are 67, with 0 inside the owner windows. The relevant owner-window object-field rows are push dword ptr [esi + 0x50] at 0x7d4a75 and 0x7d58fd, plus mov edx, dword ptr [esi + 0x50] at 0x7d4b26 and mov edi, dword ptr [esi + 0x50] at 0x7d596b. The decoded register-copy inventory inside the windows is emitted in result.txt.

4. Backward slices resolve two reaching-definition sets. For 0x7d4b2c, edx comes from [esi + 0x50] at 0x7d4b26, while eax comes from [0x87cb98] + [0x87cb9c], lea scale by 3, shl by 2, add 0xc, then store at [edx + eax - 4]. For 0x7d5971, edi comes from [esi + 0x50] at 0x7d596b, while ecx comes from the same two globals and 12-byte stride computation, then stores at [ecx + edi - 4]. Earlier calls establish esi but do not redefine the propagated base register between its load and store.

5. Forward consistency confirms no intervening redefinition of edx between 0x7d4b26 and 0x7d4b2c, and no intervening redefinition of edi between 0x7d596b and 0x7d5971. The later reloads at 0x7d4b31 and 0x7d5976 occur after their stores. The pushes at 0x7d4a75 and 0x7d58fd cross calls but are argument pushes, not the stored base registers.

6. Relative order is 0x7d4b2c, then 0x7d4b46, then 0x7d5971. The recorded reads of global 0x87cba4 at 0x7d4b96 and 0x7d5a32 each occur once.

7. PE anchors with 32 raw bytes and file offsets are emitted for every cited row. All cited anchors map to .text with file offset equal to VA minus 0x3d0000.

8. Controls passed. Positive rows 0x7d4b2c bytes 836402fc00, 0x7d4b46 bytes 890f, and 0x7d5971 bytes 836439fc00 match exactly. Fake addresses 0x7d4b2d, 0x7d4b47 and 0x7d5972 are absent. Negative tokens 0x87cb99, 0x87cb9d and 0x87cba5 have zero exact operand-token hits. Generated evidence files have zero CR bytes and zero backquote bytes.

## Deliverables

- /home/t628/projects/ra2-campaign-forge/_r329/b/evidence.py
- /home/t628/projects/ra2-campaign-forge/_r329/b/result.txt
- /home/t628/projects/ra2-campaign-forge/_r329/b/SUMMARY_B.md
