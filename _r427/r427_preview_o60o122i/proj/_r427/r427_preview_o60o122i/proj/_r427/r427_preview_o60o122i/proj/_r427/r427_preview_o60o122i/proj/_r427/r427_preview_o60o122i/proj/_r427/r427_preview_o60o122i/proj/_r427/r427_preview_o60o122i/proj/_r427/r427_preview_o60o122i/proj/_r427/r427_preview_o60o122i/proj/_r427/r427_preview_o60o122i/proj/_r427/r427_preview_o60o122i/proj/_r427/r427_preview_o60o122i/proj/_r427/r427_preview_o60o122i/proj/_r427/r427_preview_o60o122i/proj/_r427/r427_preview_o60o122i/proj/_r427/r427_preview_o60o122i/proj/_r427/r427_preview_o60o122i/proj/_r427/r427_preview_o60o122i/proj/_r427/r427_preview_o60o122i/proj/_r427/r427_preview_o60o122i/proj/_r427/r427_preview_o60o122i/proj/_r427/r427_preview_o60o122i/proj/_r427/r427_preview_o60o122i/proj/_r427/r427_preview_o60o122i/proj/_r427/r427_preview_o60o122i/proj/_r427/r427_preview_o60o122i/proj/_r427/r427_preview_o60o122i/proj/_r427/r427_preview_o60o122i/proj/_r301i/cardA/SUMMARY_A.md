# R301I Card A static evidence summary

## Verdict

H2. Both comparisons decode to a read of the same global 0xb782c4, and both strict bodies use the same downstream flag-test helper 0x7d06e8, but only the first enclosing body belongs to the 0x7c9430 allocation chain. The second enclosing body has zero direct E8 calls to 0x7c9430, 0x7c9442 or 0x7c946e and zero exact operand hits on 0xb782c4 or 0xb782c8 except the comparison itself. The H1 requirement that both enclosing bodies belong to the allocation chain is therefore refuted. This is a static result only; no gamemd.exe launch was performed.

## Inputs and hashes

TSV path /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv
TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
TSV rows 1392706
PE path /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
Image base 0x400000
PE .text VA 0x401000, RVA 0x1000, file offset 0x1000, raw size 0x3e0000
evidence.py sha256 84b6e577194b93809aaff0816aca0e496dbff1ab3280c79473c7ca8c693f934a
result.txt sha256 50e4ef2dd785eec5c15a0310b2960123f11888f7ffc1d884bc3eadfc5ac5558c
result.txt size 42158 bytes, 570 lines, CR count 0, backtick count 0

## Bounded PE windows and decoded bytes

Window at 0x7d1059 maps to file offset 0x3d1059 in .text, delta 0x3d0059, inside the raw section. The 48-byte hex window is:
833dc482b70000741456e880f6ffff85c0590f8504ffffffe9f8feffff8bc75f5e5b5dc3566a09e870c9ffff8b74240c
Local capstone decode starts with:
0x7d1059 833dc482b70000 cmp dword ptr [0xb782c4], 0
0x7d1060 7414 je 0x7d1076
0x7d1062 56 push esi
0x7d1063 e880f6ffff call 0x7d06e8
The TSV row at 0x7d1059 has identical bytes and mnemonic.

Window at 0x7d33d5 maps to file offset 0x3d33d5 in .text, delta 0x3d23d5, inside the raw section. The 48-byte hex window is:
833dc482b70000741956e804d3ffff85c0597414eba9536a0057e8ec41000083c40c8bc75f5e5bc333c0ebf853576a02
Local capstone decode starts with:
0x7d33d5 833dc482b70000 cmp dword ptr [0xb782c4], 0
0x7d33dc 7419 je 0x7d33f7
0x7d33de 56 push esi
0x7d33df e804d3ffff call 0x7d06e8
The TSV row at 0x7d33d5 has identical bytes and mnemonic. The comparison bytes are not contradicted.

## Mandated windows

Window A is 0x7d1030 to the first ret at 0x7d107c. It has 30 rows and 77 summed bytes. Its only exact target-global hit is line 1370236 at 0x7d1059: cmp dword ptr [0xb782c4], 0, classified read. It has two direct E8 calls total, to 0x7cda56 at 0x7d1030 and 0x7d06e8 at 0x7d1063; it has zero calls to 0x7c9430, 0x7c9442 and 0x7c946e and zero write-backs to 0xb782c4 or 0xb782c8.

Window B is 0x7d32b0 to the first ret at 0x7d33fc. The first decoded row is 0x7d32b3, so the 0x7d32b0 to 0x7d32b2 span has no decoded row in the corpus. The window has 130 rows and 330 summed bytes. Its only exact target-global hit is line 1373440 at 0x7d33d5: cmp dword ptr [0xb782c4], 0, classified read. It has six direct E8 calls total, to 0x7c93e8, 0x7cd9f5, 0x7cfb13, 0x7cda56, 0x7d06e8 and 0x7d75e0; it has zero calls to 0x7c9430, 0x7c9442 and 0x7c946e and zero write-backs to 0xb782c4 or 0xb782c8.

## Strict enclosing function bodies

Body A starts at the prior ret boundary 0x7d0f44, has prologue at 0x7d0f45 and first ret at 0x7d107c. It has 125 rows and 312 summed bytes. It contains one exact 0xb782c4 hit at 0x7d1059, zero 0xb782c8 hits, zero write-backs to either global, one raw-rel32 E8 call to 0x7c9430 at 0x7d0f55 with bytes e8d684ffff, zero to 0x7c9442 and zero to 0x7c946e. The 0x7c9430 call is on the ebx null branch at 0x7d0f52; the flag comparison is on the later rolled allocation path at 0x7d1059.

Body B starts at the prior ret boundary 0x7d3373, has prologue at 0x7d3374 and first ret at 0x7d33fc. It has 54 rows and 137 summed bytes. It contains one exact 0xb782c4 hit at 0x7d33d5, zero 0xb782c8 hits, zero write-backs to either global, and zero raw-rel32 E8 calls to 0x7c9430, 0x7c9442 or 0x7c946e. Its allocation path uses the import call at 0x7d33c9 to dword ptr [0x7e1278] and also calls 0x7cd9f5, 0x7cfb13, 0x7cda56 and 0x7d75e0.

Both bodies call 0x7d06e8 after their zero tests. The TSV shows 0x7d06e8 beginning with a1c882b700, a read of 0xb782c8, followed by test eax, eax and an indirect call eax. This is a shared callback-style gate, not a direct call into the 0x7c9430 allocation wrapper. It does not rescue H1.

## Whole-corpus operand census

Exact operand token 0xb782c4 has 3 hits: line 1358427 at 0x7c9430, bytes ff35c482b700, push dword ptr [0xb782c4]; line 1370236 at 0x7d1059, bytes 833dc482b70000, cmp dword ptr [0xb782c4], 0; line 1373440 at 0x7d33d5, bytes 833dc482b70000, cmp dword ptr [0xb782c4], 0. All three are classified reads.

Exact operand token 0xb782c8 has 4 hits: 0x7d06ca mov esi, dword ptr [0xb782c8], read; 0x7d06d2 mov dword ptr [0xb782c8], eax, write; 0x7d06e2 mov eax, dword ptr [0xb782c8], read; 0x7d06e8 mov eax, dword ptr [0xb782c8], read. None of these four addresses is inside either strict enclosing body.

Fake operand tokens 0xb782c5 and 0xb782c9 each have zero exact hits.

## Raw-rel32 E8 edge controls

The recomputed raw-rel32 E8 in-edge counts are 54 for 0x7c9430, 2 for 0x7c9442 and 1 for 0x7c946e. The known R300H edge at 0x7c97a1 resolves to 0x7c9430. The strict body A call at 0x7d0f55 also resolves to 0x7c9430.

Decoded E8 in-edge counts for the comparison addresses themselves are zero for 0x7d1059 and 0x7d33d5. Fake entries 0x7d105a and 0x7d33d6 also have zero E8 in-edges. These comparison addresses are not call targets, so the zero counts are expected.

## Controls and constraints

Positive controls passed: 0xb782c4 at 0x7c9430, 0x7d1059 and 0x7d33d5 are all present in the census; both comparison bytes match their PE windows and TSV rows. Negative controls passed: fake tokens 0xb782c5 and 0xb782c9 have zero hits; fake entries 0x7d105a and 0x7d33d6 have zero E8 in-edges; result.txt has zero CR bytes and zero backticks. All emitted files use LF only. No whole-text detail disassembly, no gamemd.exe launch, no modification of R14_COMMON, LEAD_LOCK, LEDGER, STATUS_BOARD or BOARD_ARCHIVE.

## Execution accounting

Requested turns 80. The local session log showed 25 completed assistant turns immediately before this summary was written; the final delivery turn is therefore below the requested budget. One evidence.py draft failed on a token-capture group, was corrected, and the corrected script completed successfully in the one final evidence run. No orphan forensic process was left.
