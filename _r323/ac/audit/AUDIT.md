# R323AC AUDIT REPORT

Role: audit. Family: hy4. Independent read-only cross-check of card A and card B.
No executor script was executed or modified. No gamemd.exe process was launched.
All checks were performed by streaming the raw TSV, out/reverse/symbols.json and ra2bench/gamemd.exe with independent Python code.

## Audited file hashes (sha256)

3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e  _r281_lead/insn.tsv
73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476  ra2bench/gamemd.exe
4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688  out/reverse/symbols.json
8814b44727b6e447960cad44be62544a99e38c395cc008f64837c905cc0878d4  _r323/ac/cardA/evidence.py
42fd64fff5de9716caecda1e673711fb5d479682b29de4e6f0b11b52c3ba76a2  _r323/ac/cardA/result.txt
03a1bfe0be21e1cc2782b4410d9b1267f137ce93bba9cc38f3e16b4e9b9423f4  _r323/ac/cardA/SUMMARY_A.md
682d642300923f8379fdf41d4f56ad8a9cb96ebcc998cf65b931fe4023c6fe97  _r323/ac/cardB/evidence.py
83f5719e8c5626adafff834d790582b7a8b477aeb1cb92baed0b0bdfd8ea62c5  _r323/ac/cardB/result.txt
6c287bf333895142ae24a7dc2181267d498614412f1e227dbd7a8c85c8c66c39  _r323/ac/cardB/SUMMARY_B.md

## Claim verdicts

A1 AGREE. _r323/ac/cardA/SUMMARY_A.md:5 and _r323/ac/cardA/result.txt:25-35 report strict body decoded row counts 0x7d482c=105, 0x7d4975=57, 0x7d58f0=102 and strict vptr-write candidate rows zero. Independent streaming recount from _r281_lead/insn.tsv reproduced 105, 57, 102 decoded rows, zero vptr-write candidates in each body, and a first ret boundary in each body.

A2 AGREE. _r323/ac/cardA/SUMMARY_A.md:7-12 and _r323/ac/cardA/result.txt:31,36,190,192,274,280,4608,4609 report strict global-ref rows 7, strict address-ref rows 84, strict vptr named hits zero and strict ref named hits zero. Independent recount reproduced global-ref rows 3+0+4=7 and address-ref rows 39+15+30=84 across the three strict bodies. The RTTI tie section reports strict_vptr_named_count=0 and strict_ref_named_count=0; no strict-body operand value had a spec-token symbol name.

A3 AGREE. _r323/ac/cardA/SUMMARY_A.md:10,13,19,3 and _r323/ac/cardA/result.txt:419,4605,4610 report symbol_matches=4174, indirect named symbol addresses=1285, PE string matches zero, verdict H3. Independent replay of the collect_symbols logic over out/reverse/symbols.json produced 4174 matched records and 1285 spec-token named addresses outside strict bodies. The verdict logic in _r323/ac/cardA/evidence.py:463-468 selects H3 when indirect named candidates exist but no strict-body named tie exists; this matches the reported verdict. PE string scan with the same descriptor window produced zero matches.

A4 AGREE. _r323/ac/cardA/SUMMARY_A.md:22,24,36 and _r323/ac/cardA/result.txt:5124-5131 report that fake addresses 0x7d482d and 0x7d58f1 each have one decoded TSV row and that the prior 0x120 note is absent from the raw PE anchor. Independent exact-address scan of _r281_lead/insn.tsv found 0x7d482d at TSV address 0x7d482d with operands "ebp, esp" and 0x7d58f1 at TSV address 0x7d58f1 with operands "ebp, esp"; the other three fake addresses had zero rows. PE bytes at file offset 0x47cb90 read 00000008 00000000 00000003 00000007 00000078 0000000a 00000002 007f9bec ...; neither 0x120 nor little-endian bytes 20 01 00 00 are present in the first 64 bytes, so the factual note is correct.

B1 AGREE. _r323/ac/cardB/SUMMARY_B.md:27 and _r323/ac/cardB/result.txt:27-36 report three esi writes at 0x66d547, 0x671e41 and 0x671e86, all decoded rows. Independent scan found exactly these three rows in the strict body: 0x66d547 mov esi, ecx, 0x671e41 add esi, 0x1800, 0x671e86 pop esi. Each address is a decoded TSV row.

B2 AGREE. _r323/ac/cardB/SUMMARY_B.md:9,22-24,26 and _r323/ac/cardB/result.txt:43-74 report zero indirect call or jmp rows, one incoming edge per tail block, and writer dominance of all three tail blocks. Independent CFG recomputation using the same leader and edge rules produced 1012 blocks, 1166 edges, 1012 reachable blocks, 1 exit edge, zero indirect call/jmp rows, and writer block 0 at 0x66d52a. Tail 0x66fe06 and 0x66fe0c share block 661 with one incoming edge from block 660 and dominator set size 282 containing the writer; tail 0x66fe26 is block 662 with one incoming edge from block 661 and dominator set size 283 containing the writer.

B3 AGREE. _r323/ac/cardB/SUMMARY_B.md:46-48 and _r323/ac/cardB/result.txt:28-30,85-87 report that the literal P2 assertion failed because 0x66fe06 reads [esi+0x13ec] rather than [esi+0x13e8]. Independent exact-row scan confirms 0x66fe06 bytes 8b8eec130000 with operands "ecx, dword ptr [esi + 0x13ec]" and 0x66fe0c bytes 8b96e8130000 with operands "edx, dword ptr [esi + 0x13e8]". The exact operand rows are as reported.

B4 AGREE. _r323/ac/cardB/SUMMARY_B.md:56-62 and _r323/ac/cardA/result.txt:5-21 report corpus and PE hashes. The six cardA and cardB output files (cardA/evidence.py, cardA/result.txt, cardA/SUMMARY_A.md, cardB/evidence.py, cardB/result.txt, cardB/SUMMARY_B.md) each have zero CR bytes and zero backtick bytes. Reported corpus sha256 3677ef4c... and PE sha256 73201cc0... match the raw _r281_lead/insn.tsv and ra2bench/gamemd.exe files exactly.

## Summary

Counts: 8 AGREE, 0 DISAGREE, 0 UNSUPPORTED.
All non-AGREE pointers: none.
