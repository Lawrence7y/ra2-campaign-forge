R297AP EVIDENCE: writer caller in-edges and dispatch cross-body entry

Question 1: Do the three writers at 0x5bda40, 0x5bdf70 and 0x692290 each have exact decoded E8 in-edges from distinct caller bodies, or are the previously reported edges token-only or same-body artifacts?

Verdict Q1 H1. Each writer has exactly one exact decoded E8 rel32 in-edge, from three distinct source instructions in three different source bodies; the fake target 0x5bda41 has zero edges and the positive control 0x692293 into 0x6cfe20 has one edge. The 0x692290 caller is inside the 0x5bda40 writer body, so the sources are distinct but not all independent construction roots.

| target body | exact E8 source | source body (first-real-instruction convention) | cross body |
|---|---|---|---|
| 0x5bda40 | 0x40d195 | 0x40d190..0x40d1a5 | yes |
| 0x5bdf70 | 0x67e870 | 0x67e772..0x67e8c7 | yes |
| 0x692290 | 0x5bda43 | 0x5bda40..0x5bda75 (writer 0x5bda40 body itself) | yes |

The 0x692290 caller is inside the 0x5bda40 writer body, so this is a real cross-body call but indicates a serial writer-to-writer chain rather than three independent construction roots. Three distinct caller bodies and structural fingerprints were reported by card A; lead recomputation confirms three distinct decoded sources.

Question 2: Does any decoded edge from a different ret-bounded body enter dispatch bodies 0x6d1770 or 0x6d17b1, and do the two body conventions differ?

Verdict Q2 H1 under both conventions. The sole decoded incoming edge is rel8 jne at 0x6d1779 with bytes 7536, target 0x6d17b1. Under convention F (first real instruction after previous ret, nops excluded) its source body is 0x6d1770..0x6d17ae and the target body is 0x6d17b1..0x6d17ec, so it crosses the ret at 0x6d17ae. Under convention N (first row after previous ret including nops) the source body starts 0x6d176e and the edge remains cross-body. E8/E9/EB decoded edges into either body are zero; decoded edges into 0x6d1770 are zero. Fallthrough 0x6d17ae into 0x6d17b1 is suppressed because 0x6d17ae is ret; 0x6d176f into 0x6d1770 is a nop convention artifact under F. Fake target 0x6d1771 has zero decoded edges and zero operand token hits.

Corpus: _r281_lead/insn.tsv, sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 rows. Binary: ra2bench/gamemd.exe, sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, ImageBase 0x400000, PE reads only.

PE anchors (first 16 bytes): 0x5bda40 568bf1e848480d0033c0c70664197e00; 0x5bdf70 83ec3053558be956578b855c1100008d; 0x692290 568bf1e888db030033c0898648550000; 0x6d1779 7536a11cccb0008b048578cbb00085c0; 0x6d17ae c208003dc811000075378b0d1cccb000; 0x6d17b1 3dc811000075378b0d1cccb0008b048d.

Independent verification: lead rule-D script _r297ap/lead/lead_ruleD.py streams the corpus once and checks 17/17 PASS. Auditor task 1744 produced 10/10 PASS in _r297ap/audit/audit_out.txt; its numbers were not adopted on prose authority but match the lead recomputation. Executor task 1742 used 16 turns and 261 seconds, no OVERTIME; executor task 1743 used 6 turns and 286 seconds, no OVERTIME; auditor task 1744 used 15 turns and 274 seconds, no OVERTIME. Card B wrote under lead/next_re_20261117_r14/_r297ap/cardB and was copied into the top-level _r297ap/cardB after hash verification; hashes unchanged.

Artifacts: _r297ap/cardA/evidence.py, result.txt, SUMMARY_A.md; _r297ap/cardB/evidence.py, result.txt, SUMMARY_B.md; _r297ap/audit/audit_r297ap.py, audit_out.txt; _r297ap/lead/lead_ruleD.py, lead_ruleD.out. All LF, CR 0, zero backticks. No gamemd launch, no dynamic claim, no whole-text detail disassembly, no gate or FACT_INDEX edit, no meta-audit.
