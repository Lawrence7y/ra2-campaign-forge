# R297AK Audit Summary

## Verdict

OVERALL VERDICT: CONFIRMED

All five substantive claims in the lead adjudication were independently recomputed from raw 'insn.tsv' rows and bounded PE byte reads. Every claim passed; no gate, FACT_INDEX, or CR invariant was touched. gamemd.exe was not launched. No whole-.text detail disassembly was used.

## Source verification

- insn.tsv sha256 observed = expected = 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- gamemd.exe sha256 observed = expected = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- insn.tsv rows = 1392706; ret rows = 31082; decoded E8/E9 edges = 71538

Note: the card names the TSV as 'insn.tsv'; on this host the file actually lives at '_r281_lead/insn.tsv'. The sha256 matches the mandated value, so it is the correct source.

## Claim results

1. PASS. 34 non-stack 'mov byte ptr [base+0x2d], src' stores (base in eax/ecx/edi/edx/esi) form 30 distinct ret-bounded bodies; 16 of those bodies contain at least one immediate dword store with literal in 0x7e0000..0x810000. All 16 writer body starts and first vptr bytes are recorded in audit_result.txt.
2. PASS. Exact decoded E8/E9 in-edges: 0x723ea0 = 10, 0x723eb0 = 9. Fake targets 0x723ea1 and 0x723eb1 = 0 each. PE bytes at 0x723ea0 = 8b01c6412d01ff60 and at 0x723eb0 = 8b01c6412d00ff60, section .text.
3. PASS. The 19 direct call edges resolve to 12 distinct caller bodies; zero of them contain an immediate dword store of 0x7e195c, 0x7edfac, or 0x7f108c. Caller body 0x4b6c2c..0x4b9690 contains 18 wide-range vptr-like stores (first sites 0x4b6dd0, 0x4b6de2, 0x4b704f, 0x4b750e, 0x4b7587, 0x4b75c4), none of the three shared tables.
4. PASS. Ret-bounded body 0x723e9e..0x723f6a has 0 exact-start E8/E9 in-edges and 21 in-range decoded edges; 0x4b74a7 from body 0x4b6c2c is among them. PE bytes at 0x723e9e = 90908b01c6412d01, section .text.
5. PASS. Wide scope: 16 writers with local vptr plus 2 writers invoked from a vptr-bearing caller body in-range (0x4326be, 0x723e9e) = 18/30. Narrow scope: 0 of 12 wrapper caller bodies contain any of the three shared tables. The two scopes are different count definitions, not a factual contradiction; Card A H1 (wide) and Card B H2 (narrow) are both consistent with the raw data.

## Controls

- Positive: PE bytes at 0x40100a = e8f1600000, decoding to call 0x407100; TSV row 40100a e8f1600000 call 0x407100. PASS.
- Negative: PE byte at 0x6d024e = 8b; TSV row 6d024e 8bc5 mov eax, ebp. PASS.

## Method

audit.py reads insn.tsv in one streaming pass, retains only ret indices, 0x2d store rows, and decoded E8/E9 targets, and uses bounded PE seeks for the section table and byte anchors. Results are emitted once to audit_result.txt. The c5 caller-linked classification follows Card A's rule: only writer bodies without a local wide vptr are considered, and only vptr stores outside every writer body count toward the caller body.

## Output hygiene

- audit_result.txt: 143 lines, 7784 bytes, CR count 0, backtick count 0.
- All three final files are LF only with zero CR and zero backticks.

## Budget

Requested turns: 80. Actual turns used: 35.
