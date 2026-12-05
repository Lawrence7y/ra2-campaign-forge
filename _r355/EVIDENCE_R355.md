# R355 Static Evidence Ledger

Question A: are the R354 flagged-address candidate values at 0x7ca1e8, 0x7ca1f0, 0x7ca1fc and 0x7ca210 true PE-memory-derived branch targets that reach the release family?
Question B: do the four immediate-key call sites 0x4a4798, 0x52bbee, 0x52bc60 and 0x52bd08 of 0x7ca090 belong to one caller family with one post-call shape?

## Verdicts and distinguishing observations
- Card A task 2160, 19 of 80 requested turns, HY4 free, verdict H2: the true 4-byte and 8-byte PE-memory candidates are non-address data with no executable-section membership, no exact corpus row and zero release-family hits. The R354 value 0x68a is a defective two-byte derivation and is not a true candidate.
- Card B task 2161, 18 of 80 requested turns, HY4 free, verdict H2: the four sites split into two ret-bounded enclosing regions and two post-call shapes, so H1 single family is rejected.
- Auditor task 2162, 22 of 65 requested turns, deepseek short read-only cross-family, no overtime, CONFIRM 8 of 8; lead reran the auditor script and independently matched all eight PASS lines and both reported hashes.

## Card A exact facts
PE image base 0x400000, single executable section .text VA 0x1000 VSIZE 0x3df38d RAWPTR 0x1000 RAWSIZE 0x3e0000.
Corpus insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e physical rows 1392706.
PE gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
Flag table, all values read from PE raw bytes at VA minus image base:
0x7ca1e8 raw4 8b45085e value4 0x5e08458b inexec false corpus false; raw8 8b45085e5fc9c390 value8 0x90c3c95f5e08458b inexec false corpus false.
0x7ca1f0 raw4 8a068807 value4 0x0788068a inexec false corpus false; raw8 8a0688078b45085e value8 0x5e08458b0788068a inexec false corpus false.
0x7ca1fc raw4 8a068807 value4 0x0788068a inexec false corpus false; raw8 8a0688078a460188 value8 0x8801468a0788068a inexec false corpus false.
0x7ca210 raw4 8a068807 value4 0x0788068a inexec false corpus false; raw8 8a0688078a460188 value8 0x8801468a0788068a inexec false corpus false.
Independent lead recompute confirmed the R354 bad value 0x68a is struct.unpack H of bytes 8a06 at 0x7ca1f0; the true 4-byte value is 0x0788068a.
Control facts: 34 of 34 instruction-start bytes agree between PE and corpus; fake controls 4 of 4 pass; E8 calls to any in-section candidate zero; release-family hits zero; one real body reference 0x7ca0e4 jmp dword ptr [ecx*4 + 0x7ca1e8] is consistent with jump-table data, not a resolved target.

## Card B exact facts
Sites and raw E8 bytes: 0x4a4798 e8f3583200, 0x52bbee e89de42900, 0x52bc60 e82be42900, 0x52bd08 e883e32900; all decode to call 0x7ca090.
Region 1: 0x4a4772 to 0x4a4825 contains 0x4a4798 with key 0x89f990 and post-call shape test eax,eax then test edi,edi then je twice.
Region 2: 0x52bb94 to 0x52c409 contains 0x52bbee, 0x52bc60 and 0x52bd08 with keys 0x886380, 0x885780 and 0x885180, all with post-call shape jns +0x1a.
Distinct enclosing regions 2, distinct post-call shapes 2, IAT calls in emitted windows zero, PE and TSV bytes agree at all four sites, fake controls pass.

## Verification and hygiene
Lead recompute _r355/lead/lead_recompute.txt 36 of 36 PASS, verdict CONFIRM.
Auditor script _r355/audit/evidence.py sha256 f296d6256a9aeb2521395a5d00decc164ba69a340f99257b2be88f5917798a31 and result.txt sha256 809e7eead1218ed1dd19111bdf284e5fbcaafcf1a30fe826508d6e1f7e0d102d; 8 of 8 PASS on lead rerun.
No gamemd launch, no dynamic inference, no whole-text detail disassembly, no gate or FACT_INDEX edit, no orphan forensic process, all evidence files LF only with zero CR and zero backticks.
