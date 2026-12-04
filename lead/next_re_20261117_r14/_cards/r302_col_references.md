# R302 Card B: COL pointer decoded references

## Question
Do the four RTTI COL pointers 0x007FAFC0, 0x007FB160, 0x00804F10 and 0x00808180 receive immediate stores that accompany the observed vptr installations, or are they referenced only by static RTTI tables?

## Work
Run one Python script that outputs all evidence in one result.txt under _r302/cardB/. Use ra2bench/gamemd.exe, out/reverse/symbols.json and the decoded TSV at _r281_lead/insn.tsv. Do not start gamemd.exe. Do not use capstone detail mode over the whole text segment. Use bounded PE seeks and stream the TSV once. Do not run more than 80 turns.

## Required evidence
1. Compute sha256 for PE, symbols.json and TSV and count TSV decoded rows. Assert against known hashes PE 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, symbols 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688, TSV 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e and 1392706 rows.
2. In one TSV streaming pass, for each of the four COL VAs count operand-token mentions, count immediate-store instructions whose encoded displacement contains the VA, and count E8 or E9 rel32 decoded edges whose computed target equals the VA. Print every matching row with file line, address, bytes, mnemonic and operands.
3. Resolve each COL VA in symbols.json. Print the class record name, kind, type_descriptor_va, col_va, vtable_va, vfunc_count and bases. Confirm or refute that the four COLs belong to INoticeSink, INoticeSource, LoadProgressMgr and ProgressScreenClass respectively.
4. In the PE bytes, read 16 bytes at each COL VA and at COL-4. Report file offsets and exact hex bytes. Check whether COL-4 is a plausible type descriptor pointer in symbols.json.
5. For every immediate store found in step 2, recover the ret-bounded body with a hard cap of 64 instructions and 256 bytes and report whether the same body also writes a vptr immediate from the set 0x007E1FB4, 0x007E1FBC, 0x007ECF64 or 0x007F0064. Print instruction count, byte count and the vptr and COL store addresses.
6. Include plus-one negative controls at COL+1 for all four VAs. Also include fake-control rows with a plausible but unlisted COL VA of your choice and show zero hits. Report all controls as PASS or FAIL.
7. Self-test: result.txt must be LF only, contain zero CR, zero backticks and a final sha256 of all preceding bytes.

## Deliverable
Write _r302/cardB/SUMMARY_B.md with an H1 or H2 verdict where H1 means at least one code body writes a COL and matching vptr together and H2 means no such pairing exists. Include all numbers, controls and hashes. Report actual turn count. No dynamic claim and no whole-text detail disassembly.
