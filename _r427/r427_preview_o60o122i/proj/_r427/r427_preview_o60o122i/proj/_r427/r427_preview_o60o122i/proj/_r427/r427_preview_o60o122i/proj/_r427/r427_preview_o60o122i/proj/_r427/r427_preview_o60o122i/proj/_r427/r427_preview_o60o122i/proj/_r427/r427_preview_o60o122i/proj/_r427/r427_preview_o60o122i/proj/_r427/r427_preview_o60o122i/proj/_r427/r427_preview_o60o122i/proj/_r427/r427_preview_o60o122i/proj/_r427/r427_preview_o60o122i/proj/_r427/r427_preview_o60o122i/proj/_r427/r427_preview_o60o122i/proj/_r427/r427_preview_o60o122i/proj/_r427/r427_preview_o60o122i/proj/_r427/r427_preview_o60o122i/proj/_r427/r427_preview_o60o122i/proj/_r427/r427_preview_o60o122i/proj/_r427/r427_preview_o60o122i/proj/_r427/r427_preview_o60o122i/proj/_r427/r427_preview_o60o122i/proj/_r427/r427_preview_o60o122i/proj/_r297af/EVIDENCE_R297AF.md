# R297AF Static Binary Evidence - global publication and external vtable bodies

## Questions and discriminators

Q1: does any static consumer of global 0xac4b80 use the published pointer as an installer-layout object base, with offset 0x5518 or the three vtables 0x7e1fbc, 0x7edfac, 0x7edfb4? H1 requires such a field or vtable access inside a read body; H2 publication-only requires all readers to be guarded by null or equality checks and to have no such layout access.

Q2: are the six external immediate-write sites independent constructors of the same three-vtable layout? H1 requires all six bodies to share the three-vtable set and write offsets 0x5518/0x5518/0x0; H2 requires them to split into different vtable families or write offsets.

## Provenance and controls

Binary ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476. Corpus _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e with 1392706 rows and zero duplicate addresses. Image base 0x400000. Positive control: bytes e8f1600000 at 0x40100a decode to call 0x407100. Negative control: byte at 0x6d024e is 0x8b, not c3. Both PASS. Static only; no gamemd launch, no whole-text detail disassembly, no gate or FACT_INDEX edit, no meta-audit topic.

## Result A: H2 publication-only, no layout consumer found

Insn.tsv and raw PE bytes agree on exactly three direct references to 0xac4b80: write at 0x637060 with bytes 890d804bac00, and reads at 0x6379ec and 0x637a80 with bytes 8b0d804bac00. The writer decodes as mov dword ptr [0xac4b80], ecx; both readers decode as mov ecx, dword ptr [0xac4b80].

Reader body (0x6379b3, 0x637a01] has 29 rows. Its first real instruction after four nops is at 0x6379b8, mov al, byte ptr [0xac4ca0]; after the read, 0x6379f2 is test ecx, ecx and the sole direct call is 0x6379e7 call 0x750920, followed by an indirect call through edx. No access to 0x5518 and no reference to the three vtables appears in this body.

Reader body (0x637a01, 0x637a9a] has 57 rows. It also begins with nops and mov al, byte ptr [0xac4ca0]; after the global read, 0x637a86 is cmp ecx, ebx, followed by string-copy operations and three direct calls to 0x4c66c0, 0x6521c0 and 0x750920. It writes other globals 0xac4ccc, 0xac4c38, 0xac4bf0 and 0xac4cf4, but has no 0x5518 field access and no reference to the three vtables. Therefore the static evidence supports a guarded publication slot, not a demonstrated container registration or an installer-layout consumer.

## Result B: H2 six sites are not one shared three-vtable layout

Capstone decoding of small PE windows and the TSV agree on six external write sites. Body (0x410166, 0x4101b6] starts at 0x410170 mov eax, ecx and writes 0x7e1fbc to eax+8 and 0x7e1fb4 to eax+0xc, then overwrites eax+8 with other vtables. Body (0x4101b6, 0x4101eb] starts at 0x4101c0 mov eax, ecx and has the same small-layout pattern. Both contain only 0x7e1fbc among the three target vtables and no 0x5518 write.

The sites 0x5be9bd, 0x5be9c7 and 0x5be9cd share one body (0x5be9a4, 0x5be9da]. It starts with 0x5be9b0 mov eax, dword ptr [esp+4], 0x5be9b4 push esi, 0x5be9b5 mov esi, ecx and 0x5be9b8 call 0x6a4f20 before the three writes: 0x7e1fbc to esi+0x5518, 0x7edfb4 to esi+0, and 0x7edfac to esi+0x5518. This body does carry the same three-vtable set and the 0x5518/0x5518/0x0 offset pattern.

Body (0x6e7ff8, 0x6e80ed] starts with 0x6e8000 mov edx, dword ptr [esp+4] and 0x6e8004 mov eax, ecx. It writes 0x7e1fbc and 0x7e1fb4 to eax+8/eax+0xc and then overwrites those slots with other vtables while copying fields from the incoming edx object. Among the three target vtables it contains only 0x7e1fbc and has no 0x5518 write.

Vtable-set recomputation gives 0x410174 V1 only, 0x4101c2 V1 only, 0x5be9bd/5be9c7/5be9cd V1+V2+V3, and 0x6e8008 V1 only. All six sharing one three-vtable set is false, and zero decoded E8/E9 edges resolve to the four external body entries. The H1 independent-six-constructors interpretation is rejected.

## Recomputation and audit

Free executor #1704 (Card A) produced no result file within the 600-second foreground wait window and its final task disposition was not recovered before close. Free executor #1705 (Card B) wrote 454 lines and 19640 bytes, sha256 1d0109ee5f1aafbab4197c1547ca8bbaf438e7641f0c84719929def483484981, verdict H2. Free auditor #1706 wrote 25 lines and 25838 bytes, sha256 f0cb5f0096aa1fa95f958f044b9b3f6742cc88b14cd3dbfcfcfda5960b4d761f. Its overall REFUTED verdict was driven only by Card A being absent when it checked; every raw-byte claim it recomputed agreed with the lead script, and its own verdict detail records Card A H2 and Card B H2.

Lead rule-D script _r297af/lead/lead_ruleD.py reads raw PE bytes and insn.tsv only. Its first run scored 13/31 because the script parsed the TSV mnemonic column as operands and searched ASCII instead of hex for the absolute displacement; those were lead-script defects, not evidence defects. After correcting both, the same raw data passes 41/41 checks in _r297af/lead/lead_ruleD.txt. Auditor conclusions were not accepted on prose; every substantive number was recomputed by the lead script. Card hashes: A 15791ab70c6c668621bb79662e5ded9b25aa5773f964e0ec8b92de6691be49c0, B af5d042ae9a37f4b8b1dc460b47abc9d8a9adae6a4ed8d48bd4f8c3caeaab0ee, audit 4a0d00bdafc4a5166e58db69252f88bd4c22f84c28b5229cd6773d8de35cbb98.

No gamemd launch, no dynamic claim, no whole-text detail disassembly, no gate or FACT_INDEX edit, no meta-audit topic. If the background wait later reports task status, record it in the next round without changing the byte-level verdicts.

## Late Card A artifact and wait disposition (post compaction)

Background wait bu6nbmlhk was stopped at its background time limit and its output file contains only a killed marker; it did not produce a task-status report. The Card A artifact appeared later at _r297af/cardA/result.md with 41 LF lines, 2434 bytes and sha256 6f50ceb38955d09a212e1ddc7757f7e705762c204612d73591b012f409ef2ea1. It reports three direct hits to 0xac4b80 and verdict H2, in agreement with the lead rule-D file. Its parser reported 1076797 sorted-unique rows and 201 disordered-or-duplicate rows; lead recomputation of the same TSV found 1392706 rows, zero duplicates and zero address disorders, all lines with exactly four tab-separated columns. Its reader-body fields also differ: Card A lists a field access at 0x6379f6 and guards at 0x6379c5/0x6379c7/0x6379f2/0x6379f4, while lead rule-D checked the bodies (0x6379b3,0x637a01] and (0x637a01,0x637a9a] and reported no 0x5518 or three-vtable access. These differences do not change the H2 verdict: 0xac4b80 has one write and two reads, neither reader body contains 0x5518 or a reference to 0x7e1fbc/0x7edfac/0x7edfb4. The late artifact is kept for provenance; no four-piece or compact summary is rewritten because the byte-level verdicts and all five CR invariants remain unchanged.
