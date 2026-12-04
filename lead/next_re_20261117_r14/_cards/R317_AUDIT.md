# R317 Audit - independent verification of cards A, B, C

You are a static reverse-engineering auditor on t628. Requested budget: 80 turns. Deliver as soon as reproducible verification is done. Do not launch gamemd.exe. Do not use whole-text detail disassembly. Use one streaming TSV pass plus bounded PE reads.

Your job is to independently verify, from the PE and decoded TSV alone, the three claims below. Do not trust prior result files. Emit one Python script /home/t628/projects/ra2-campaign-forge/_r317/audit/audit.py that prints all evidence to /home/t628/projects/ra2-campaign-forge/_r317/audit/result.txt in one run.

Corpus anchors:
- PE /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000.
- TSV /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706 columns addr/bytes/mnemonic/operands.
- symbols /home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.

Claims to verify:
CARD A claim H2: globals 0x87cb98, 0x87cb9c, 87cba4 have exact operand-token hits 4, 4, 3 respectively, all reads, zero writes; fake neighbors 0x87cb99, 0x87cb9d, 0x87cba5 have zero hits; raw LE32 byte hits are 4, 4, 3 and none is an instruction start; all three globals are raw-backed in .data.
CARD B claim H2: 0x7d06be has zero direct E8/E9 xrefs and zero raw LE32 hits; 0x7d1063 and 0x7d33df each contain a direct call to thunk 0x7d06e8 and are gated by cmp dword ptr [0xb782c4], 0 at 0x7d1059 and 0x7d33d5; global 0xb782c8 has exactly four operand hits with the sole write at 0x7d06d2; fakes 0xb782c5 and 0xb782c9 have zero hits.
CARD C claim H1: push 0x140 bytes 6840010000 occur at 0x595d04, 0x595d78, 0x595ddb and each is followed by direct E8 call to 0x7c8e17; all three lie in one ret-delimited body [0x595cd3, 0x595fa7) with 257 decoded rows and exactly three push 0x140; the body entry 0x595ce0 has exactly one direct E8 caller; exact E8/E9 xrefs to 0x7c8e17 total 2832; fake targets 0x7c8e18 and 0x7c8e16 have zero call xrefs.

Required controls: verify the three SHA256 hashes, TSV row count, PE image base and section table; for every numeric claim print the independently measured value and a PASS or FAIL marker; fake and negative controls must be zero. Then print overall agreement or disagreement per card.

Output files only under /home/t628/projects/ra2-campaign-forge/_r317/audit/: audit.py, result.txt, AUDIT.md. LF only, zero CR, zero backticks, no modifications to any other repository file. Report requested versus actual turn count if available.
