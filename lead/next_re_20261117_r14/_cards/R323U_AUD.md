# R323U audit card - independent check of upstream callers and store encoding

You are a static reverse-engineering auditor on t628. Requested budget: 80 turns. Use one streaming TSV pass, bounded PE reads and bounded symbols.json reads. Do not launch gamemd.exe. Do not use whole-text detail disassembly. Do not read executor summaries before emitting your own numbers; derive everything from the raw corpus and produce one evidence script and one result file.

Corpus:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706 columns addr/bytes/mnemonic/operands.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000.
Symbols:
/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.

Question A: count decoded direct E8 calls whose target is 0x665fe8 or 0x66607d; count all decoded direct E8 calls and all decoded direct E8 calls to 0x477be0; bound rets in 0x640000..0x680000; decide H1 if a caller exists with slot write or 0x477be0 call in its strict body, H2 if callers exist without such bodies, H3 if no caller exists or ret bodies cannot be bounded.

Question B: in strict ret body 0x665647..0x667a26, count calls to 0x477be0, count writes to 0x6cc or 0x734, decode raw bytes at 0x665ff9 and 0x66608e, report opcode byte, modrm byte, disp32 bytes and imm32 bytes for each, list decoded writes to ESI between 0x665fe8 and 0x665ff9 and between 0x66607d and 0x66608e, and list ret rows inside each interval. Decide H1 if ESI is not reassigned in either interval and opcode and modrm match with only disp32 differing, H2 otherwise, H3 if decoding is insufficient.

Controls required in one output: all three hashes, row count, exact rows at 0x665fe8, 0x665ff9, 0x66607d, 0x66608e present, fake addresses 0x665fe9 and 0x66607e absent, PE anchor at 0x665ff9 matching the TSV row, zero CR and zero backticks in all output files. Explicitly state positive and negative controls and whether each passed.

Final files: _r323/audit_u/evidence.py, _r323/audit_u/result.txt, _r323/audit_u/SUMMARY_AUDIT.md with verdicts A and B, exact counts, controls, hashes and requested-versus-actual turn count if available. All files LF only, zero CR and zero backticks.
