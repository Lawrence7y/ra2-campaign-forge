# R323V Auditor - independent recomputation of two static claims

You are a static reverse-engineering auditor on t628. Requested budget: 80 turns. Do not launch gamemd.exe. Do not use whole-text detail disassembly. You must write your own independent Python script rather than reusing executor scripts, then compare its emitted numbers against the two executor summaries and report agreement or divergence.

Claim A: in the decoded corpus there are zero direct E8 callers of 0x665fe8 and 0x66607d, and the corpus also bounds zero statically resolvable incoming edges to either address; raw LE32 occurrences and decoded operand references outside the self rows are bounded and reported, not assumed.

Claim B: inside strict parent ret body 0x665647..0x667a26 there are 53 direct E8 calls to 0x477be0, exactly 2 decoded writes to disp32 0x6cc or 0x734, and 55 decoded immediate writes of 0x7e4dd8; the writes at 0x665ff9 and 0x66608e share opcode C7, modrm 86 and immediate 0x7e4dd8 and differ only in disp32; no ESI reassignment or ret occurs between each constructor call at 0x665fe8 or 0x66607d and its following slot write.

Corpus:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706 columns addr/bytes/mnemonic/operands.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000.
Symbols:
/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.

Method and once-only evidence command: write one Python script at /home/t628/projects/ra2-campaign-forge/_r323/audit_v/audit.py that performs one streaming TSV pass, bounded PE reads and bounded symbols.json reads, and emits all results once to /home/t628/projects/ra2-campaign-forge/_r323/audit_v/result.txt. Independently recompute:
1. corpus hashes and row count; presence of four exact rows and absence of two fake addresses.
2. direct E8 caller counts for 0x665fe8 and 0x66607d.
3. decoded operand references and raw LE32 literal occurrences of both peer addresses, and a bounded count of register-indirect call or jmp rows plus any that statically name either peer.
4. strict parent body ret bounds, direct E8 count to 0x477be0, count of 0x6cc or 0x734 writes, count of 0x7e4dd8 writes, and the byte decomposition of the two slot stores.
5. PE anchor bytes and little-endian dword decode at the four known addresses.
6. for each claim, emit AGREE or DIVERGE against the executor summaries found in _r323/cardV_A/SUMMARY_V_A.md and _r323/cardV_B/SUMMARY_V_B.md if those files exist, with the exact numbers on both sides; if a summary is missing, emit MISSING and still report your own numbers.

Verdict discipline: your numbers are candidates only; the lead session will recompute them under rule D. Do not adopt executor numbers without your own count. No runtime or object-identity claim. Final files: _r323/audit_v/audit.py, _r323/audit_v/result.txt, _r323/audit_v/SUMMARY_V_AUD.md with verdict, exact counts, PE anchors, controls, hashes, and requested-versus-actual turn count if available. All files LF only, zero CR and zero backticks.
