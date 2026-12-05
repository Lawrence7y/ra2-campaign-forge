# R323X Audit - independent recomputation of cards A and B

You are a static reverse-engineering auditor on t628. Requested budget: 80 turns. Deliver as soon as reproducible evidence exists. Do not launch gamemd.exe. Do not use whole-text detail disassembly. Use bounded TSV streaming, bounded PE reads and symbols.json only. Do not import or trust the executor scripts; write your own independent script.

Task: independently verify the claims of R323X cards A and B from the same corpora. Card A claims the two 0x477db0-preceded 0x7e4dd8 stores belong to a distinct or same class based on base-register provenance and displacement band. Card B claims whether absolute dword ptr indirect sites in 0x7e1100..0x7e1400 bind to parent constructor peers.

Corpus:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706 columns addr/bytes/mnemonic/operands.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000.
Symbols:
/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.

Method and once-only evidence command: write ONE Python script at /home/t628/projects/ra2-campaign-forge/_r323/auditX/audit.py that streams the TSV once, emits ALL output once to /home/t628/projects/ra2-campaign-forge/_r323/auditX/result.txt. Do not make separate probe commands. Recompute from scratch:
1. Verify the exact instruction rows and bytes at 0x665fe8, 0x66607d, 0x66713a, 0x66713f, 0x66715d, 0x667162 and all 55 immediate 0x7e4dd8 stores in the strict parent body 0x665647..0x667a26. Group by nearest preceding constructor call target and report exact counts.
2. Verify base-register provenance at the four call sites and the displacement band clustering, but do not trust card A output.
3. Verify the total count of absolute dword ptr indirect call or jmp rows in 0x7e1100..0x7e1400 and every PE LE32 decode from their absolute cells; test against targets and fake controls.
4. Report AGREE, DISAGREE or UNSUPPORTED separately for each of the two executor verdicts, with the concrete numbers that justify each classification. If you find any site or store that an executor omitted, name it explicitly with address and bytes.
5. Controls: three corpus hashes and row count; fake addresses and immediates yield zero hits; zero CR and zero backtick bytes in all output files. Report positive and negative controls explicitly.

Verdict discipline: classification only from emitted output. No runtime execution-order claim, no dynamic inference. Final files: _r323/auditX/audit.py, _r323/auditX/result.txt, _r323/auditX/SUMMARY_AUDIT_X.md with classifications, exact counts, controls, hashes, and requested-versus-actual turn count if available. All files LF only, zero CR and zero backticks.
