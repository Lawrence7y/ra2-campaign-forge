# R323Y Audit - independent recomputation of cards A and B

You are a static reverse-engineering auditor on t628. Requested budget: 80 turns. Deliver as soon as reproducible evidence exists. Do not launch gamemd.exe. Do not use whole-text detail disassembly. Use bounded TSV streaming and bounded PE reads only. Do not import or trust the executor scripts; write your own independent script.

Task: independently verify the claims of R323Y cards A and B from the same corpora. Card A compares strict constructor bodies at 0x477db0 and 0x477be0 for different field-write families. Card B classifies the scalar stores 0x66714a and 0x667157 as intra-object tail fields or separate-object vtable writes.

Corpus:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706 columns addr/bytes/mnemonic/operands.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000.

Method and once-only evidence command: write ONE Python script at /home/t628/projects/ra2-campaign-forge/_r323/auditY/audit.py that streams the TSV once into bounded in-memory structures for the relevant windows, emits ALL output once to /home/t628/projects/ra2-campaign-forge/_r323/auditY/result.txt. Do not make separate probe commands. Recompute from scratch:
1. Determine the preceding-ret and first-ret boundaries for 0x477db0 and 0x477be0 independently. List every memory-write instruction in each strict body, grouped by immediate value and destination base register. Compare the two groups and report exact differences.
2. Locate rows 0x66714a and 0x667157 independently. For each, print the nearest prior writes to ebx and ebp and classify their origin only from the printed rows. Search the entire parent body for reads and writes of esi + 0x13e8 or esi + 0x13ec and report exact counts and addresses.
3. Verify the 64-byte PE anchors at 0x477db0, 0x477be0, 0x66714a and 0x667157 with file offsets and little-endian dword decode.
4. Report AGREE, DISAGREE or UNSUPPORTED separately for each executor verdict, with the concrete numbers and addresses that justify each classification. If you find any store or source-write that an executor omitted, name it explicitly with address and bytes.
5. Controls: corpus hash, row count, PE hash, fake entries 0x477db1 and 0x477be1 absent, fake store addresses 0x66714b and 0x667158 absent, fake displacements 0x13e9 and 0x13ed zero, zero CR and zero backtick bytes in all output files. Report positive and negative controls explicitly.

Verdict discipline: classification only from emitted output. No runtime execution-order claim, no dynamic inference. Final files: _r323/auditY/audit.py, _r323/auditY/result.txt, _r323/auditY/SUMMARY_AUDIT_Y.md with classifications, exact counts, controls, hashes, and requested-versus-actual turn count if available. All files LF only, zero CR and zero backticks.
