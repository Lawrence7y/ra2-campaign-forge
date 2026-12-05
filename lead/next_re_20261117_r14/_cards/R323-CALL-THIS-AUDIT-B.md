R323 CARD B: this-convention and argument-setup at the four surviving indirect calls

You are a static reverse-engineering executor on t628. Requested budget: 80 turns. Deliver as soon as reproducible evidence exists. Do not launch gamemd.exe. Do not use whole-text detail disassembly. Use one Python script and one command to emit all evidence. Use only _r281_lead/insn.tsv and ra2bench/gamemd.exe. All output files must be LF only with zero CR bytes and zero backtick characters. Do not modify gates, FACT_INDEX, invariants, four-piece files, or any prior round directory. You may write only inside _r323/cardB/.

Question Q: at the four surviving call sites 0x59aaaf, 0x59ac02, 0x7096e4 and 0x70975d, does the decoded instruction window before each call establish the Microsoft x86 this convention or a stack-argument-only use of the loaded vtable pointer, and do direct call targets reveal named or stable helper functions?

Surviving call anchors: 0x59aaaf bytes ff5208 call dword ptr [edx+8], 0x59ac02 bytes ff5208 call dword ptr [edx+8]; 0x7096e4 bytes ff5208 call dword ptr [edx+8], 0x70975d bytes ff92c8030000 call dword ptr [edx+0x3c8]. The preceding load is 0x59aaa2 bytes 8b542454 or 0x7096d7 bytes 8b542418, both into edx.

Distinguishing observation: decode the twenty instructions immediately before each call in TSV row order using capstone detail=True. H1 is supported if a preceding instruction writes ecx with a pointer derived from a stack local, an argument, or a heap-returning call, then the loaded edx is used only as the indirect call target dword ptr [edx+offset], matching this-in-ecx dispatch. H2 is supported if ecx is not set near the call, if edx is pushed or stored as an argument while another register is the call target, or if no consistent this-convention pattern appears across the four sites. A third outcome C-ARG is allowed when evidence is mixed and must be reported separately.

Hypotheses:
H1: at least two call sites show this-in-ecx setup with edx used only as the vtable base of the indirect target.
H2: no call site shows this-in-ecx setup, or edx is used as an argument rather than the call target.
C-ARG: mixed evidence with at least one H1-style site and at least one H2-style site.

Corpus hashes to assert:
TSV /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706.
PE /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000.

Method and once-only evidence command: write one Python script at /home/t628/projects/ra2-campaign-forge/_r323/cardB/evidence.py that streams the TSV once, reads raw PE bytes at file offset VA minus 0x400000, decodes the four call windows with capstone detail=True, and emits all evidence in one file /home/t628/projects/ra2-campaign-forge/_r323/cardB/result.txt. For each call site print:
1. call anchor row, bytes, mnemonic, operands, and PE prefix assertion.
2. twenty decoded instructions immediately before the call with address, bytes, assembly, explicit read registers, explicit write registers, memory operand base registers, push marker, ecx-write marker, edx-use marker, and direct-call marker.
3. nearest prior write to ecx before the call with address and assembly, or NONE; nearest prior read or write of edx after the load with address and assembly; count of pushes between the load and the call; count of direct calls between the load and the call; count of ret or unconditional jmp between the load and the call.
4. classify this_setup as YES if ecx is written within the twenty-instruction window with a memory base, register source, or call return, and edx is not pushed or stored as an argument between load and call; otherwise NO.
5. classify dispatch_target as YES if the call operand is a memory operand whose base is edx with displacement 8 or 0x3c8; otherwise NO.
6. for every direct call in the window, print target address and whether the target address has a TSV row; do not infer a name.
7. verdict line per call: THIS_DISPATCH if this_setup YES and dispatch_target YES, ARG_ONLY if edx is pushed or stored as an argument, MIXED if only one of this_setup and dispatch_target is YES, otherwise INCONCLUSIVE.
8. controls: TSV row count and hashes pass, PE hash passes, all four call anchor bytes match PE, fake vtable 0x7eafd has zero exact-token hits in the four windows, result file zero CR and zero backticks.
9. final verdict line H1 if at least two THIS_DISPATCH, H2 if zero THIS_DISPATCH and at least one ARG_ONLY or MIXED, otherwise C-ARG. Static evidence only; do not claim runtime object identity.

Final files: _r323/cardB/evidence.py, _r323/cardB/result.txt, _r323/cardB/SUMMARY_B.md with verdict, per-call table, counts, controls, hashes and requested-versus-actual turn count if available. All files LF only, zero CR and zero backticks.
