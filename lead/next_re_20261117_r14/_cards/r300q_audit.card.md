R300Q AUDIT CARD: independent review of executor verdicts A H1 and B H2

You are a HY4 audit subagent on t628. Work read-only except inside _r300q/audit/. Never launch gamemd.exe. Never enable Capstone detail on the whole .text section. Use only _r281_lead/insn.tsv and bounded reads of ra2bench/gamemd.exe.

You must audit two completed executor deliverables by independent recomputation. The lead has already run rule-D checks, but you must recompute from the corpus yourself and report your own verdicts. Do not trust the executor summaries.

C1 Verify TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, line count 1392706, and PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
C2 Verify result.txt and SUMMARY files under _r300q/cardA and _r300q/cardB are LF-only and contain no backtick. Print byte lengths.
C3 Recompute decoded reference counts: 0xb78bc4 exactly 19 with 17 loads and 2 stores; 0xb78a80 exactly 38 with 27 loads, 1 store, 8 lea, 2 immediate; 0x87c2a8 exactly 4; 0x87c2a9 exactly 0. Print every 0xb78bc4 store row and every 0x87c2a8 row.
C4 Verify PE section mapping independently: 0xb78bc4, 0xb78a80, 0xb78bc0 have RVA 0x778bc4, 0x778a80, 0x778bc0 in .data virtual range but beyond raw-size 0x6c000 and file end, so no PE bytes; 0x87c2a8 has raw bytes and first 8 are 000000003882b700. Print the PE file length and section table.
C5 Recompute Loop A rows 0x7cb390..0x7cb3ab and Loop B key rows 0x7cb3af, 0x7cb3b8, 0x7cb3be, 0x7cb3d4, 0x7cb3d7, 0x7cb3db, 0x7cb3e1. Confirm Loop A writes 20 object addresses into [ecx+edx] where edx is loaded from 0xb78bc4; confirm Loop B reads dword [esi*4+0xb78a80] with esi=ecx>>5 and ecx 0,1,2.
C6 Verify the two stores into 0xb78bc4 at 0x7cb365 and 0x7cb37e have bytes a3c48bb700 and write eax. State whether either writes a vtable literal from 0x800000..0x8fffff.
C7 Independently decide verdict A: H1 if 0xb78bc4 is a mutable table pointer and 0xb78a80 is a separate row table; H2 if they alias; H3 if undecidable. Report your own verdict.
C8 Recompute all C7 dword-memory immediate mov writes with immediate in 0x800000..0x8fffff: expect 192. Count subsets whose destination absolute address or immediate value lies in 0x87bf50..0x87c1d0; expect both zero. Print the five lead-sample writer rows and their raw bytes.
C9 Recompute strict ret-bounded bodies for the five lead-sample writers and confirm none contains a 0x87c2a8 operand reference, while the four 0x87c2a8 refs occur only in lock-helper bodies near 0x7cd9f5 and 0x7cda56.
C10 Independently decide verdict B: H1 if any such writer shares a body with 0x87c2a8; H2 if none; H3 if undecidable. Report your own verdict.
C11 Compare your verdicts against executor summaries A H1 and B H2. Print one line per criterion C1..C11 with PASS or FAIL and a one-line reason. Print AUDIT_FINAL PASS only if all criteria pass and both verdicts agree.

Save all output to _r300q/audit/AUDIT.txt and a short verdict table to _r300q/audit/AUDIT_SUMMARY.md. Both files LF-only, no CR bytes, no backtick characters. Finish in as few turns as possible; one combined script is preferred. Request 80 turns but deliver as soon as the recomputation is done.
