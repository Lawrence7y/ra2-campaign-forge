R300P AUDIT CARD: independent audit of executor outputs A and B

You are a HY4 audit subagent on t628. Work read-only except inside _r300p/audit/. Never launch gamemd.exe. Never enable Capstone detail on the whole .text section. Use only _r281_lead/insn.tsv and bounded reads of ra2bench/gamemd.exe.

You must audit two completed executor deliverables by independent recomputation. Do not trust their conclusions; recompute every number yourself from the corpus and PE.

C1 Verify TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, line count 1392706, and PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
C2 Verify both result.txt and both SUMMARY files are LF-only and contain no backtick characters. Print their byte lengths.
C3 Recompute direct decoded calls to 0x7c9442: expect exactly two (0x7c8e1d, 0x7c943a); negative control 0x7c9443 zero. Cross-check with a PE e8 rel32 scan over .text.
C4 Verify PE byte anchors: 0x7c9430=ff35c482b700ff742408e803000000; 0x7c8e1d=e820060000; 0x7c9442=837c2404e0; 0x7c945d=ff742404e88272000085c059; 0x7c946d=c3.
C5 Recompute stack-depth tables for body 0x7c9430..0x7c9441 and body 0x7c8e17..0x7c8e24. Confirm each has two pushes before the call, final depth zero, and that 0x7c9436 and 0x7c8e19 each push [esp+8] at depth 4, evaluating to the caller's untouched entry [esp+4]. Confirm no other instruction in either body writes that slot.
C6 Independently decide verdict A: H1 if any caller materializes the argument locally, H2 if both pass untouched entry parameters. Report your own verdict.
C7 Recompute PE section mapping for 0x87bf50 and 0x87c1b0 in .data raw 0x47bf50 and 0x47c1b0. Enumerate the 20 stride-0x20 dwords through 0x87c1b0 inclusive and count nonzero dwords and nonzero bytes across the 0x260 span. Verify the exact 32-byte string at 0x87bf50.
C8 Recompute TSV reference counts for 0x87bf50 (3), 0x87c1b0 (2), 0x87c2a8 (4) and list every matching row. Verify the decoded rows at 0x7cb390..0x7cb3ab constitute an initialization loop that writes 0x87bf50 plus i*0x20 into dword [0xb78bc4] + i*4, with a write limit 0x87c1d0. State whether this loop changes the static-PE verdict H2 and why (static image bytes versus runtime initialization).
C9 Independently decide verdict B: H1 if PE bytes show a repeated nonzero static table consistent with 19 stride-0x20 elements, H2 if effectively zero-filled and not statically structured. Report your own verdict.
C10 Compare your verdicts against the executor summaries (A:H2, B:H2). Print a line per criterion C1..C10 with PASS or FAIL and a one-line reason. Print AUDIT_FINAL PASS only if all C1..C10 pass and both verdicts agree.

Save all output to _r300p/audit/AUDIT.txt and a short verdict table to _r300p/audit/AUDIT_SUMMARY.md. Both files LF-only, no CR bytes, no backtick characters. Finish in as few turns as possible; one combined script is preferred. Request 80 turns but deliver as soon as the recomputation is done.
