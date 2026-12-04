# R297AC Audit - independent recomputation

Independently recompute both executor deliverables from raw binary and corpus only. Do not trust executor prose. Target binary: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe. Corpus: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv. Executor files: /home/t628/projects/ra2-campaign-forge/_r297ac/cardA/result.txt and cardB/result.txt.

Question: verify all substantive numeric claims, including the exact 0x6cfe26 window, ret-bounded body boundaries, instruction and byte counts, branch predecessors, PE byte anchors, the four zero-edge body recomputation, all indirect-call and jmp candidate counts, table-byte checks, operand-text and direct-edge census, positive and negative controls, and both result sha256 values.

Method: issue ONE consolidated python3 command that emits every check at once. Use pefile for section mapping and capstone small-window decoding only. Read insn.tsv as text; never run detail=True over whole .text. Verify each claimed address, byte sequence, boundary, predecessor, edge count and classification directly from inputs. List every PASS or FAIL with observed value and give a final verdict CONFIRMED or REFUTED with a short reason.

Safety: static only. Do not launch gamemd.exe. Do not modify CR invariant files, FACT_INDEX, gate config or four-piece files. Do not read harness/server.py, re_guardian.py, re-tool sources, COMPACT_STATE window bytes, mtime_ns or control-character meta topics. No backticks in the card body. Request 80 turns. Write complete audit evidence to /home/t628/projects/ra2-campaign-forge/_r297ac/audit/audit_result.md and print a compact summary.
