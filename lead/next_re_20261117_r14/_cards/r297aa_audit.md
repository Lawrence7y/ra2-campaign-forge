# R297AA Audit - independent recomputation

Independently recompute the two executor deliverables from raw binary/corpus only. Do not trust executor prose. Target binary: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe. Corpus: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv. Executor files: /home/t628/projects/ra2-campaign-forge/_r297aa/card_a_result.md and card_b_result.md.

Question: verify all substantive numeric claims in both cards, including exact E8 sources to comparator 0x7d0f45, argument templates and body boundaries, raw LE32 hits for globals 0xB78B94/98/9C, 15 ret-bounded bodies, E8/E9 in-edges, positive and negative controls, and evidence sha256 values.

Method: issue ONE consolidated python3 command that emits every check at once. Use pefile for section mapping and capstone safely. Read insn.tsv as text only; use disasm_lite or small windows; never run detail=True over whole .text. Verify each claimed address, byte sequence, decoded instruction, body boundary and count directly from inputs. Recompute sha256 of both executor result files. List every PASS or FAIL with the exact observed value. Give a final verdict CONFIRMED or REFUTED with a short reason.

Safety: static only. Do not launch gamemd.exe. Do not modify CR invariant files, FACT_INDEX, gate config or four-piece files. Do not read harness/server.py, re_guardian.py, re-tool sources, COMPACT_STATE window bytes, mtime_ns or control-character meta topics. No backticks in the card body. Request 80 turns. Write complete audit evidence to /home/t628/projects/ra2-campaign-forge/_r297aa/audit_result.md and print a compact summary.
