R297U AUDIT CARD: read-only cross-family audit of branch-context and slot0-field claims

Role: audit only. Do not execute or modify files outside the read-only inspection needed to verify evidence. Check the two executor reports and their scripts for internal consistency and for the claims below. Use one command where possible to emit all checks and totals.

Claim A: 0x49db2a jne 0x49db6a and 0x49db6a lie inside one ret-bounded body beginning no later than 0x49db00, with no ret between the branch and the target; therefore the target is a branch arm rather than a separately called constructor-style entry. Check the TSV rows, the claimed body end, the absence of ret between 0x49db2a and 0x49db6a, the direct-call census to 0x49db6a and the minus-one plus-one controls.

Claim B: among the four slot0 bodies 0x49ee10, 0x49f040, 0x49eff0 and 0x49efa0, each has one vptr store, exactly two calls to 0x7c8b3d, and a nonzero number of this-relative field writes; helper calls occur after the vptr store in address order. Check the per-body table, the exact bytes of stores and calls, and the fake controls 0x49ee11, 0x49f041, 0x49eff1, 0x49efa1 and 0x7c8b3e.

Audit checks:
1. Recompute input file sha256 for _r281_lead/insn.tsv, ra2bench/gamemd.exe and out/reverse/symbols.json, and output sha256 of _r297b/cardA/evidence.py, _r297b/cardA/result.txt, _r297b/cardA/SUMMARY_A.md, _r297b/cardB/evidence.py, _r297b/cardB/result.txt and _r297b/cardB/SUMMARY_B.md.
2. Independently parse the TSV rows needed to verify Claim A body boundaries and ret positions, direct E8 or E9 targets to 0x49db6a, and operand-text refs to 0x49db6a.
3. Independently parse the TSV rows needed to verify Claim B vptr stores, field writes with positive displacement, calls to 0x7c8b3d and fake controls.
4. Verify every quoted instruction address against PE bytes using a minimal section walk, no broad capstone detail disassembly.
5. Print a table C1 to C8 with PASS or FAIL for: input hashes, output hashes, A body boundary, A call census and controls, B stores and field writes, B helper calls and controls, PE bytes, and LF-zero-CR-zero-backtick hygiene of outputs.
6. Write the audit report to _r297b/audit/AUDIT.md. LF only, zero CR bytes, zero backticks. Give a final verdict for each claim as SUPPORTED, REFUTED or INDETERMINATE with cited addresses. Do not modify gates, invariants or prior round directories.