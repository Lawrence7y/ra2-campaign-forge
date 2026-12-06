# R301 Lead evidence and rule-D recomputation

Round: R301. Static only. No gamemd.exe launch. No whole-section detail disassembly; wide scans used disasm_lite, detail=True only on hit addresses. No orphan processes.

## Questions and discriminating observations

Q1: Are the calls at 0x7cb365 and 0x7cb37e on the path creating the 20-entry object-address table, and is 0x7d3374 the table allocator? The decisive observations are exact bytes around both sites, call/store ordering, branch targets and loop load/store identity.
Q2: Can 0xb78a80 row structure be recovered statically as 0x480-byte rows and 9-dword subrecords? The decisive observations are allocation size, global store and paired 0x480/0x24 strides.

## Card deliverables

- Executor 1831, free HY4, 35 turns, no overtime: lead/next_re_20261117_r14/_r301a/SUMMARY.md, evidence.py, result.txt, xrefs.tsv. Corrected that 0x7cb365 and 0x7cb37e are stores, while calls are at 0x7cb35f and 0x7cb378.
- Executor 1832, free HY4, 20 turns, no overtime: _r301b/SUMMARY.md, evidence.py, result.txt, refs.tsv, xrefs.json, run.log. Recovered 0x480 rows and 0x24 9-dword subrecords.
- Auditor 1833, free HY4, 13 turns, no overtime: lead/next_re_20261117_r14/_r301c/AUDIT.md. Claims 1 and 2 PASS; claim 3 core negative PASS with count discrepancy under auditor definitions.

## Lead rule-D independent recomputation

Binary sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, size 4825360, ImageBase 0x400000.

Allocator call chain:
- exact bytes at 0x7cb35f e810800000, 0x7cb365 a3c48bb700, 0x7cb378 e8f77f0000, 0x7cb37e a3c48bb700.
- decoded absolute call targets are 0x7d3374 for both calls; decoded absolute jne targets are both 0x7cb390.
- loop bytes 33c9b850bf87008b15c48bb70089041183c02083c1043dd0c187007cea; (0x87c1d0-0x87bf50)/0x20=20; final written value 0x87c1b0.
- decoded refs to 0xb78bc4: 19 total, 2 write, 17 read; 2 writes have a3c48bb700.
- allocator 0x7d3374 has imul and zero vtable stores to absolute 0x800000..0x900000 destinations. It has five non-import calls and one import call; those calls do not constitute vtable initialization.
- verdict H1: 0x7d3374 is a generic byte-buffer allocator, and this call chain allocates the 20-entry table.

Row table:
- push 0x480 at 0x7d316d; call at 0x7d3172 targets 0x7c9430; store at 0x7d3186 is 8935808ab700 to 0xb78a80.
- 0x480/0x24=32 subrecords per row; 0x24/4=9 dwords per subrecord.
- decoded add 0x480 sites include 0x7d31b7, 0x7d334e, 0x7d9426; decoded add 0x24 sites include 0x7d31b4, 0x7d334b, 0x7d3353, 0x7d9423, 0x7d94a0.
- field offsets and concrete runtime values remain runtime-only; static evidence supports layout, not object identity.

C7 writer census:
- lead decoded absolute-destination c7 05 writers with destination in 0x800000..0x900000: 542. Auditor strict section-valid count: 502; raw all-section pattern count: 503. The historical 192 figure is not reproduced under any tested definition.
- range hits with destination or immediate in 0x87bf50..0x87c1d0: 0 in lead decoded census, auditor census and raw census.
- core negative claim survives; only the historical count is rejected as unsupported.

Controls: positive a3c48bb700 store count at least 2 PASS; negative alternate 8915c48bb700 in allocator window absent PASS; negative fake b78bc5 encoding absent PASS; C7 range hits zero PASS; historical 192 reproduction FAIL as expected for rejection. Rule-D total after correcting two script-only parsing errors: all substantive checks PASS; 192 non-reproduction is an expected rejection, not a failed evidence claim.

## Write and safety checks

Backups were created with wx unique names before each append. CR targets: R14_COMMON 1081, ledger 337, LEAD_LOCK 137, STATUS_BOARD 0, BOARD_ARCHIVE 2952. STATUS_BOARD reached 261 lines after the R301 append, so the earliest two sections were archived to BOARD_ARCHIVE.md with wx backups; the board returned to 248 lines and BOARD_ARCHIVE CR stayed 2952. Gates and FACT_INDEX unchanged.
