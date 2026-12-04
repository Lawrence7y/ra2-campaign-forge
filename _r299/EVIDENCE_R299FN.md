# R299FN Static Evidence - process lifecycle imports, RTTI payloads and generic helper bodies

## Open questions and discriminating observations

Q1: The read-only cursor consumer at 0x7cbe1c calls dword ptr [0x7e11a4] at 0x7cbe31 and dword ptr [0x7e11b0] at 0x7cbe38, then calls 0x7cbed3 with pushed immediates 0x815dc0, 0x815dd0, 0x815dd4 and 0x815ddc. Are these GetProcAddress style module helpers or process lifecycle calls, and are the immediates printable symbol names or structured data. Discriminator: raw PE import descriptor name mapping and 128 byte raw windows at each immediate.

Q2: Helpers 0x7cbec1, 0x7cbeca and 0x7cbed3 are called from 0x7cbe1c. Are they cursor family internals, generic pointer or dispatch helpers, or vtable and object construction utilities. Discriminator: ret bounded strict bodies, cursor global references, rep movs, allocator thunks, vtable literals, 0x5518 writes and absolute address stores, plus the E8 sites that call 0x7cbe1c.

## Inputs and hashes

- ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, image base 0x400000.
- _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 rows.
- No gamemd.exe launch, no whole-text detail disassembly, no dynamic interpretation, no gate or FACT_INDEX edit.

## Q1: process lifecycle imports and RTTI payloads

Raw PE import parsing maps slot 0x7e11a4 to KERNEL32.dll GetCurrentProcess, slot 0x7e11b0 to KERNEL32.dll TerminateProcess, positive controls 0x7e1250 and 0x7e1240 to GetProcAddress and GetModuleHandleA. Fake slots 0x7e11a5 and 0x7e11b1 are not listed. The corpus rows are ff15a4117e00 call dword ptr [0x7e11a4] at 0x7cbe31 and ff15b0117e00 call dword ptr [0x7e11b0] at 0x7cbe38.

The four immediate addresses are in section .data. Their 128 byte windows contain embedded C++ RTTI class name strings including 2e 3f 41 56 46 69 6c 65 43 6c 61 73 73 40 40, rendered as ?AVFileClass@@, plus ?AVRawFileClass@@ and ?AVBufferIOFileClass@@. Reading the first four bytes of each immediate as a little endian VA gives 0x00000000, outside all sections. There is no long printable English sentence and no printable symbol name suitable for GetProcAddress. Verdict H2: process lifecycle calls with structured RTTI related payloads. The caller arguments to TerminateProcess are not inferred beyond the two bodies observed.

## Q2: generic helper bodies and four forwarding wrappers

Strict body 0x7cbec1 through first ret is 4 rows and 9 bytes, raw hex 6a0de82d1b000059c3: push 0xd, direct E8 to 0x7cd9f5, pop ecx, ret. Strict body 0x7cbeca is 4 rows and 9 bytes, raw hex 6a0de8851b000059c3, direct E8 to 0x7cda56. Strict body 0x7cbed3 is 12 rows and 26 bytes, raw hex 568b7424083b74240c730d8b0685c07402ffd083c604ebed5ec3: esi starts at [esp+8], limit is [esp+0xc], each dword is loaded, tested and non null entries are invoked by ffd0 call eax at 0x7cbee4. Cursor references to 0xb78bc0 and 0xb78bbc are zero in all three strict bodies, as are rep movs, vtable literal stores, 0x5518 writes, sub esp and absolute address stores.

Exact decoded E8 in edge census: 0x7cbec1 has 2 edges from 0x7c970d and 0x7cbe1d; 0x7cbeca has 2 from 0x7c9781 and 0x7cbea8; 0x7cbed3 has 4 from 0x7cbdc4, 0x7cbdd3, 0x7cbe8b and 0x7cbe9c; 0x7cbe1c has 4 from 0x7cbde4, 0x7cbdf5, 0x7cbe04 and 0x7cbe13. Fake targets 0x7cbec2, 0x7cbecb, 0x7cbed4 and 0x7cbe1d have zero edges. Fake globals 0xb78bc1 and 0xb78bbd have zero operand references.

The region from ret 0x7cbddb to ret 0x7cbe1b is four separate 3 row wrappers, one per E8 call into 0x7cbe1c. Each pushes three arguments, calls 0x7cbe1c, adds 0xc to esp and returns. There are 10 immediate pushes, 4 E8 calls and 0 absolute address stores in the 24 row span. These forward arguments rather than register pointers into the function pointer range. Verdict H2: generic helpers and forwarding wrappers. No runtime registration claim is made.

## Verification

- Free executor task 1766, work/cn:hy4flash-free, requested 80 turns, actual 11 turns, no overtime, delivered _r299/cardA/evidence.py, result.txt and SUMMARY_A.md, verdict H2, result sha256 24eb61f2d90fc5a4583ea545e009955923b6a5deb849707461d00b2cd81f0ca6.
- Free executor task 1767, work/cn:hy4flash-free, requested 80 turns, actual 14 turns, no overtime, delivered _r299/cardB/evidence.py, result.txt and SUMMARY_B.md, verdict H2.
- Free auditor task 1768, work/cn:hy4flash-free, requested 80 turns, actual 18 turns, elapsed 12.85 min against 8 min budget with [OVERTIME] recorded, delivered lead/next_re_20261117_r14/_r299/audit/audit_r299.py and audit_out.txt, 17/17 assertions PASS, audit_out sha256 4c7de1db1086452278ec402f0e7e9b92161d3a4d74cfed4451f20a5c7f366ef6.
- Rule D: auditor conclusions were not taken on trust. Lead independent script recomputed 34/34 PASS over input hashes, row count, all E8 edges and fake targets, helper raw bytes, raw import mapping, RTTI windows, artifact hashes, LF and backtick integrity and audit assertion count.
- All card and audit artifacts are LF only with zero CR bytes and zero backticks. No orphan forensic process remains. No dynamic claim, no gate or FACT_INDEX edit.
