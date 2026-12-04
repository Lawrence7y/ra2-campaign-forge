# R317 Continuation Audit: C1 and C2

Task ID: R317C-AUD
Role: auditor
Requested rounds: 80 (deliver once all checks are reproduced)

You are auditing two static claims about /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe. Do not trust the executor reports. Recompute from raw bytes with your own script.

Claim C1: 0x7cfe1c is a 53-instruction 177-byte arena-growth helper ending at ret c3 0x7cfecc, with IAT calls HeapReAlloc 0x7e12a4, HeapAlloc 0x7e1278, VirtualAlloc 0x7e1294 and HeapFree 0x7e127c, heap handle 0xb78b9c appearing 3 times and size global 0x87c584 zero times. 0x7cfecd is an 85-instruction 251-byte initializer ending at ret c3 0x7cffc7, with only a VirtualAlloc IAT call, no heap handle and no size global. Each has exactly one inbound E8 call from 0x7cfb13 at 0x7cfbdf and 0x7cfbee.

Claim C2: setter 0x7d06be has zero direct E8 callers and zero operand-token xrefs in .text; thunk 0x7d06e8 has exactly 3 direct E8 callers 0x7c9461, 0x7d1063, 0x7d33df and zero lea or register materializations of the setter or thunk immediately before a setter call; the setter body stores a caller-provided stack argument into slot 0xb782c8 and contains no thunk address immediate.

Controls you must verify: pefile with fast_load=False resolves 0x7e1278 as KERNEL32 HeapAlloc, 0x7e127c as HeapFree, 0x7e12a4 as HeapReAlloc, 0x7e1294 as VirtualAlloc. SHA-256 of the file equals 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476. ImageBase 0x400000, .text VA 0x401000, raw 0x1000, virtual size 0x3df38d. Token fake negatives 0x87c585, 0x7e1279, 0xb78b9d, 0x7d06bf, 0xb782c9, 0x7d06e9 all zero in the relevant bodies.

Deliverables in /home/t628/projects/ra2-campaign-forge/_r317/auditC/: verify.py, RESULT.txt, AUDIT.md. One invocation of verify.py must print every check as PASS or FAIL plus a final verdict for C1 and C2. Use disasm_lite or detail=False for wide scans and detail only on hit bodies. Never call md.disasm() with detail=True on the whole .text.

Report any discrepancy, especially body extents, call xref counts, import symbol resolution and operand-token versus raw-byte hit conventions. No backticks in card or report.
