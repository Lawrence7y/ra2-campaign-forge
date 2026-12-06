S346 R346 Card B Summary - IAT call enumeration and API roles in three writer bodies

Verdict: H2 (free-side body), with one qualification stated below.

Scope and artifacts
Requested budget: 80 turns. Actual executor tool-call rounds: 12 (including this summary write).
Artifacts: _r346/cardB/evidence.py, _r346/cardB/result.txt, _r346/cardB/SUMMARY_B.md.
All artifacts are LF only, zero CR, zero backticks. No gamemd.exe was launched. No whole-text detail disassembly was used. One streaming TSV pass and one PE pass were used per evidence run.

Hashes and corpus
TSV: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv
TSV sha256 actual: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
TSV sha256 expected: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
TSV hash match: PASS
TSV physical lines: 1392706; expected 1392706; match PASS
TSV parse failures: 0
PE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
PE sha256 actual: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
PE sha256 expected: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
PE hash match: PASS
PE image base: 0x400000; machine 0x014c; sections 16; import descriptors 16; IAT slots 372.

Per-body IAT tables
B1 0x7cf79c..0x7cf7bc: instruction rows 7. ff15/ff16 byte occurrences 0. IAT calls 0. Names present: none. Names absent: all imported APIs, including HeapFree and any allocation-family API.
B2 0x7cf7e8..0x7cfb12: instruction rows 264. ff15/ff16 byte occurrences 1. IAT calls 1.
  Address 0x7cfaac; bytes ff157c127e00; mnemonic call; operands dword ptr [0x7e127c]; opcode ff15; target VA 0x7e127c; RVA 0x3e127c; DLL KERNEL32.dll; API HeapFree; hint 415; thunk RVA 0x7932fc; hint/name RVA 0x79452e; raw thunk dword 0x410c64.
  Other non-IAT call rows in B2: call edi at 0x7cfa3f, call edi at 0x7cfa9a, direct call 0x7ca090 at 0x7cfad6. These are not IAT calls and are not resolved to imported API names.
  Names present: HeapFree only. Names absent: allocation-family APIs, reset-specific APIs, every other imported API.
B3 0x7cfb13..0x7cfe1b: instruction rows 275. ff15/ff16 byte occurrences 0. IAT calls 0. Names present: none. Names absent: all imported APIs, including HeapFree and any allocation-family API. Other non-IAT call rows in B3: direct call 0x7cfe1c at 0x7cfbdf, direct call 0x7cfecd at 0x7cfbee.

Per-body tracked-global field-write tables
Tracked globals: 0xb78b88, 0xb78b90, 0xb78b98. Direction is based on the first operand of the instruction.
B1 writes (1):
  0x7cf79c; bytes 8325908bb70000; mnemonic and; operands dword ptr [0xb78b90], 0; global 0xb78b90; guard clear.
  No write to 0xb78b88 or 0xb78b98.
B2 writes (2):
  0x7cfb03; bytes a3908bb700; mnemonic mov; operands dword ptr [0xb78b90], eax; global 0xb78b90; removal bookkeeping write.
  0x7cfb08; bytes 8935888bb700; mnemonic mov; operands dword ptr [0xb78b88], esi; global 0xb78b88; removal bookkeeping write.
  No write to 0xb78b98.
  Supporting context in B2: before the writes the body calls HeapFree at 0x7cfaac using the pointer loaded from 0xb78b90, reads the count at 0xb78b94, computes a new pointer from 0xb78b98, calls 0x7ca090, decrements 0xb78b94, and conditionally subtracts 0x14 from eax before storing it into 0xb78b90. This is removal and compaction bookkeeping, not allocation and not a reset signature.
B3 writes (1):
  0x7cfe08; bytes 8325908bb70000; mnemonic and; operands dword ptr [0xb78b90], 0; global 0xb78b90; guard clear.
  No write to 0xb78b88 or 0xb78b98.
Write signature comparison:
  B1: 0x7cf79c:g0xb78b90:and:8325908bb70000
  B2: 0x7cfb03:g0xb78b90:mov:a3908bb700; 0x7cfb08:g0xb78b88:mov:8935888bb700
  B3: 0x7cfe08:g0xb78b90:and:8325908bb70000
B1 and B3 share the same field-write signature and both lack IAT calls. B2 is the only body with an IAT call and the only body with mov-based tracked-global writes.

Hypothesis disposition from emitted output
H1 rejected: B1 has no IAT call and no allocation-family API; its only tracked write is a guard clear.
H2 accepted as the best and only supported hypothesis: B2 contains exactly one IAT call, uniquely resolved to KERNEL32.dll HeapFree (free family), and its two tracked-global writes are removal bookkeeping values derived from the freed-entry compaction path. Qualification: the card wording "only removals or guard clears" is satisfied semantically as removal bookkeeping, not as literal guard-clear-only writes; the writes are mov instructions at 0x7cfb03 and 0x7cfb08. If that wording is read strictly literally, H2 is partially rather than exactly supported, but no other hypothesis has any positive support.
H3 rejected: B3 has no IAT calls and its field-write signature equals B1, so it is not distinguishable from B1 by API plus field-write direction. Its two direct calls are not IAT calls and do not supply imported API names.
H4 rejected: the single IAT target maps to exactly one import slot; fake RVAs 0x3e127d and 0x3e1291 map to zero slots.

Controls
CTRL_HASH_TSV PASS
CTRL_HASH_PE PASS
CTRL_TSV_ROWS PASS
CTRL_TSV_PARSE_FAILURES PASS
CTRL_START_END_UNIQUE PASS (each range start and end row exists exactly once)
CTRL_IAT_TARGETS_UNIQUE PASS (every IAT target maps to exactly one slot)
CTRL_FAKE_RVA 0x3e127d MATCHES 0 PASS
CTRL_FAKE_RVA 0x3e1291 MATCHES 0 PASS
CTRL_PE_BYTES_MATCH_TSV PASS (body instruction bytes from TSV equal PE bytes at every IAT call address and every tracked-global write address)
CTRL_ALL PASS

Limits
No runtime call-order claim is made. An API name is not taken as proof of actual invocation. No object identity beyond static evidence is claimed. Register-indirect and direct call targets inside the bodies are listed but are not mapped to imported API names because they are not IAT slots.
