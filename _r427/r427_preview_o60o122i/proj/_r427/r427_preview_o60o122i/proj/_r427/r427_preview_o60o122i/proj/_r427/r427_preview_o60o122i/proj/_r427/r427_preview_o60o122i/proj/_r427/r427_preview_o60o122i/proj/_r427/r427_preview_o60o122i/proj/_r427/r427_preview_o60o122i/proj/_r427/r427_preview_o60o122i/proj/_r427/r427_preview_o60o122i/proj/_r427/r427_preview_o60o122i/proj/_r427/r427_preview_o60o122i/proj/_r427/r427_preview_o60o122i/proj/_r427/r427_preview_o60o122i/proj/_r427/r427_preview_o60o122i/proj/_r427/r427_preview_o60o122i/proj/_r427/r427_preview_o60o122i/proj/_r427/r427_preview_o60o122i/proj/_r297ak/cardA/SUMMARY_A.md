# R297AK Card A summary

Verdict: H1.

The 34 non-stack byte stores at object offset 0x2d are not uniformly standalone flag setters. Across 30 distinct ret-bounded writer bodies, 16 bodies contain an immediate dword store of a literal in 0x7e0000 to 0x810000, and 2 more bodies have no local vptr store but are invoked by exact decoded E8 or E9 callers whose own ret-bounded bodies contain such stores. Combined H1 evidence covers 18 of 30 bodies. H2 would require all 30 bodies to have no local vptr store and no caller linkage to a vptr-storing body; only 12 bodies meet that condition.

Exact counts:

- insn.tsv rows: 1392706.
- Offset 0x2d stores: 34 total.
- Source forms: 9 immediate, 25 eight-bit register.
- Base groups: eax 2, ecx 4, edi 2, edx 1, esi 25.
- Distinct ret-bounded bodies: 30.
- Bodies with a local vptr literal store: 16.
- Bodies with direct calls only and no local vptr store: 11.
- Thin wrappers with neither a local vptr store nor a direct call: 3.
- Bodies invoked from a vptr-storing caller body: 2, starts 0x4326be and 0x723e9e.
- Bodies with neither local nor caller-body vptr evidence: 12.
- H1 combined: 18 of 30.
- H2 uniform standalone: 12, rejected.

Key body evidence:

- The two focus stores 0x723ea2 and 0x723eb2 are in body start 0x723e9e, end 0x723f6a. Exact decoded in-range caller count is 21; one exact caller at 0x4b74a7 lies in caller body 0x4b6c2c, which contains 18 vptr literal stores. Exact start-target edges are 0 because the ret-bounded start is a NOP at 0x723e9e while real call targets are 0x723ea0, 0x723eb0, and 0x723ec0.
- Busiest bodies by exact decoded in-range edges are 0x723e9e with 21, 0x63d9b6 with 4, and 0x723e57 with 4.
- The local vptr-store body starts are 0x4b53d1, 0x4e24f7, 0x4e2a4c, 0x55737d, 0x55819e, 0x5cca13, 0x5ccc21, 0x633cbd, 0x633d29, 0x63d9b6, 0x723e57, 0x76aae9, 0x76b1a3, 0x7b19ba, 0x7b1aa8, and 0x7b2778.

Byte anchors and controls:

- All 30 ret-bounded body starts and ends were verified from PE raw bytes with image base 0x400000. Representative anchors: 0x432687 start byte 90, 0x4326bb ret byte c2; 0x723e9e start byte 90, 0x723f6a ret byte c2; 0x4b53d1 start byte 90, 0x4b54d6 ret byte c2; 0x633d29 start byte 90, 0x633e47 ret byte c3. All are listed in result.txt.
- Fake offset 0x2e produced 6 rows, different from the 34 rows at offset 0x2d.
- Positive decode control e8f1600000 at 0x40100a decodes to 0x407100.
- Negative PE control byte at 0x6d024e is 8b, not c3.

Hashes:

- insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e.
- gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
- evidence.py sha256 49fc1873a85ea5c904e585d807e110158d9f34599d2c286e737f7cc57b713b8f.
- result.txt sha256 ffdf07c3cbfa0a6a2b77d8b8ef1ef621320d0880c7d13c7ee244ed10ffbf1c51.

Integrity:

- result.txt has 460 LF-terminated lines, 0 CR, 0 backticks.
- evidence.py has 422 LF-terminated lines, 0 CR, 0 backticks.
- Requested budget was 80 turns. Actual executor turns used: not available from the card-local artifacts.

Scope note: this is a static-code classification only. It does not claim a runtime object identity, which vtable is live, or a dynamic construction sequence.
