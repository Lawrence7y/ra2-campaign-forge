# R307B Audit

Role: auditor, family hy4. Static only: one streaming TSV pass, bounded PE reads, symbols.json. No gamemd.exe launch, no whole-text detail disassembly. I formed both answers from the raw corpus with my own script before reading SUMMARY_A.md and SUMMARY_B.md; I read the summaries only after audit_out.txt was written.

Deliverables:

- audit.py: 459 lines, 18939 bytes, sha256 a6e73b3ce2ceecda34865eac8ade832dac4ccd708846b87aac87bee960aa0d7f
- audit_out.txt: 403 lines, 18193 bytes, sha256 df18a06161ff5b2572675e8ca6042e7be88a312d179df0dba813b286a4a788f8
- AUDIT.md: this file

## Data verification and corpus census

All three hashes passed: TSV 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, PE 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, symbols 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688. TSV row count was 1392706. The pass found 19 b78bc4 operand rows and 4 87c2a8 operand rows.

## Q1 answer: divergent field-offset profiles

Own profile predicate: for each strict body from the nearest preceding ret through the first following ret, capped at 200 instructions, track registers holding the global table base T and the loaded object pointer O, then record the tuple of index scales used to load O from T, all constant displacements from O, whether O is passed to a call, and whether O is compared with zero. Body construction and register propagation are implemented independently in audit.py; I did not reuse the executor algorithm.

Own histogram over the 17 reader sites:

- 6 sites, scale 4, offsets 0xc and 0x10, call use, zero comparison: 7d2dc3, 7d2dde, 7d2e11, 7d2e1a, 7d2e30, 7d2e42
- 4 sites, no explicit scale from T, offset 0xc, call use, zero comparison: 7d3419, 7d3442, 7d3454, 7d3461
- 3 sites, scale 4, offsets 0xc and 0x1c, call use, zero comparison: 7d57a7, 7d57ba, 7d57d8
- 3 sites, scale 4, offset 0xc, call use, zero comparison: 7cb277, 7cb290, 7cb2d2
- 1 site, no field offset, no call use, no zero comparison: 7cb397

Distinct profiles: 5. Largest profile: 6 out of 17. Therefore no single dominant profile supports one uniform consumer-side field-access type under an explicit identical-tuple rule. Offset 0xc recurs widely, but the complete access/use profiles diverge.

Agreement with SUMMARY_A.md: AGREEMENT. One-sentence reason: both independent passes choose the divergent/no-uniform-profile verdict and both observe the largest identical group at 6 of 17 sites, even though the exact call/zero classification of individual profiles differs by predicate details.

## Q2 answer: shared index domain

Strict accessor bodies: the four 87c2a8 sites are generic accessors. At 7cd9f8 and 7cda59, eax is loaded from the stack parameter [ebp+8]; 7cd9fc compares [eax*4 + 0x87c2a8] with zero; 7cda04 computes esi as the element address; 7cda5c pushes the indexed dword to an indirect call. In the four strict bodies, b78bc4 rows are 0, 87bf50 rows are 0, b79be0 rows are 0, and immediate 0x14 rows are 0. The 7cd991 body walks table pointers from 0x87c2a8 to 0x87c368 and skips four reserved slots.

Caller evidence establishes the index domain. At caller 7cb3f9..7cb416, the code verifies 0x87bf50 <= object address <= 0x87c1b0, computes (address - 0x87bf50) >> 5, adds 0x1c, then calls 0x7cd9f5. In bytes: 7cb3fd mov ecx, 0x87bf50; 7cb402 cmp eax, ecx; 7cb406 cmp eax, 0x87c1b0; 7cb40d sub eax, ecx; 7cb40f sar eax, 5; 7cb412 add eax, 0x1c; 7cb416 call 0x7cd9f5. At caller 7cb428..7cb435, the code loads an object index from [esp+4], tests cmp eax, 0x14, adds 0x1c, and calls the same getter. Thus object indices 0..19 are remapped to companion-table indices 0x1c..0x2f, inside the 48-dword array at 0x87c2a8.

Agreement with SUMMARY_B.md: AGREEMENT. One-sentence reason: both independent passes conclude that 0x87c2a8 shares the 20-way object index domain, with the decisive evidence being the object-address to index computation at 7cb416 and the cmp eax, 0x14 bound plus 0x1c remap at 7cb428..7cb435.

## PE byte anchors and data sections

All 19 b78bc4 code sites and all four 87c2a8 code sites produced 24-byte and 32-byte PE anchors respectively, and every TSV byte string matched the corresponding PE prefix. The PE sections are .text rva 0x1000 raw 0x1000, .rdata rva 0x3e1000 raw 0x3e1000, .data rva 0x412000 raw 0x412000, .rsrc rva 0x77a000 raw 0x47e000, .detour rva 0x793000 raw 0x497000. Both 0x87bf50 and 0x87c2a8 fall in .data and are raw-backed, not BSS-like unbacked storage: 0x87bf50 at file offset 0x47bf50 has bytes e08bb70000000000e08bb70001010000; 0x87c2a8 at file offset 0x47c2a8 has bytes 000000003882b7000000000000000000. Symbol check found 0 addresses equal to 0x87bf50 + 0x20*k for k 0..19.

## Controls and output hygiene

- Positive control A: all 19 known b78bc4 rows found, including stores at 7cb365 and 7cb37e; PASS.
- Negative control A: fake token b78bc5 yielded 0 rows; PASS.
- Positive control B: all four known 87c2a8 rows found; PASS.
- Negative control B: fake token 87c2a9 yielded 0 rows; PASS.
- Gate: hash gate PASS; gate_all PASS.
- audit_out.txt CR count 0, backtick count 0, final LF present.
- audit.py CR count 0, backtick count 0, final LF present.

## Turn accounting

Requested budget: 80 turns. Actual turns used before this deliverable: 36. Including this final delivery turn: 37.
