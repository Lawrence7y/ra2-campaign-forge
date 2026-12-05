# R323X Audit X - independent recomputation summary

Role: auditor (hy4). Scope: independent verification of R323X cards A and B from the same three corpora. No executor script was imported or trusted. No gamemd.exe launch. One TSV stream, bounded PE reads, static symbols.json only.

## VERDICT CLASSIFICATIONS

- Card A (executor H2: the two 0x477db0 stores are high-offset fields of the same ESI parent object): AGREE.
- Card B (executor H2: zero static bindings from band absolute-indirect sites to parent constructor peers): AGREE, with a scope note recorded below.

## Card A - exact recombined counts

- Parent body 0x665647..0x667a26, body rows scanned.
- Immediate 0x7e4dd8 stores in body: 55 (matches executor claim).
- Group by nearest preceding constructor-direct call:
  - 0x477be0: 53 stores, address 0x665b53..0x667130, bases esi and ebp (one [ebp] store at 0x663388).
  - 0x477db0: 2 stores, address 0x66713f and 0x667162, both base esi, displacements 0x13c8 and 0x13f0.
- Four call sites recomputed from bytes:
  - 0x665fe8 e8f31be1ff call 0x477be0; lea ecx,[esi+0x6cc]; store 0x665ff9 [esi+0x6cc].
  - 0x66607d e85e1be1ff call 0x477be0; lea ecx,[esi+0x734]; store 0x66608e [esi+0x734].
  - 0x66713a e8710ce1ff call 0x477db0; lea ecx,[esi+0x13c8]; store 0x66713f [esi+0x13c8].
  - 0x66715d e84e0ce1ff call 0x477db0; lea ecx,[esi+0x13f0]; store 0x667162 [esi+0x13f0].
- Base provenance: all four constructor arguments formed by lea ecx,[esi+disp]; no separate base register or allocation pattern at the 0x477db0 sites. db0 bases (esi) are a subset of be0 bases (ebp,esi).
- Displacement band: be0 slots 0x0000..0x13ac; db0 slots 0x13c8 and 0x13f0. Edge gap 0x13ac -> 0x13c8 is 0x1c, which is the dominant be0 ESI slot stride (35 occurrences). Two intervening ESI-relative scalar stores exist between the db0 slots: 0x66714a mov [esi+0x13e8],ebx and 0x667157 mov [esi+0x13ec],ebp. These make 0x13f0 contiguous with the same object tail rather than a separate object band. H1 branches (different base, genuinely separate band) fail; H2 supported.
- Auditor flag (does not change verdict): the executor's ESI_BASE_STRIDE_COUNTS included 0x28:1, but independent recomputation shows that 0x28 delta arises from the db0 pair 0x13c8 -> 0x13f0 itself, not from be0 peers. Excluding the sites under test, be0 consecutive deltas contain no 0x28. The correct H2 basis is the 0x1c edge gap plus the two intervening scalar stores, both reproduced here.
- Symbols: 988 classes total; one class matches exact key-VALUE fields (?$TypeList@H, vtable_va 0x7e4dd8). Executor reported 24 classes using a looser string-suffix match (e.g. any value ending in hex bytes 6cc/734/13c8/13f0); that difference is a method choice, not a contradicted fact.

## Card B - exact recombined counts

- Corpus call/jmp rows: recomputed; indirect call/jmp rows with instruction address in 0x7e1100..0x7e1400: 0 (band lies in PE .rdata at file offset 0x3e1100, non-executable).
- Executor's interpretation (absolute operand cell VA in band): 1460 call/jmp rows across 190 distinct cell VAs. Recomputed exactly: 1460 rows, 190 cells.
- Raw LE32 decode from each absolute cell: target equalities (0x665fe8, 0x66607d, 0x477be0, 0x477db0) = 0; fake-control equalities (0x665fe9, 0x66607e, 0x477be1, 0x477db1) = 0.
- 32-byte PE anchors per distinct cell: anchors with any target or fake dword = 0 of 190.
- symbols.json classes overlapping any observed cell VA (vtable_va, col_va, type_descriptor_va, vtable slots, vfuncs): 0 of 988.
- H2 zero-binding core is reproduced exactly under the executor's operand-cell interpretation.
- Scope note: the dispatch card text asks for indirect call/jmp rows whose instruction address lies in the band, which would yield 0 rows and thus H3 (vacuous). The executor reinterpreted the band as operand cell VA and chose H2. Both interpretations yield zero target/fake/symbol bindings; classification is AGREE on the reproduced zero-binding core, with this interpretation difference explicitly recorded.

## Controls

Positive controls:
- insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, match True.
- gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, match True.
- symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688, match True.
- TSV row count 1392706, match True.
- Image base 0x400000, match True.

Negative controls:
- Fake sites 0x665fe9, 0x66607e, 0x66713b: all absent (present False).
- Fake immediate 0x7e4dd9: 0 stores in body.
- Fake-control LE32 equalities: 0.
- Instruction-address-band call/jmp rows: 0.
- Output hygiene: audit.py 0 CR, 0 backtick; result.txt 0 CR, 0 backtick; this file 0 CR, 0 backtick. All LF only.

No site or immediate beyond the scope note and auditor flag above was found that an executor omitted. All six requested key sites were present with exact bytes and mnemonics; all 55 stores were enumerated.

## Files

- _r323/auditX/audit.py
- _r323/auditX/result.txt
- _r323/auditX/SUMMARY_AUDIT_X.md

## Turn count

Requested budget: 80 turns. Actual turn count: not exposed to the auditor by the harness. Work performed: one hash/environment probe, prompt reading, one script write, four script edits, one final evidence run, one summary write.
