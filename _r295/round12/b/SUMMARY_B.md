# R295 round12 card B: shared-slot internal call graph

CALLGRAPH_VERDICT=H1

Static only. No gamemd.exe launch, no whole-text detail disassembly, no invariant-file writes, no backticks. All numbers measured in one run.

## Verdict rationale

Distinct instruction-boundary callees: 0. Total real call references: 0. Cal referenced by both semantic groups: no. Raw E8/E9 byte hits in 256-byte windows: 31, of which instruction-boundary: 0, false-positive immediate or displacement: 0, outside function body (neighbouring code): 31. Corpus TSV call or jmp rows inside the eight bodies: 0.

## Evidence table

| source function | call instruction address | callee target | TSV mnemonic | reuse count across sources | table membership |
|---|---|---|---|---|---|
| 0x5d05f0 | none | none | absent (no call row in body) | 0 | 0x7eeb54:6,0x7eeb74:6 |
| 0x5d0660 | none | none | absent (no call row in body) | 0 | 0x7eeb34:6,0x7eeb94:6 |
| 0x5d06c0 | none | none | absent (no call row in body) | 0 | 0x7eeb14:6,0x7eebb4:6 |
| 0x5d07e0 | none | none | absent (no call row in body) | 0 | 0x7eea54:6,0x7eeaf4:6 |
| 0x5d07f0 | none | none | absent (no call row in body) | 0 | 0x7eeb54:1,0x7eeb74:1 |
| 0x5d0ae0 | none | none | absent (no call row in body) | 0 | 0x7eeb34:1,0x7eeb94:1 |
| 0x5d0d40 | none | none | absent (no call row in body) | 0 | 0x7eeb14:1,0x7eebb4:1 |
| 0x5d1460 | none | none | absent (no call row in body) | 0 | 0x7eea54:1,0x7eeaf4:1 |

## Table and sibling coverage

COL-prefixed seven-slot tables in 0x7ee800..0x7eec00: 23. The fourth sibling 0x7eeaf4 has slot1=0x5d1460 and slot6=0x5d07e0, which are the MSSfxEntry comparison and accessor functions respectively.

No instruction-boundary callee exists in any of the eight bodies, so no shared-callee pair or RTTI-family reuse can be claimed. The eight functions are leaf bodies in the corpus and in the decoded windows.

## Artifacts

- evidence_b.py: self-contained evidence script, one run, stdout captured to result_b.txt.
- result_b.txt: full stdout, 177 lines, LF only, ends with DONE.
- SUMMARY_B.md: this file.

Final artifact sha256 (measured after capture):
- evidence_b.py 38cbf703b3f2b8af5d2c7facc6331dd2ed9f1694342e2f940856765d31e3537f
- result_b.txt 6c3b7e079e6fdff4882deab7fb84ee223af86e4893a95a7aeaa5f0552f874721
- SUMMARY_B.md 9c2ac669598da253f450b23cd3ab890c1e6b61dc7411c2387b5808c2dd7dfaba
