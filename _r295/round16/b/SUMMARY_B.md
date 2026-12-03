# R295 round16 card B summary: pointer-memory-loaded vt table provenance scan

PTR_PROVENANCE_VERDICT=H2

Static only. One run. No gamemd.exe launch, no whole-text detail disassembly,
no invariant-file writes, no backticks. Reproduce: python3 _r295/round16/b/evidence_b.py

## Measured numbers

- PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- Corpus sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, lines 1392706
- Strict tables 23; table-list sha256 3790e772825ef1e3f7f6535f4709b9437526c187753c0398d267a165d2ab65e0
- Slot targets 161
- Pointer memory sites (aligned, .data/.rdata) 0
- Raw dword occurrences in .data/.rdata 0: aligned 0, unaligned 0
- Raw LE occurrences in .text 89: immediate 89, displacement 0, other 0
- Load hits from pointer sites 0
- Qualifying chains 0
- Failed checks 0

## Pointer sites by section and alignment

| section | alignment | count | first addresses |
|---|---|---|---|
| .data | aligned | 0 | none |
| .data | unaligned | 0 | none |
| .rdata | aligned | 0 | none |
| .rdata | unaligned | 0 | none |

## Loads from those sites

No decoded instruction loads a pointer-memory site into a register.

## Qualifying chains

No chain exists: no register-indirect slot-target write follows a pointer-site load in the same body.

## Table-address raw occurrences by location type

| location type | count | first addresses |
|---|---|---|
| .data aligned | 0 | none |
| .data unaligned | 0 | none |
| .rdata aligned | 0 | none |
| .rdata unaligned | 0 | none |
| .text immediate field | 89 | 0x5cb3ca, 0x5cb3e2, 0x5cb545, 0x5cb6c2, 0x5cb723 |
| .text displacement field | 0 | none |
| .text other | 0 | none |

## Controls

- Synthetic pointer site 0x640010 holding 0x7ee938 with mov eax,[site] then mov [eax+4],imm: PASS, loads 1, chains 1.
- Real value store 0x5cbd8d: PASS (mov dword ptr [esi], 0x7ee938), contrast only, not a pointer-site load.
- Negative 0x7eeb00: strict RTTI FAIL as expected, pointer sites 0, loads 0.
- Bounded detail candidates 0; register match PASS.

## Interpretation

H2: no qualifying pointer-memory provenance chain was found. The negative-result residual path is constructively excluded by the pointer-site scan with controls passing.

## Artifacts

- evidence_b.py one-shot script; result_b.txt full stdout except final self-hash and DONE lines; SUMMARY_B.md this file.
