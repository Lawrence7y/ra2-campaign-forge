# R295 round15 card B summary: register-indirect in-place slot mutation scan

MUTATE_VERDICT=H2

Static only. One run. No gamemd.exe launch, no whole-text detail disassembly,
no invariant-file writes, no backticks. Reproduce: python3 _r295/round15/b/evidence_b.py

## Measured numbers

- PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- Corpus sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, lines 1392706
- Strict tables 23; table-list sha256 3790e772825ef1e3f7f6535f4709b9437526c187753c0398d267a165d2ab65e0
- Slot targets 161
- Step2 provenance candidate sites 89
- Provenance loads into targets 0
- Qualifying mutations 0
- Mutations outside step2 set 0
- Raw LE table bytes in .text 89: immediate 89, displacement 0, other 0
- Round13 value stores 89; overlap with mutations 0
- Failed checks 0

## Candidate list (address, bytes, mnemonic, operands, immediate, base, disp)

| addr | bytes | mnemonic | operands | imm | base | disp |
|---|---|---|---|---|---|---|
| 0x5cb3c8 | c70614e87e00 | mov | dword ptr [esi], 0x7ee814 | 0x7ee814 | esi | 0 |
| 0x5cb3e0 | c70114e87e00 | mov | dword ptr [ecx], 0x7ee814 | 0x7ee814 | ecx | 0 |
| 0x5cb543 | c70614e87e00 | mov | dword ptr [esi], 0x7ee814 | 0x7ee814 | esi | 0 |
| 0x5cb6c0 | c701e8e87e00 | mov | dword ptr [ecx], 0x7ee8e8 | 0x7ee8e8 | ecx | 0 |
| 0x5cb721 | c70610e97e00 | mov | dword ptr [esi], 0x7ee910 | 0x7ee910 | esi | 0 |
| 0x5cb756 | c70610e97e00 | mov | dword ptr [esi], 0x7ee910 | 0x7ee910 | esi | 0 |
| 0x5cb77b | c706e8e87e00 | mov | dword ptr [esi], 0x7ee8e8 | 0x7ee8e8 | esi | 0 |
| 0x5cbd6a | c70610e97e00 | mov | dword ptr [esi], 0x7ee910 | 0x7ee910 | esi | 0 |
| 0x5cbd8d | c70638e97e00 | mov | dword ptr [esi], 0x7ee938 | 0x7ee938 | esi | 0 |
| 0x5cc296 | c70610e97e00 | mov | dword ptr [esi], 0x7ee910 | 0x7ee910 | esi | 0 |
| 0x5cc2ca | c70660e97e00 | mov | dword ptr [esi], 0x7ee960 | 0x7ee960 | esi | 0 |
| 0x5cc2f6 | c70610e97e00 | mov | dword ptr [esi], 0x7ee910 | 0x7ee910 | esi | 0 |
| 0x5cc31b | c706e8e87e00 | mov | dword ptr [esi], 0x7ee8e8 | 0x7ee8e8 | esi | 0 |
| 0x5cc795 | c706e8e87e00 | mov | dword ptr [esi], 0x7ee8e8 | 0x7ee8e8 | esi | 0 |
| 0x5cc7c8 | c70688e97e00 | mov | dword ptr [esi], 0x7ee988 | 0x7ee988 | esi | 0 |
| 0x5cc827 | c70688e97e00 | mov | dword ptr [esi], 0x7ee988 | 0x7ee988 | esi | 0 |
| 0x5cc841 | c706e8e87e00 | mov | dword ptr [esi], 0x7ee8e8 | 0x7ee8e8 | esi | 0 |
| 0x5cca71 | c706b0e97e00 | mov | dword ptr [esi], 0x7ee9b0 | 0x7ee9b0 | esi | 0 |
| 0x5ccc81 | c706b0e97e00 | mov | dword ptr [esi], 0x7ee9b0 | 0x7ee9b0 | esi | 0 |
| 0x5cce47 | c706b0e97e00 | mov | dword ptr [esi], 0x7ee9b0 | 0x7ee9b0 | esi | 0 |
| 0x5cce7a | c706e8e87e00 | mov | dword ptr [esi], 0x7ee8e8 | 0x7ee8e8 | esi | 0 |
| 0x5cd361 | c706e8e87e00 | mov | dword ptr [esi], 0x7ee8e8 | 0x7ee8e8 | esi | 0 |
| 0x5cd387 | c706d8e97e00 | mov | dword ptr [esi], 0x7ee9d8 | 0x7ee9d8 | esi | 0 |
| 0x5cd3a6 | c706d8e97e00 | mov | dword ptr [esi], 0x7ee9d8 | 0x7ee9d8 | esi | 0 |
| 0x5cd3b1 | c706e8e87e00 | mov | dword ptr [esi], 0x7ee8e8 | 0x7ee8e8 | esi | 0 |
| 0x5cd5a5 | c706e8e87e00 | mov | dword ptr [esi], 0x7ee8e8 | 0x7ee8e8 | esi | 0 |
| 0x5cd5e3 | c70600ea7e00 | mov | dword ptr [esi], 0x7eea00 | 0x7eea00 | esi | 0 |
| 0x5ce4da | c706e8e87e00 | mov | dword ptr [esi], 0x7ee8e8 | 0x7ee8e8 | esi | 0 |
| 0x5ce505 | c7062cea7e00 | mov | dword ptr [esi], 0x7eea2c | 0x7eea2c | esi | 0 |
| 0x5ce67a | c706e8e87e00 | mov | dword ptr [esi], 0x7ee8e8 | 0x7ee8e8 | esi | 0 |
| 0x5ce6a5 | c7062cea7e00 | mov | dword ptr [esi], 0x7eea2c | 0x7eea2c | esi | 0 |
| 0x5ce7b6 | c7062cea7e00 | mov | dword ptr [esi], 0x7eea2c | 0x7eea2c | esi | 0 |
| 0x5ce7c6 | c706e8e87e00 | mov | dword ptr [esi], 0x7ee8e8 | 0x7ee8e8 | esi | 0 |
| 0x5ceb69 | c706e8e87e00 | mov | dword ptr [esi], 0x7ee8e8 | 0x7ee8e8 | esi | 0 |
| 0x5ceb86 | c70610e97e00 | mov | dword ptr [esi], 0x7ee910 | 0x7ee910 | esi | 0 |
| 0x5cebaf | c706e8e87e00 | mov | dword ptr [esi], 0x7ee8e8 | 0x7ee8e8 | esi | 0 |
| 0x5cebd6 | c70610e97e00 | mov | dword ptr [esi], 0x7ee910 | 0x7ee910 | esi | 0 |
| 0x5cebff | c706e8e87e00 | mov | dword ptr [esi], 0x7ee8e8 | 0x7ee8e8 | esi | 0 |
| 0x5cec26 | c70610e97e00 | mov | dword ptr [esi], 0x7ee910 | 0x7ee910 | esi | 0 |
| 0x5cec4f | c706e8e87e00 | mov | dword ptr [esi], 0x7ee8e8 | 0x7ee8e8 | esi | 0 |
| 0x5cec77 | c70688e97e00 | mov | dword ptr [esi], 0x7ee988 | 0x7ee988 | esi | 0 |
| 0x5cec95 | c706e8e87e00 | mov | dword ptr [esi], 0x7ee8e8 | 0x7ee8e8 | esi | 0 |
| 0x5cecb6 | c706b0e97e00 | mov | dword ptr [esi], 0x7ee9b0 | 0x7ee9b0 | esi | 0 |
| 0x5cecee | c706e8e87e00 | mov | dword ptr [esi], 0x7ee8e8 | 0x7ee8e8 | esi | 0 |
| 0x5ced16 | c706d8e97e00 | mov | dword ptr [esi], 0x7ee9d8 | 0x7ee9d8 | esi | 0 |
| 0x5ced25 | c706e8e87e00 | mov | dword ptr [esi], 0x7ee8e8 | 0x7ee8e8 | esi | 0 |
| 0x5ced46 | c70600ea7e00 | mov | dword ptr [esi], 0x7eea00 | 0x7eea00 | esi | 0 |
| 0x5ced55 | c706e8e87e00 | mov | dword ptr [esi], 0x7ee8e8 | 0x7ee8e8 | esi | 0 |
| 0x5ced76 | c7062cea7e00 | mov | dword ptr [esi], 0x7eea2c | 0x7eea2c | esi | 0 |
| 0x5ced8a | c706e8e87e00 | mov | dword ptr [esi], 0x7ee8e8 | 0x7ee8e8 | esi | 0 |
| 0x5cedea | c70694ea7e00 | mov | dword ptr [esi], 0x7eea94 | 0x7eea94 | esi | 0 |
| 0x5cee16 | c70774ea7e00 | mov | dword ptr [edi], 0x7eea74 | 0x7eea74 | edi | 0 |
| 0x5cee2f | c7464454ea7e00 | mov | dword ptr [esi + 0x44], 0x7eea54 | 0x7eea54 | esi | 68 |
| 0x5cee70 | c74644f4ea7e00 | mov | dword ptr [esi + 0x44], 0x7eeaf4 | 0x7eeaf4 | esi | 68 |
| 0x5cee93 | c7462cd4ea7e00 | mov | dword ptr [esi + 0x2c], 0x7eead4 | 0x7eead4 | esi | 44 |
| 0x5ceec0 | c706b4ea7e00 | mov | dword ptr [esi], 0x7eeab4 | 0x7eeab4 | esi | 0 |
| 0x5cf94e | c70754eb7e00 | mov | dword ptr [edi], 0x7eeb54 | 0x7eeb54 | edi | 0 |
| 0x5cf967 | c70634eb7e00 | mov | dword ptr [esi], 0x7eeb34 | 0x7eeb34 | esi | 0 |
| 0x5cf987 | c7450014eb7e00 | mov | dword ptr [ebp], 0x7eeb14 | 0x7eeb14 | ebp | 0 |
| 0x5d00d2 | c74654b4eb7e00 | mov | dword ptr [esi + 0x54], 0x7eebb4 | 0x7eebb4 | esi | 84 |
| 0x5d00f7 | c7463c94eb7e00 | mov | dword ptr [esi + 0x3c], 0x7eeb94 | 0x7eeb94 | esi | 60 |
| 0x5d011c | c7462474eb7e00 | mov | dword ptr [esi + 0x24], 0x7eeb74 | 0x7eeb74 | esi | 36 |
| 0x5d16c6 | c70674eb7e00 | mov | dword ptr [esi], 0x7eeb74 | 0x7eeb74 | esi | 0 |
| 0x5d1716 | c70674eb7e00 | mov | dword ptr [esi], 0x7eeb74 | 0x7eeb74 | esi | 0 |
| 0x5d1766 | c70694eb7e00 | mov | dword ptr [esi], 0x7eeb94 | 0x7eeb94 | esi | 0 |
| 0x5d17b6 | c70694eb7e00 | mov | dword ptr [esi], 0x7eeb94 | 0x7eeb94 | esi | 0 |
| 0x5d1806 | c706b4eb7e00 | mov | dword ptr [esi], 0x7eebb4 | 0x7eebb4 | esi | 0 |
| 0x5d1856 | c706b4eb7e00 | mov | dword ptr [esi], 0x7eebb4 | 0x7eebb4 | esi | 0 |
| 0x5d18a6 | c706b4ea7e00 | mov | dword ptr [esi], 0x7eeab4 | 0x7eeab4 | esi | 0 |
| 0x5d18f6 | c706b4ea7e00 | mov | dword ptr [esi], 0x7eeab4 | 0x7eeab4 | esi | 0 |
| 0x5d1946 | c706d4ea7e00 | mov | dword ptr [esi], 0x7eead4 | 0x7eead4 | esi | 0 |
| 0x5d1996 | c706d4ea7e00 | mov | dword ptr [esi], 0x7eead4 | 0x7eead4 | esi | 0 |
| 0x5d19e6 | c706f4ea7e00 | mov | dword ptr [esi], 0x7eeaf4 | 0x7eeaf4 | esi | 0 |
| 0x5d1a36 | c706f4ea7e00 | mov | dword ptr [esi], 0x7eeaf4 | 0x7eeaf4 | esi | 0 |
| 0x5d1aec | c707e4eb7e00 | mov | dword ptr [edi], 0x7eebe4 | 0x7eebe4 | edi | 0 |
| 0x652a34 | c70754eb7e00 | mov | dword ptr [edi], 0x7eeb54 | 0x7eeb54 | edi | 0 |
| 0x652a5a | c70754eb7e00 | mov | dword ptr [edi], 0x7eeb54 | 0x7eeb54 | edi | 0 |
| 0x652c33 | c70674eb7e00 | mov | dword ptr [esi], 0x7eeb74 | 0x7eeb74 | esi | 0 |
| 0x652c5b | c7875c12000074eb7e00 | mov | dword ptr [edi + 0x125c], 0x7eeb74 | 0x7eeb74 | edi | 4700 |
| 0x6568f9 | c70654eb7e00 | mov | dword ptr [esi], 0x7eeb54 | 0x7eeb54 | esi | 0 |
| 0x656a41 | c740f854eb7e00 | mov | dword ptr [eax - 8], 0x7eeb54 | 0x7eeb54 | eax | -8 |
| 0x6587d3 | c70674eb7e00 | mov | dword ptr [esi], 0x7eeb74 | 0x7eeb74 | esi | 0 |
| 0x6587fb | c7875c12000074eb7e00 | mov | dword ptr [edi + 0x125c], 0x7eeb74 | 0x7eeb74 | edi | 4700 |
| 0x658d7c | c70674eb7e00 | mov | dword ptr [esi], 0x7eeb74 | 0x7eeb74 | esi | 0 |
| 0x6ac8ec | c70674eb7e00 | mov | dword ptr [esi], 0x7eeb74 | 0x7eeb74 | esi | 0 |
| 0x6ac92a | c70654eb7e00 | mov | dword ptr [esi], 0x7eeb54 | 0x7eeb54 | esi | 0 |
| 0x76c3c1 | c7450054ea7e00 | mov | dword ptr [ebp], 0x7eea54 | 0x7eea54 | ebp | 0 |
| 0x76c8ed | c703f4ea7e00 | mov | dword ptr [ebx], 0x7eeaf4 | 0x7eeaf4 | ebx | 0 |
| 0x76f228 | c706f4ea7e00 | mov | dword ptr [esi], 0x7eeaf4 | 0x7eeaf4 | esi | 0 |

## Bounded detail confirmation

64 candidate addresses decoded with detail True in 16-byte windows.
No mutation chain exists, so no write register required confirmation.

## Controls

Positive write 0x5cbd8d: PASS (mov dword ptr [esi], 0x7ee938).
Synthetic table-base chain 0x7ee938 plus mov [eax+4]: PASS.
Positive call 0x5d0626 to 0x7c8b3d: PASS.
Negative 0x7eeb00: RTTI FAIL as expected, base candidates 0.

## Interpretation

H2: no decoded instruction writes into a table slot through a register-indirect destination whose base register carries table base provenance in the same ret-bounded body. The 89 round13 stores remain out-of-line vt pointer stores into object fields; overlap with mutations is 0.

## Artifacts

- evidence_b.py one-shot script; result_b.txt full stdout; SUMMARY_B.md this file.
