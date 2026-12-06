# R318 Card B Summary

Role: R17 executor (hy4). No runtime execution, no gamemd.exe launch. Evidence produced by one streaming TSV pass plus bounded PE and symbols reads.

## Verdict

H2 (second alternative): 0x7d06e8 is a generic callback-invocation thunk by instruction shape, but the single decoded writer of 0xb782c8 stores a runtime caller-supplied value, not an immediate code address; no decoded writer ties the global to a named installed routine. H1 clause 1 (thunk shape) is confirmed, H1 clause 2 (named routine installed by a decoded writer) is not. H2 first alternative (allocator backend) is not supported by any emitted evidence and is not claimed.

## Body of 0x7d06e8 (strict, ret-delimited, 11 rows)

- 7d06e8 a1c882b700 mov eax, dword ptr [0xb782c8]
- 7d06ed 85c0 test eax, eax
- 7d06ef 740f je 0x7d0700 (null branch)
- 7d06f1 ff742404 push dword ptr [esp + 4] (forward one argument)
- 7d06f5 ffd0 call eax (indirect call through global)
- 7d06f7 85c0 test eax, eax
- 7d06f9 59 pop ecx
- 7d06fa 7404 je 0x7d0700 (zero-result branch)
- 7d06fc 6a01 push 1
- 7d06fe 58 pop eax
- 7d06ff c3 ret

Concatenated bytes: a1c882b70085c0740fff742404ffd085c05974046a0158c3. Body ends at first ret, no cap hit.

## Exact counts

- Corpus rows: 1392706
- Token 0xb782c8: 4 hits (3 reads at 7d06ca, 7d06e2, 7d06e8; 1 write at 7d06d2)
- Token 0x7d06e8 in operands: 3 hits, all direct calls (7c9461, 7d1063, 7d33df)
- Direct call xrefs to 0x7d06e8: 3; to 0x7d06be: 0
- Decode writers of global: 1 (7d06d2, mov dword ptr [0xb782c8], eax)
- Writer enclosing body: 44 rows, start 7d0681, ends ret at 7d06e1; writer value comes from 7d06c6 mov eax, dword ptr [esp + 0xc]
- Code-address immediates in writer bodies: 0; 0x7d06be immediates: 0; all code-range immediates: 17 (jump targets and two direct call targets 0x7cd9f5, 0x7cda56)
- Symbol lookups: 0x7d06be hits 0; 0x7d06e8 hits 0; classes 988
- Negative controls: fake 0xb782c9 operand hits 0; fake 0x7d06e9 operand hits 0 and call xrefs 0

## PE anchors (image base 0x400000)

- VA 0x7d06e8: .text rva 0x3d06e8 raw offset 0x3d06e8, 16 bytes a1c882b70085c0740fff742404ffd085
- VA 0xb782c8: .data rva 0x7782c8 computed raw offset 0x7782c8, no raw data (BSS zero-fill; SizeOfRawData 0x6c000, VirtualSize 0x367be4), bytes not present in file

## Controls

POS-B1 True, POS-B2 True, NEG-B1 True, NEG-B2 True, CONTROLS_ALL True.

## Hashes

- PE SHA256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- TSV SHA256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- Symbols SHA256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688

## Output hygiene

- result.txt: 136 lines, 5169 bytes, CR 0, backticks 0
- SUMMARY_B.md: LF only, CR 0, backticks 0

## Turn accounting

Requested budget 80 turns. Actual assistant turns used: 18 (recon, script write, four repairs, evidence runs, summary). Well within budget.
