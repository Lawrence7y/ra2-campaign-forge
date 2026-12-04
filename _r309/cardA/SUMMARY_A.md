# R309 Card A Summary: 87c2a8 lifecycle and the four reserved slots

## Verdict

H1. The strict body of the walker entered at 0x7cd989 excludes exactly four dword slots (0x87c2ac, 0x87c2cc, 0x87c2dc, 0x87c2ec) from its in-loop callback dispatch, then after the loop pushes exactly those same four dwords to the same indirect callee loaded at 0x7cd98b (mov edi, dword ptr [0x7e11e4]). The exclusion set equals the post-loop push set under the single explicit predicate, and all four post-loop pushes are followed by call edi. The 48-entry array at 0x87c2a8 (through 0x87c368 exclusive, stride 4) is therefore a mixed table: 44 ordinary dispatch entries plus four Reserved-Handle slots.

## Walker strict body

- Entry: 0x7cd989; nearest preceding ret at 0x7cd988, nearest following ret at 0x7cd9f4.
- Strict body row count: 34 (0x7cd989 through 0x7cd9f4 inclusive).
- Loop head: 0x7cd996 mov eax, [esi]; 0x7cd998 test eax,eax; 0x7cd99a je 0x7cd9c7 (null entries skipped).
- Four exclusions: cmp esi, 0x87c2ec / 0x87c2dc / 0x87c2cc / 0x87c2ac, each jumping to 0x7cd9c7 (the stride increment), bypassing both call edi and call 0x7c93e8.
- Ordinary dispatch: push eax; call edi (callback via 0x7e11e4), then push dword ptr [esi]; call 0x7c93e8, then pop ecx.
- Stride: add esi, 4 at 0x7cd9c7; loop bound cmp esi, 0x87c368; jl 0x7cd996 at 0x7cd9ca/0x7cd9d0.
- Post-loop: four push dword ptr [0x87c2cc/dc/ec/ac]; call edi pairs at 0x7cd9d2-0x7cd9f0, then pop edi; pop esi; ret.

The four reserved slots are not dead: they are consumed twice elsewhere in the TSV census, at 0x7cd967-0x7cd985 via indirect callee 0x7e11f4, and inside 0x7cd989 via indirect callee 0x7e11e4. The reserved role means they are withheld from the normal 44-entry dispatch path and consumed by dedicated sequences instead.

## Four-slot table

| Slot address | Index at base 0x87c2a8, stride 4 | In-loop exclusion (addr) | Post-loop push (addr) | PE file offset | LE dword at slot |
|---|---|---|---|---|---|
| 0x87c2ac | 1 | 0x7cd9b4 cmp esi, 0x87c2ac | 0x7cd9ea push dword ptr [0x87c2ac] | 0x47c2ac | 0x00b78238 |
| 0x87c2cc | 9 | 0x7cd9ac cmp esi, 0x87c2cc | 0x7cd9d2 push dword ptr [0x87c2cc] | 0x47c2cc | 0x00b78268 |
| 0x87c2dc | 13 | 0x7cd9a4 cmp esi, 0x87c2dc | 0x7cd9da push dword ptr [0x87c2dc] | 0x47c2dc | 0x00b78280 |
| 0x87c2ec | 17 | 0x7cd99c cmp esi, 0x87c2ec | 0x7cd9e2 push dword ptr [0x87c2ec] | 0x47c2ec | 0x00b78250 |

Exclusion set equals post-loop push set equals expected set; SET_MATCH_BOOL=True. Push-after-cmp ordering holds (last exclusion 0x7cd9b4, first post-loop push 0x7cd9d2). All four post-loop pushes call edi, the indirect callee loaded at 0x7cd98b from 0x7e11e4. No BSS-only anchors: all four data dwords and all six code anchors are file-backed through the PE section table.

## Controls

- Positive control: loop bound cmp esi, 0x87c368 present at 0x7cd9ca (1 hit in strict body); stride add esi, 4 present at 0x7cd9c7 (1 hit). POSITIVE_CONTROL_PASS=True.
- Negative control: fake slot 0x87c2ad produced 0 operand-hit rows in the same streaming pass. NEGATIVE_CONTROL_PASS=True.
- Predicate: row in strict body [0x7cd989, 0x7cd9f4], mnemonic cmp or push, operand contains a reserved-slot token with hex-digit boundaries, case-insensitive. Under this predicate there are exactly 4 loop comparisons and 4 post-loop pushes.

## Hashes and corpus

| Artifact | SHA-256 | Status |
|---|---|---|
| _r281_lead/insn.tsv | 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e | match; rows 1392706 |
| ra2bench/gamemd.exe | 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 | match |
| out/reverse/symbols.json | 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 | match |

Global-reference census (full rows in result.txt): 0x7e11e4 (13 references), 0x7e11e8 (47), 0x7e11ec (57), 0x7e11f4 (14). Notable: 0x7cd961 loads 0x7e11f4 as the callee for the pre-body four-slot sequence; 0x7cda4d calls 0x7e11e8 and 0x7cda63 calls 0x7e11ec in the immediately following functions.

## Deliverables and hygiene

- evidence.py: one streaming pass over insn.tsv plus bounded PE section-mapped byte reads, single emission to result.txt.
- result.txt: 392 lines, 19133 bytes, CR count 0, backtick count 0.
- SUMMARY_A.md: this file, LF only, zero CR, zero backticks.

Actual turn count: 9 (including this summary write).
