# Card B Summary: object lifetime of the 0x7d48a0 store

## Verdict

H1 is supported for the same-lifetime claim, with one qualification on the eax source.

The sentinel compare at 0x7d488d, the store at 0x7d48a0 and the count-reader window at 0x7d48de to 0x7d48f0 are inside the same strict ret-bounded owner 0x7d482b..0x7d4974. The esi base used by all three is established at 0x7d4886 (mov esi, eax) and is not redefined before the count-reader window. The store at 0x7d48a0 is the only store to a memory displacement 0x50 with a register base in the whole band 0x7d4800..0x7d5a70. No other [reg+0x50] store intervenes before the later field-0x50 access families.

The qualification: no explicit eax-defining instruction (mov/lea/pop/xor/...) exists in the owner before 0x7d48a0. The stored eax comes from the call at 0x7d4898 to 0x7c9430; 0x7d489d tests eax without writing it and 0x7d489f pops ecx. The value therefore has a bounded in-owner source as a call return, not a decoded arithmetic or move definition. H2's "eax is undefined in the owner" clause is not met in the sense that the producer instruction 0x7d4898 is inside the owner and no eax write intervenes before the store.

No runtime execution-order claim is made. All statements are static decodes from the corpus and bounded PE reads.

## Turn budget

- requested_turns=80
- actual_harness_turns=unavailable
- One evidence script, one streaming pass over insn.tsv, one output write to result.txt.
- No gamemd.exe execution, no whole-text detail disassembly, bounded PE reads of 32 bytes per anchor.

## Corpus identity and exact counts

| item | value |
| --- | --- |
| TSV sha256 | 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e |
| TSV expected hash | 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e |
| TSV hash match | True |
| PE sha256 | 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 |
| PE expected hash | 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 |
| PE hash match | True |
| physical lines | 1392706 |
| expected rows | 1392706 |
| row count match | True |
| parse failures | 0 |
| band 0x7d4800..0x7d5a70 rows | 1670 |
| ret rows in band | 31 |
| strict owner of 0x7d48a0 | prev_ret 0x7d482b, next_ret 0x7d4974 |
| strict owner of 0x7d48de | prev_ret 0x7d482b, next_ret 0x7d4974 |
| OWNER_SAME | True |
| owner rows | 105, range 0x7d482c..0x7d4974 |
| esi definition/use rows in owner | 13 |
| explicit eax defs before 0x7d48a0 in owner | 0 |
| field-0x50 accesses in band | 8 |
| field-0x50 stores in band | 1 |
| direct call/jmp with target in owner | 2 |

## esi provenance in owner 0x7d482b..0x7d4974

| role | addr | bytes | mnemonic | operands |
| --- | --- | --- | --- | --- |
| use | 0x7d4830 | 56 | push | esi |
| def | 0x7d4831 | 8b750c | mov | esi, dword ptr [ebp + 0xc] |
| use | 0x7d4835 | 83fe04 | cmp | esi, 4 |
| use | 0x7d483e | 83fe03 | cmp | esi, 3 |
| def | 0x7d4886 | 8bf0 | mov | esi, eax |
| use | 0x7d488d | 397e50 | cmp | dword ptr [esi + 0x50], edi |
| use | 0x7d48a0 | 894650 | mov | dword ptr [esi + 0x50], eax |
| use | 0x7d48b9 | ff7650 | push | dword ptr [esi + 0x50] |
| use | 0x7d48e4 | 8b5650 | mov | edx, dword ptr [esi + 0x50] |
| use | 0x7d4944 | 8935e482b700 | mov | dword ptr [0xb782e4], esi |
| def | 0x7d4952 | 8bf0 | mov | esi, eax |
| use | 0x7d495a | 8930 | mov | dword ptr [eax], esi |
| def | 0x7d4971 | 5e | pop | esi |

The relevant base is the 0x7d4886 definition. It feeds the sentinel compare at 0x7d488d, the field-0x50 store at 0x7d48a0, the push at 0x7d48b9 and the count-reader move at 0x7d48e4. The next esi redefinition is 0x7d4952, after the count-reader compare at 0x7d48f0. The 0x7d4971 pop is the ret epilogue.

## eax provenance into 0x7d48a0

- Explicit eax definitions in owner before the store: count 0.
- Bounded producer in same owner: 0x7d4898 bytes e8934bffff call 0x7c9430.
- Immediate post-call context: 0x7d489d bytes 85c0 test eax, eax; 0x7d489f bytes 59 pop ecx.
- Store: 0x7d48a0 bytes 894650 mov dword ptr [esi + 0x50], eax.
- No decoded eax write exists between 0x7d4898 and 0x7d48a0; test and pop ecx do not write eax.
- Earlier in the owner, 0x7d4881 calls 0x7d140b and 0x7d4886 moves that eax into esi. The two call results are distinct bounded sources.

## Field-0x50 access census in band 0x7d4800..0x7d5a70

style=destination_operand means the [base+0x50] operand is the first decoded operand; it is not by itself a store. is_store=True requires a store-class mnemonic with that operand as destination.

| addr | base | style | is_store | owner | bytes | mnemonic | operands |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 0x7d488d | esi | destination_operand | False | 0x7d482b..0x7d4974 | 397e50 | cmp | dword ptr [esi + 0x50], edi |
| 0x7d48a0 | esi | destination_operand | True | 0x7d482b..0x7d4974 | 894650 | mov | dword ptr [esi + 0x50], eax |
| 0x7d48b9 | esi | destination_operand | False | 0x7d482b..0x7d4974 | ff7650 | push | dword ptr [esi + 0x50] |
| 0x7d48e4 | esi | source_operand | False | 0x7d482b..0x7d4974 | 8b5650 | mov | edx, dword ptr [esi + 0x50] |
| 0x7d4a75 | esi | destination_operand | False | 0x7d4a0d..0x7d4b91 | ff7650 | push | dword ptr [esi + 0x50] |
| 0x7d4b26 | esi | source_operand | False | 0x7d4a0d..0x7d4b91 | 8b5650 | mov | edx, dword ptr [esi + 0x50] |
| 0x7d58fd | esi | destination_operand | False | 0x7d58ef..0x7d5a2d | ff7650 | push | dword ptr [esi + 0x50] |
| 0x7d596b | esi | source_operand | False | 0x7d58ef..0x7d5a2d | 8b7e50 | mov | edi, dword ptr [esi + 0x50] |

Only one store exists in the whole band: 0x7d48a0. No second store intervenes before the later access families at 0x7d4a0d..0x7d4b91 and 0x7d58ef..0x7d5a2d.

## Direct call and jmp into owner 0x7d482b..0x7d4974

| src | target | bytes | mnemonic | operands |
| --- | --- | --- | --- | --- |
| 0x7d48f8 | 0x7d48cf | ebd5 | jmp | 0x7d48cf |
| 0x7d49ac | 0x7d4970 | ebc2 | jmp | 0x7d4970 |

## PE anchors

image base 0x400000. Raw32 is 32 bytes at the mapped file offset. dword0 is the little-endian first dword.

| va | section | rva | file offset | raw32 | dword0 |
| --- | --- | --- | --- | --- | --- |
| 0x7d488d | .text | 0x3d488d | 0x3d488d | 397e507527ff35a0cb8700e8934bffff85c0598946500f84b9000000ff35a0cb | 0x75507e39 |
| 0x7d48a0 | .text | 0x3d48a0 | 0x3d48a0 | 8946500f84b9000000ff35a0cb87005750e86ac1ffff83c40cff765053e8d002 | 0x0f504689 |
| 0x7d48de | .text | 0x3d48de | 0x3d48de | 8b0da4cb87008b565083c00c8d0c498d0c8a3bc10f83b2000000ebd56a015f57 | 0xcba40d8b |
| 0x7d48f0 | .text | 0x3d48f0 | 0x3d48f0 | 3bc10f83b2000000ebd56a015f57e8f290ffff83fb0259740583fb15751f833d | 0x830fc13b |

Positive PE control: each raw32 prefix matches the TSV bytes at the same address, for example 397e50 at 0x7d488d and 894650 at 0x7d48a0. All four anchors have bytes_available=True.

## Controls

- Positive: TSV hash match True; PE hash match True; row count match True; all 6 exact targets unique, occurrences=1 each; all 4 PE anchors mapped with 32 raw bytes available; raw32 prefixes match TSV bytes.
- Negative: fake addresses 0x7d488e, 0x7d48a1, 0x7d48df and 0x7d48f1 each occurrences=0, absent=True; parse failures=0; no CR and no backticks in result.txt or SUMMARY_B.md; evidence.py has no CR and no backticks after finalization.
- CONTROL_ALL=True in result.txt.

## Files

- /home/t628/projects/ra2-campaign-forge/_r330/cardB/evidence.py
- /home/t628/projects/ra2-campaign-forge/_r330/cardB/result.txt
- /home/t628/projects/ra2-campaign-forge/_r330/cardB/SUMMARY_B.md

No files outside _r330/cardB were modified by this task.
