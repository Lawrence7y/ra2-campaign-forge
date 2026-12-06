# R311 Card B Summary - body 0x7d1472

VERDICT: H1

## Question
Is the zero-direct-call-xref body at 0x7d1472 an orphan dead stub, or is it statically connected to the 0x87c7a8 sentinel lifecycle?

## Answer
H1: the body is statically connected to the sentinel lifecycle. It has zero direct call/jmp xrefs, but its strict body reads 0x87c7a8 at entry (0x7d1472), guards with cmp eax,-1 / je 0x7d1511, and pushes 0x87c7a8 again at 0x7d1504 immediately before the tail indirect call [0x7e12ac]. This mirrors the 0x7d13da and 0x7d140b sentinel bodies and the 0x87cb20 field/+0x50 pattern. Under the published predicates, it is not an orphan; reachability is indirect/adjacent rather than via a direct call xref.

## Counts
TSV lines: 1392706
TSV parsed rows: 1392706
Direct call xrefs to 0x7d1472: 0
Direct jmp xrefs to 0x7d1472: 0
Token hits for 0x7d1472: 0
Fake 0x7d1473 call/jmp refs: 0 / 0
Strict body 0x7d1472 rows: 62 (first ret at 007d1511)
Strict body 0x7d140b rows: 38 (first ret at 007d1471)
Strict body 0x7d13da rows: 8 (first ret at 007d13f7)
Adjacency rows 0x7d1460..0x7d1510: 69
Indirect slots in 0x7d1472 body: 2

## Direct xrefs to 0x7d1472
| addr | bytes | mnemonic | operand |
|---|---|---|---|
| (none) | | | |

## Token hits for 0x7d1472
| addr | bytes | mnemonic | operand |
|---|---|---|---|
| (none) | | | |

## Strict body 0x7d1472 (key rows)
| addr | bytes | mnemonic | operand |
|---|---|---|---|
| 007d1472 | a1a8c78700 | mov | eax, dword ptr [0x87c7a8] |
| 007d1477 | 83f8ff | cmp | eax, -1 |
| 007d147a | 0f8491000000 | je | 0x7d1511 |
| 007d1480 | 56 | push | esi |
| 007d1481 | 8b742408 | mov | esi, dword ptr [esp + 8] |
| 007d1485 | 85f6 | test | esi, esi |
| 007d1487 | 750d | jne | 0x7d1496 |
| 007d1489 | 50 | push | eax |
| 007d148a | ff15b8127e00 | call | dword ptr [0x7e12b8] |
| 007d1490 | 8bf0 | mov | esi, eax |
| 007d1492 | 85f6 | test | esi, esi |
| 007d1494 | 746c | je | 0x7d1502 |
| 007d1496 | 8b4624 | mov | eax, dword ptr [esi + 0x24] |
| 007d1499 | 85c0 | test | eax, eax |
| 007d149b | 7407 | je | 0x7d14a4 |
| 007d149d | 50 | push | eax |
| 007d149e | e8457fffff | call | 0x7c93e8 |
| 007d14a3 | 59 | pop | ecx |
| 007d14a4 | 8b4628 | mov | eax, dword ptr [esi + 0x28] |
| 007d14a7 | 85c0 | test | eax, eax |
| 007d14a9 | 7407 | je | 0x7d14b2 |
| 007d14ab | 50 | push | eax |
| 007d14ac | e8377fffff | call | 0x7c93e8 |
| 007d14b1 | 59 | pop | ecx |
| 007d14b2 | 8b4630 | mov | eax, dword ptr [esi + 0x30] |
| 007d14b5 | 85c0 | test | eax, eax |
| 007d14b7 | 7407 | je | 0x7d14c0 |
| 007d14b9 | 50 | push | eax |
| 007d14ba | e8297fffff | call | 0x7c93e8 |
| 007d14bf | 59 | pop | ecx |
| 007d14c0 | 8b4638 | mov | eax, dword ptr [esi + 0x38] |
| 007d14c3 | 85c0 | test | eax, eax |
| 007d14c5 | 7407 | je | 0x7d14ce |
| 007d14c7 | 50 | push | eax |
| 007d14c8 | e81b7fffff | call | 0x7c93e8 |
| 007d14cd | 59 | pop | ecx |
| 007d14ce | 8b4640 | mov | eax, dword ptr [esi + 0x40] |
| 007d14d1 | 85c0 | test | eax, eax |
| 007d14d3 | 7407 | je | 0x7d14dc |
| 007d14d5 | 50 | push | eax |
| 007d14d6 | e80d7fffff | call | 0x7c93e8 |
| 007d14db | 59 | pop | ecx |
| 007d14dc | 8b4644 | mov | eax, dword ptr [esi + 0x44] |
| 007d14df | 85c0 | test | eax, eax |
| 007d14e1 | 7407 | je | 0x7d14ea |
| 007d14e3 | 50 | push | eax |
| 007d14e4 | e8ff7effff | call | 0x7c93e8 |
| 007d14e9 | 59 | pop | ecx |
| 007d14ea | 8b4650 | mov | eax, dword ptr [esi + 0x50] |
| 007d14ed | 3d20cb8700 | cmp | eax, 0x87cb20 |
| 007d14f2 | 7407 | je | 0x7d14fb |
| 007d14f4 | 50 | push | eax |
| 007d14f5 | e8ee7effff | call | 0x7c93e8 |
| 007d14fa | 59 | pop | ecx |
| 007d14fb | 56 | push | esi |
| 007d14fc | e8e77effff | call | 0x7c93e8 |
| 007d1501 | 59 | pop | ecx |
| 007d1502 | 6a00 | push | 0 |
| 007d1504 | ff35a8c78700 | push | dword ptr [0x87c7a8] |
| 007d150a | ff15ac127e00 | call | dword ptr [0x7e12ac] |
| 007d1510 | 5e | pop | esi |
| 007d1511 | c3 | ret |  |

## Comparison bodies (sentinel/call rows)
| body | addr | bytes | mnemonic | operand |
|---|---|---|---|---|
| 0x7d140b | 007d140d | ff1500127e00 | call | dword ptr [0x7e1200] |
| 0x7d140b | 007d1413 | ff35a8c78700 | push | dword ptr [0x87c7a8] |
| 0x7d140b | 007d141b | ff15b8127e00 | call | dword ptr [0x7e12b8] |
| 0x7d140b | 007d142b | e8441f0000 | call | 0x7d3374 |
| 0x7d140b | 007d1439 | ff35a8c78700 | push | dword ptr [0x87c7a8] |
| 0x7d140b | 007d143f | ff15ac127e00 | call | dword ptr [0x7e12ac] |
| 0x7d140b | 007d144a | e8a9ffffff | call | 0x7d13f8 |
| 0x7d140b | 007d1450 | ff15d0117e00 | call | dword ptr [0x7e11d0] |
| 0x7d140b | 007d1460 | e8b2c4ffff | call | 0x7cd917 |
| 0x7d140b | 007d1467 | ff15b4127e00 | call | dword ptr [0x7e12b4] |
| 0x7d13da | 007d13da | e8aac5ffff | call | 0x7cd989 |
| 0x7d13da | 007d13df | a1a8c78700 | mov | eax, dword ptr [0x87c7a8] |
| 0x7d13da | 007d13ea | ff1548137e00 | call | dword ptr [0x7e1348] |
| 0x7d13da | 007d13f0 | 830da8c78700ff | or | dword ptr [0x87c7a8], 0xffffffff |

## Indirect slot census
Slots loaded in 0x7d1472 body and their whole-TSV operand hits:
- slot 0x7e12b8 loaded at 007d148a: 3 whole-TSV hits
  - 007d141b ff15b8127e00 call dword ptr [0x7e12b8]
  - 007d148a ff15b8127e00 call dword ptr [0x7e12b8]
  - 007dceda ff25b8127e00 jmp dword ptr [0x7e12b8]
- slot 0x7e12ac loaded at 007d150a: 4 whole-TSV hits
  - 007d13b4 ff15ac127e00 call dword ptr [0x7e12ac]
  - 007d143f ff15ac127e00 call dword ptr [0x7e12ac]
  - 007d150a ff15ac127e00 call dword ptr [0x7e12ac]
  - 007dcec2 ff25ac127e00 jmp dword ptr [0x7e12ac]

## PE anchors
| VA | file offset | section | PE bytes | TSV raw | match |
|---|---|---|---|---|---|
| 0x7d1472 | 4002930 | .text | a1a8c7870083f8ff | a1a8c78700 | True |
| 0x7d1504 | 4003076 | .text | ff35a8c78700ff15 | ff35a8c78700 | True |
| 0x7d1473 | 4002931 | .text | a8c7870083f8ff0f |  | False |

## Controls
POS_SENTINEL_0x7d1472_AND_0x7d1504: PASS
POS_PE_BYTES_MATCH_TSV: PASS
NEG_FAKE_0x7d1473_ZERO_XREF: PASS

## Hash checks
| file | actual | expected | match |
|---|---|---|---|
| TSV | 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e | 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e | True |
| gamemd.exe | 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 | 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 | True |
| symbols.json | 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 | 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 | True |

All deliverables LF only, zero CR, zero backticks.
