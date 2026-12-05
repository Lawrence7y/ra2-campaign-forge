# R330 independent audit

Requested turns: 80
Actual harness turns: unavailable

## Verdict table

| Claim | Verdict | Basis |
| --- | --- | --- |
| A1 | DISAGREE | nearest ret rows and strict body endpoints recomputed from corpus |
| A2 | AGREE | two decoded esi writes and local CFG bypass paths recomputed from corpus |
| A3 | AGREE | esi-write census before 0x7d596b inside strict owner |
| A4 | AGREE | exact corpus rows and bounded PE raw prefixes |
| B1 | AGREE | nearest ret rows before and after both B targets |
| B2 | DISAGREE | exact corpus rows and bounded PE raw prefixes; 0x7d48f0 is not 83f8?? |
| B3 | AGREE | register-based [reg+0x50] store census in 0x7d4800..0x7d5a70 |
| B4 | DISAGREE | whole-corpus direct call and jmp target scan into 0x7d482b..0x7d4974 |
| C1 | AGREE | row count, parse failures, hashes and executor deliverable LF controls |

Final tally: AGREE=6 DISAGREE=3 UNSUPPORTED=0

## Inputs and exact counts

TSV path: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv
TSV sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e expected: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e match: True
PE path: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 expected: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 match: True
Physical lines: 1392706 expected: 1392706 match: True
Parsed rows: 1392706 parse failures: 0
Band rows 0x7d4800..0x7d5a70: 1670
Ret rows in whole corpus: 31057
Field-0x50 accesses in band: 8 stores: 1
Direct call or jmp rows targeting B owner: 2

## Owner recomputation

| Target | Previous ret | Next ret | Strict body first | Strict body last | Body rows |
| --- | --- | --- | --- | --- | --- |
| 0x7d4b26 | 0x007d4a0d | 0x007d4b91 | 0x007d4a10 | 0x007d4b90 | 137 |
| 0x7d596b | 0x007d58ef | 0x007d5a2d | 0x007d58f0 | 0x007d5a2c | 101 |
| 0x7d48a0 | 0x007d482b | 0x007d4974 | 0x007d482c | 0x007d4973 | 104 |
| 0x7d48de | 0x007d482b | 0x007d4974 | 0x007d482c | 0x007d4973 | 104 |

A1 claim intervals were 0x7d4a10..0x7d4b8e and 0x7d58f0..0x7d5a2a.
B1 claim interval was ret-boundary form 0x7d482b..0x7d4974; body rows are reported in the table above.

## Exact corpus rows

| Address | Occurrences | Bytes | Mnemonic | Operands |
| --- | --- | --- | --- | --- |
| 0x007d488d | 1 | 397e50 | cmp | dword ptr [esi + 0x50], edi |
| 0x007d48a0 | 1 | 894650 | mov | dword ptr [esi + 0x50], eax |
| 0x007d48de | 1 | 8b0da4cb8700 | mov | ecx, dword ptr [0x87cba4] |
| 0x007d48f0 | 1 | 3bc1 | cmp | eax, ecx |
| 0x007d4a73 | 1 | 8bf0 | mov | esi, eax |
| 0x007d4aa4 | 1 | 8b7508 | mov | esi, dword ptr [ebp + 8] |
| 0x007d4b26 | 1 | 8b5650 | mov | edx, dword ptr [esi + 0x50] |
| 0x007d58fb | 1 | 8bf0 | mov | esi, eax |
| 0x007d596b | 1 | 8b7e50 | mov | edi, dword ptr [esi + 0x50] |

## A2 and A3 esi evidence

Family 1 esi writes before 0x7d4b26: 2
- addr=0x007d4a73 bytes=8bf0 mnemonic=mov operands=esi, eax src=eax
- addr=0x007d4aa4 bytes=8b7508 mnemonic=mov operands=esi, dword ptr [ebp + 8] src=dword ptr [ebp + 8]
Path 0x7d4a73 to 0x7d4b26: 0x007d4a73 -> 0x007d4a75 -> 0x007d4a78 -> 0x007d4a7b -> 0x007d4a80 -> 0x007d4a82 -> 0x007d4a83 -> 0x007d4a86 -> 0x007d4a87 -> 0x007d4a89 -> 0x007d4aa8 -> 0x007d4aab -> 0x007d4ac3 -> 0x007d4ac5 -> 0x007d4ac7 -> 0x007d4add -> 0x007d4ae0 -> 0x007d4ae3 -> 0x007d4ae5 -> 0x007d4ae8 -> 0x007d4aea -> 0x007d4aed -> 0x007d4b0a -> 0x007d4b0d -> 0x007d4b0f -> 0x007d4b15 -> 0x007d4b1a -> 0x007d4b1c -> 0x007d4b1e -> 0x007d4b20 -> 0x007d4b23 -> 0x007d4b26
Path 0x7d4aa4 to 0x7d4b26: 0x007d4aa4 -> 0x007d4aa7 -> 0x007d4aa8 -> 0x007d4aab -> 0x007d4ac3 -> 0x007d4ac5 -> 0x007d4ac7 -> 0x007d4add -> 0x007d4ae0 -> 0x007d4ae3 -> 0x007d4ae5 -> 0x007d4ae8 -> 0x007d4aea -> 0x007d4aed -> 0x007d4b0a -> 0x007d4b0d -> 0x007d4b0f -> 0x007d4b15 -> 0x007d4b1a -> 0x007d4b1c -> 0x007d4b1e -> 0x007d4b20 -> 0x007d4b23 -> 0x007d4b26
Entry path to 0x7d4b26 bypassing 0x7d4aa4: 0x007d4a10 -> 0x007d4a11 -> 0x007d4a13 -> 0x007d4a16 -> 0x007d4a19 -> 0x007d4a1d -> 0x007d4a1e -> 0x007d4a1f -> 0x007d4a20 -> 0x007d4a21 -> 0x007d4a22 -> 0x007d4a24 -> 0x007d4a25 -> 0x007d4a26 -> 0x007d4a6e -> 0x007d4a73 -> 0x007d4a75 -> 0x007d4a78 -> 0x007d4a7b -> 0x007d4a80 -> 0x007d4a82 -> 0x007d4a83 -> 0x007d4a86 -> 0x007d4a87 -> 0x007d4a89 -> 0x007d4aa8 -> 0x007d4aab -> 0x007d4ac3 -> 0x007d4ac5 -> 0x007d4ac7 -> 0x007d4add -> 0x007d4ae0 -> 0x007d4ae3 -> 0x007d4ae5 -> 0x007d4ae8 -> 0x007d4aea -> 0x007d4aed -> 0x007d4b0a -> 0x007d4b0d -> 0x007d4b0f -> 0x007d4b15 -> 0x007d4b1a -> 0x007d4b1c -> 0x007d4b1e -> 0x007d4b20 -> 0x007d4b23 -> 0x007d4b26
Entry path to 0x7d4b26 bypassing 0x7d4a73: 0x007d4a10 -> 0x007d4a11 -> 0x007d4a13 -> 0x007d4a16 -> 0x007d4a19 -> 0x007d4a1d -> 0x007d4a1e -> 0x007d4a1f -> 0x007d4a20 -> 0x007d4a21 -> 0x007d4a22 -> 0x007d4a8b -> 0x007d4a91 -> 0x007d4a96 -> 0x007d4a98 -> 0x007d4a9f -> 0x007d4aa4 -> 0x007d4aa7 -> 0x007d4aa8 -> 0x007d4aab -> 0x007d4ac3 -> 0x007d4ac5 -> 0x007d4ac7 -> 0x007d4add -> 0x007d4ae0 -> 0x007d4ae3 -> 0x007d4ae5 -> 0x007d4ae8 -> 0x007d4aea -> 0x007d4aed -> 0x007d4b0a -> 0x007d4b0d -> 0x007d4b0f -> 0x007d4b15 -> 0x007d4b1a -> 0x007d4b1c -> 0x007d4b1e -> 0x007d4b20 -> 0x007d4b23 -> 0x007d4b26
Family 2 esi writes before 0x7d596b: 1
- addr=0x007d58fb bytes=8bf0 mnemonic=mov operands=esi, eax src=eax

## B3 field-0x50 census

| Address | Bytes | Mnemonic | Operands | Style | Store |
| --- | --- | --- | --- | --- | --- |
| 0x007d488d | 397e50 | cmp | dword ptr [esi + 0x50], edi | destination_operand | False |
| 0x007d48a0 | 894650 | mov | dword ptr [esi + 0x50], eax | destination_operand | True |
| 0x007d48b9 | ff7650 | push | dword ptr [esi + 0x50] | destination_operand | False |
| 0x007d48e4 | 8b5650 | mov | edx, dword ptr [esi + 0x50] | source_operand | False |
| 0x007d4a75 | ff7650 | push | dword ptr [esi + 0x50] | destination_operand | False |
| 0x007d4b26 | 8b5650 | mov | edx, dword ptr [esi + 0x50] | source_operand | False |
| 0x007d58fd | ff7650 | push | dword ptr [esi + 0x50] | destination_operand | False |
| 0x007d596b | 8b7e50 | mov | edi, dword ptr [esi + 0x50] | source_operand | False |

## B4 direct flows into 0x7d482b..0x7d4974

| Source | Target | Bytes | Mnemonic | Operands |
| --- | --- | --- | --- | --- |
| 0x007d48f8 | 0x007d48cf | ebd5 | jmp | 0x7d48cf |
| 0x007d49ac | 0x007d4970 | ebc2 | jmp | 0x7d4970 |

## PE anchors

Image base: 4194304 PE parse error: none
| VA | Section | RVA | File offset | Raw 32 bytes | Available |
| --- | --- | --- | --- | --- | --- |
| 0x007d488d | .text | 0x003d488d | 0x003d488d | 397e507527ff35a0cb8700e8934bffff85c0598946500f84b9000000ff35a0cb | True |
| 0x007d48a0 | .text | 0x003d48a0 | 0x003d48a0 | 8946500f84b9000000ff35a0cb87005750e86ac1ffff83c40cff765053e8d002 | True |
| 0x007d48de | .text | 0x003d48de | 0x003d48de | 8b0da4cb87008b565083c00c8d0c498d0c8a3bc10f83b2000000ebd56a015f57 | True |
| 0x007d48f0 | .text | 0x003d48f0 | 0x003d48f0 | 3bc10f83b2000000ebd56a015f57e8f290ffff83fb0259740583fb15751f833d | True |
| 0x007d4a73 | .text | 0x003d4a73 | 0x003d4a73 | 8bf0ff7650ff7508e8120100008bf85983c708598b1feb1d8b1ddc82b700bfdc | True |
| 0x007d4aa4 | .text | 0x003d4aa4 | 0x003d4aa4 | 8b75085983fb017516837dfc000f84d400000053e8998fffff59e9c800000033 | True |
| 0x007d4b26 | .text | 0x003d4b26 | 0x003d4b26 | 8b565083c00c836402fc008b1598cb87008b3d9ccb87004103fa3bcf7ce2eb02 | True |
| 0x007d58fb | .text | 0x003d58fb | 0x003d58fb | 8bf0ff7650ff7508e8260100005985c0590f840f0100008b580885db895d080f | True |
| 0x007d596b | .text | 0x003d596b | 0x003d596b | 8b7e5083c10c836439fc008b3d98cb87008b1d9ccb87004203df3bd37ce28b5d | True |

Prefix checks:
- 0x007d4a73 expected=8bf0 actual=8bf0 match=True
- 0x007d4aa4 expected=8b7508 actual=8b7508 match=True
- 0x007d4b26 expected=8b5650 actual=8b5650 match=True
- 0x007d58fb expected=8bf0 actual=8bf0 match=True
- 0x007d596b expected=8b7e50 actual=8b7e50 match=True
- 0x007d488d expected=397e50 actual=397e50 match=True
- 0x007d48a0 expected=894650 actual=894650 match=True
- 0x007d48de expected=8b0da4cb8700 actual=8b0da4cb8700 match=True
- 0x007d48f0 expected=83f8?? actual=3bc1 match=False

## Controls

Positive exact-row uniqueness: 0x007d488d=1; 0x007d48a0=1; 0x007d48de=1; 0x007d48f0=1; 0x007d4a73=1; 0x007d4aa4=1; 0x007d4b26=1; 0x007d58fb=1; 0x007d596b=1
Fake-address absence: 0x007d4a74=0; 0x007d4aa5=0; 0x007d4b27=0; 0x007d58fc=0; 0x007d596c=0; 0x007d488e=0; 0x007d48a1=0; 0x007d48df=0; 0x007d48f1=0
Evidence script CR bytes: 0 backticks: 0
Executor deliverables:
| File | Exists | CR | Backticks | sha256 |
| --- | --- | --- | --- | --- |
| /home/t628/projects/ra2-campaign-forge/_r330/cardA/evidence.py | True | 0 | 0 | b7ed94d9ebd982259b3fd3761b3da183561f3fc41f5a645d9f464ac1ec5309c7 |
| /home/t628/projects/ra2-campaign-forge/_r330/cardA/result.txt | True | 0 | 0 | 83655ea3b35edc6008f0934e31e226f792800e80119b1ec49bdc5cf85eea30df |
| /home/t628/projects/ra2-campaign-forge/_r330/cardA/SUMMARY_A.md | True | 0 | 0 | e2513a3401c4f17252099b816a76e37b87852e0d9ab167df2efa1f0b559abfbf |
| /home/t628/projects/ra2-campaign-forge/_r330/cardB/evidence.py | True | 0 | 0 | 6a34e0305b41a2247a7959fbd85a0d1363e7df208855ad9a22f98fb894c4d74f |
| /home/t628/projects/ra2-campaign-forge/_r330/cardB/result.txt | True | 0 | 0 | 0a7e843f7b4c7ea099d62cf123b2c5c36d2ada439f13fd42819057198e0bebff |
| /home/t628/projects/ra2-campaign-forge/_r330/cardB/SUMMARY_B.md | True | 0 | 0 | cf615cc5b82353e8df9bcc583df7be9c1ddbb72e6e1ef74f56dfef89e0384a39 |

No gamemd.exe execution, no whole-text detail disassembly, one TSV stream and bounded PE reads only.
