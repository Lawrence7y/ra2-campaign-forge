# R323Z Card A Summary

Verdict: H1

Scope: static linear-order observation inside 0x665647..0x667a26. No runtime execution-order claim and no dominance proof.

## Counts

Corpus data rows: 1392706
Address format detected: ambiguous
Strict body decoded rows: 1628
Rows mentioning ebx or ebp in operands: 830
Writes to ebx or ebp in body: 44
Positive controls passed: 4 of 4
Negative controls passed: 4 of 4
Verdict reasons: both stores have the noted early write as nearest prior write in linear body order

## Exact targets

0x00665663 exact_rows=1
0x00665663	33db	xor	ebx, ebx	idx=16	lineno=860521
0x006664e3 exact_rows=1
0x006664e3	bd0000f03f	mov	ebp, 0x3ff00000	idx=730	lineno=861235
0x0066714a exact_rows=1
0x0066714a	899ee8130000	mov	dword ptr [esi + 0x13e8], ebx	idx=1299	lineno=861804
0x00667157 exact_rows=1
0x00667157	89aeec130000	mov	dword ptr [esi + 0x13ec], ebp	idx=1302	lineno=861807

## Nearest prior writes and byte distances

store 0x0066714a src=ebx nearest_prior=0x00665663 prior_idx=16 store_idx=1299 byte_distance=6887
store 0x00667157 src=ebp nearest_prior=0x006664e3 prior_idx=730 store_idx=1302 byte_distance=3188

## PE anchors

Image base: 0x00400000
0x00665663 rva=0x265663 section=.text file_offset=0x265663 dword0=0x06c7db33 bytes64=33dbc7060f000000c7460414000000894608c7460c64000000895e10895e14894618895e20c746240000f03fc7462811111111b8e8030000c7462c1111913fb9
0x006664e3 rva=0x2664e3 section=.text file_offset=0x2664e3 dword0=0xf00000bd bytes64=bd0000f03f899e080b000089ae0c0b0000899e100b000089ae140b0000c786180b00000300000053c7861c0b00003c0000008d8e200b000053e81fd4eaff538d
0x0066714a rva=0x26714a section=.text file_offset=0x26714a dword0=0x13e89e89 bytes64=899ee81300008d8ef01300005389aeec130000e84e0ce1ffc786f0130000d84d7e00899e10140000899e14140000899e1814000089ae1c140000899e20140000
0x00667157 rva=0x267157 section=.text file_offset=0x267157 dword0=0x13ecae89 bytes64=89aeec130000e84e0ce1ffc786f0130000d84d7e00899e10140000899e14140000899e1814000089ae1c140000899e2014000089ae24140000b90000e03f899e

## Hashes and controls

corpus_sha256=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
pe_sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
corpus_sha256_pass=True
corpus_row_count_pass=True
pe_sha256_pass=True
All output files are LF only with zero carriage-return bytes and zero character-96 bytes in result.txt, SUMMARY_Z_A.md and evidence.py.

Requested turns: 80
Actual tool turns: 20 before final answer; 21 including final answer
Repository hash: unavailable, project directory is not a Git repository
summary_predicted_cr=0
summary_predicted_char96=0
