# R296h Card A Summary

Verdict: H1

Distinguishing observation: all exact row windows were read from the single streaming pass; the verdict uses only the formal esi source pattern in each 40-row backward window and the test eax / conditional jump idiom in the 8 rows after each call. No runtime values or object identity are inferred.

## Site esi provenance

| site | call | push esi row | push immediately before call | nearest esi definition | def distance before push | add 0xf rows | and 0xfffffff0 rows | ordered add then and | pattern |
|---|---|---|---|---|---|---:|---:|---|---|
| S1 | 0x7c9461 | 7c941f	56	push	esi | false | 7c9415	5e	pop	esi | 5 | 0 | 0 | false | nearest-write:pop |
| S2 | 0x7d1063 | 7d1062	56	push	esi | true | 7d1040	83e6f0	and	esi, 0xfffffff0 | 11 | 1 | 1 | true | round16:add esi,0xf then and esi,0xfffffff0 |
| S3 | 0x7d33df | 7d33de	56	push	esi | true | 7d3391	83e6f0	and	esi, 0xfffffff0 | 25 | 1 | 1 | true | round16:add esi,0xf then and esi,0xfffffff0 |

## Post-call convergence

| site | call | test eax row | conditional jump row | target | idiom |
|---|---|---|---|---|---|
| S1 | 0x7c9461 | 7c9466	85c0	test	eax, eax | 7c9469	75de	jne	0x7c9449 | 0x7c9449 | test eax,eax|jne |
| S2 | 0x7d1063 | 7d1068	85c0	test	eax, eax | 7d106b	0f8504ffffff	jne	0x7d0f75 | 0x7d0f75 | test eax,eax|jne |
| S3 | 0x7d33df | 7d33e4	85c0	test	eax, eax | 7d33e7	7414	je	0x7d33fd | 0x7d33fd | test eax,eax|je |

## PE anchors

| site | VA | file offset | 16 bytes at VA | TSV bytes | match | bytes at VA+1 | aligned encoding | differs |
|---|---|---|---|---|---|---|---|---|
| S1 | 0x7c9461 | 0x3c9461 | e88272000085c05975de33c0c3568b74 | e882720000 | true | 8272000085c05975de33c0c3568b7424 | e882720000 | true |
| S2 | 0x7d1063 | 0x3d1063 | e880f6ffff85c0590f8504ffffffe9f8 | e880f6ffff | true | 80f6ffff85c0590f8504ffffffe9f8fe | e880f6ffff | true |
| S3 | 0x7d33df | 0x3d33df | e804d3ffff85c0597414eba9536a0057 | e804d3ffff | true | 04d3ffff85c0597414eba9536a0057e8 | e804d3ffff | true |

Dispatcher callback row: 7d06f5	ffd0	call	eax
Dispatcher callback PE bytes at 0x7d06f5: ffd085c05974046a0158c333c0c3568b

## Controls

- dispatcher call rows: 3; expected addresses: 0x7c9461,0x7d1063,0x7d33df; found addresses: 0x7c9461,0x7d1063,0x7d33df; assertion: true
- positive encodings e882720000 / e880f6ffff / e804d3ffff: true
- positive callback ffd0 present: true
- positive all PE anchors match TSV bytes: true
- negative VA+1 bytes differ from aligned encoding at all three sites: true
- all controls pass: true

## Hashes and counts

- TSV sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e (expected 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, ok=true)
- TSV rows: 1392706 (expected 1392706, ok=true)
- PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 (expected 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, ok=true)
- result sha256 over all result.txt lines preceding the result_sha256 line: 6907e8d5d9a247b59dd30d839f67c4000f805fa78613f06f36d8afa9d65ea87d

## Turns

- requested turn budget: 80
- actual turn count: not instrumented in evidence.py; all corpus evidence was collected in one scripted streaming pass

