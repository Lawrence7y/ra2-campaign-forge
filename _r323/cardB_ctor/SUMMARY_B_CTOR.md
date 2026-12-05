# R323S2 Card B - Constructor Body Evidence Summary

Verdict: H1

Question: does constructor 0x477be0 write a vptr on every return path, and are the
other two stores of literal 0x7e4e78 at 0x477a5a and 0x477df3 in sibling constructor
bodies with the same base 0x7e4db8 behavior?

## Per-body table

| Body | Start | End | Rows | ret | call | cond br | jmp | w7e4db8 | w7e4e78 | ecx->esi | push | ecx->esi prologue | 7e4db8 before 7e4e78 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| body_0x477be0 | 0x477be0 | 0x477c27 | 167835-167861 | 2 | 1 | 2 | 0 | 1 | 0 | 1 | 1 | yes | no |
| body_for_store_0x477a5a | 0x4779d9 | 0x477a65 | 167622-167679 | 1 | 2 | 5 | 1 | 1 | 1 | 1 | 0 | yes | yes |
| body_for_store_0x477df3 | 0x477dab | 0x477e0a | 168049-168080 | 1 | 1 | 2 | 1 | 1 | 1 | 1 | 0 | yes | yes |

## Return-path detail for 0x477be0

First vptr write: 0x477bf8. Conditional branches skipping it in static layout: none.
ret 0x477c0e nearest prior vptr write 0x477bf8 value 0x7e4db8.
ret 0x477c27 nearest prior vptr write 0x477bf8 value 0x7e4db8.

## Peer-body boundaries

Store 0x477a5a: enclosing body start 0x4779d9, nearest prior ret boundary 0x4779d6, next ret 0x477a65.
Store 0x477df3: enclosing body start 0x477dab, nearest prior ret boundary 0x477da8, next ret 0x477e0a.
Store 0x477df3 enclosing body same as 0x477be0 body: no.

## Controls

TSV SHA256 expected 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e actual 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
TSV rows expected 1392706 actual 1392706
PE SHA256 expected 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 actual 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
PE image base 0x400000
PE anchor 0x477a5a expected c706784e7e00 actual c706784e7e00 PASS
PE anchor 0x477df3 expected c706784e7e00 actual c706784e7e00 PASS
PE anchor 0x477bf8 expected c706b84d7e00 actual c706b84d7e00 PASS
Fake vtable 0x7eafd exact hits in three bodies: 0
All decoded bytes match PE bytes: yes
result.txt CR bytes 0, backtick bytes 0 (asserted in evidence script)

## Turn budget

Requested turns: 80. Actual executor rounds used for this deliverable: 3 (recon pass, single-pass evidence build, verification).

Static evidence only; no runtime class relationship claim beyond decoded bytes.
