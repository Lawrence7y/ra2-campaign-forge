# R323-S3-A Summary

## Scope
Static-only examination of the strict ret-bounded body containing the direct call at 0x7d13bf. No gamemd.exe launch, no whole-text detail disassembly, one TSV streaming pass, bounded PE reads.

## Turn budget
- Requested turns: 80
- Actual harness turns: 5 (card read + env probe, TSV structure probe, second structure probe, script write, evidence run)
- OVERTIME: none

## Artifacts
- Script: _r323/s3/a/evidence.py
- Full output: _r323/s3/a/result.txt
- Corpus sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e (match), physical rows 1392706, parse failures 0.
- PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 (match), image base 0x400000.
- Hygiene: zero CR bytes, zero backticks in all three files.

## Findings
- A2: 7d13bf e834000000 call 0x7d13f8, preceded by push esi at 7d13be and followed by pop ecx at 7d13c4.
- A3: strict body bounded by preceding ret 0x7d1385 and following ret 0x7d13d5, 9 decoded rows, first 7d13bf call 0x7d13f8, last 7d13d5 ret, no overflow.
- A4: whole-corpus direct call sites into 0x7d13bf: 0. The containing body is reached by fall-through from 0x7d1386 (one decoded caller of 0x7d1386: 0x7cd87a), not by a call.
- A5: body-local field-0x50 read/write count 0; vptr-like immediate write count 0; helper-argument setup rows inside the strict body 0 (the push esi at 0x7d13be lies immediately before the body-start row); direct call targets in body: 0x7d13f8 and one indirect [0x7e11d0]; direct calls into known owners 0.
- A6: no one-level caller path from any caller of 0x7d13bf reaches the known owners; there are no decoded callers of 0x7d13bf.
- A7: PE raw32 anchors recorded for 0x7d13bf, body first/last rows, all known owners, owner entry 0x7d1386, helper 0x7d13f8/vptr row 0x7d13fc, helper ret 0x7d140a, and all requested addresses; zero direct callers into 0x7d13bf means zero caller anchors.
- Controls: all positive decoded rows and all three fake-address negative controls behaved as expected.

## Verdict
H2, unrelated helper user. The strict body contains no field-0x50 access, no vptr-like immediate store, and no direct call into any known owner. The sole link to the settled field-0x50 family is the shared helper call at 0x7d13bf itself; the vptr store mov [eax+0x50], 0x87cb20 is decoded at 0x7d13fc, inside helper 0x7d13f8 and outside this strict body. The pushed argument base esi originates from call 0x7d3374 at 0x7d13a0; any resemblance to owner 0x7d140b is recorded as decoded rows only, with no runtime or object-identity claim.
