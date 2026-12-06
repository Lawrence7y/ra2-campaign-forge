# R318 Card A Summary

## Verdict

**H1**. Strict static evidence from the decoded TSV and PE import table supports a **two-path allocator** at 0x7c946e:

- At 0x7c9473, cmp esi, dword ptr [0x87c584] followed by ja 0x7c949d splits the body.
- Fall-through path (size <= bound): push 9 + calls to 0x7cd9f5 (acquire/critical section), 0x7cfb13 (pool selection), 0x7cda56 (release/critical section).
- Above-bound path: test esi, esi / push 1 special case, add esi, 0xf, and esi, 0xfffffff0, push 0, push dword ptr [0xb78b9c], call dword ptr [0x7e1278].
- IAT slot 0x7e1278 resolves to KERNEL32.dll HeapAlloc (hint 409). This is a PE-import-table fact only; no runtime behavior is claimed.

No callback identity, dynamic reachability, or claim beyond the stated static pairing is made.

## Exact counts and body anchors

- Corpus rows: 1392706
- Strict body 0x7c946e: **30 rows**, RET_REACHED at 0x7c94bb (cap 128)
- Strict body 0x7cd9f5: **37 rows**, RET_REACHED at 0x7cda55 (cap 64)
- Strict body 0x7cfb13: **64 rows**, CAP_HIT_NO_RET_WITHIN_CAP (cap 64); no direct call rows inside the emitted prefix
- Strict body 0x7cda56: **7 rows**, RET_REACHED at 0x7cda6a (cap 64)
- Exact token census:
  - 0x87c584: 5 hits (0x7c9473 read; 0x7cf762 read; 0x7cf778 write; 0x7d0f9a read; 0x7d339b read)
  - 0xb78b9c: 17 hits
  - 0x7e1278: 6 hits
  - Fake tokens 0x87c585, 0xb78b9d, 0x7e1279: each 0 hits
- Direct call xrefs:
  - 0x7c946e: 1 (source 0x7c944d)
  - 0x7cd9f5: 55
  - 0x7cfb13: 3
  - 0x7cda56: 71
- Critical-section API references in subroutine bodies:
  - 0x7cd9f5: InitializeCriticalSection via 0x7e11f4 at 0x7cda32; EnterCriticalSection via 0x7e11e8 at 0x7cda4d
  - 0x7cfb13: none in the capped 64-row prefix
  - 0x7cda56: LeaveCriticalSection via 0x7e11ec at 0x7cda63

## PE anchors

- Image base: 0x400000
- IAT VA 0x7e1278 -> KERNEL32.dll HeapAlloc, hint 409
- Containing section: .rdata, section VA 0x7e1000, POINTER_TO_RAW_DATA 0x3e1000
- VA minus base = 0x3e1278; computed file offset = 0x3e1278; section RVA equals raw data pointer, so identity holds
- PE bytes at file offset 0x3e1278: 700c4100640c4100b20c4100960c4100

## Controls

- POS-A1: PASS — row at 0x7c946e is push esi
- POS-A2: PASS — cmp esi, dword ptr [0x87c584] at 0x7c9473 and call dword ptr [0x7e1278] at 0x7c94b3
- NEG-A1: PASS — fake token 0x87c585 has zero exact operand-token hits
- NEG-A2: PASS — fake token 0x7e1279 has zero exact operand-token hits
- Additional fake token 0xb78b9d: PASS — zero exact operand-token hits

## Hashes

- PE SHA256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- TSV SHA256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- Symbols SHA256: 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688

## Turn accounting and evidence discipline

- Requested budget: 80 turns
- Actual assistant turns used: 16 (reconnaissance and one-pass evidence generation, including final rerun)
- Evidence generation: one Python script performs one streaming TSV pass plus bounded PE/symbols reads and emits all requested sections to result.txt
- Result file: 19995 bytes, 441 lines, 0 CR, 0 backticks
