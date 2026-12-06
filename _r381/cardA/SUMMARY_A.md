# S381 R381 Card A - Summary

- Verdict: **H1**
- Distinguishing observation: Both families are traceable but independent in the raw bytes: 0x7cbdaf pushes 0x815dbc/0x815da8/0x815da4 from an instruction stream using globals 0x87beb8/0x812000, while 0x7cbe1c pushes 0x815dc0/0x815dd4 from a separate stream using global 0xb78204 and immediate 0x1; their only recovered common element is the generic walker at 0x7cbed3.
- SHA256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` (PASS)
- Positive controls: PASS; negative controls: PASS
- Direct E8/E9 target hits: 9; detail-verified: 9
- Five table pushes: 5; detail-verified: 5
- Raw dword target hits: 0
- Common global sources: ['0x7cbed3']
- Shared direct call targets: ['0x7cbed3']
- All invariants PASS: True
- Actual harness turn count: 7

Artifacts: `result.json`, `evidence.txt`, `SUMMARY_A.md` under `_r381/cardA/`.
