# R297W Card A Summary

Verdict: **H2**

- Calls in frame: 47; unique direct targets: 17 (card states 18; measured 17).
- Target rets: c2=10, c3=7, other=0. c3 targets: 0x431b80@0x431bbf,0x43ae50@0x43ae77,0x7b4620@0x7b4628,0x7c8e17@0x7c8e24,0x7c8ef4@0x7c8f45,0x7c9cc2@0x7c9d65,0x7ca489@0x7ca4ad.
- Post-call add/lea esp cleanup sites: 19.
- E8 displacement checks: 47/47 OK; ret opcode PE checks: 17/17 OK.
- Modeled imm16 total=232; residual closure: see result.txt.
- Verdict basis: H1 requires all 18 targets c2, no c3, and no post-call cleanup. Measured data violates H1, so H2 (at least one c3 ret or caller stack cleanup) is supported.

## Hashes
- TSV: `3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e`
- PE: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- evidence.py: `4d98a771c91f59eb76cb2c69303144638c037b7edc60e2eaaeb131e56bee9cb9`
- result.txt: `130e8be15e230f4afe4ffddc2ff1907cd172ffe4b54640b5effc6e0c41cdbf82`
- SUMMARY_A.md: self-hash omitted here (self-reference is uncomputable); emitted by this script at run time.
