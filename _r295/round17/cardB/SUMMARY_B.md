# R295 round17 card B summary: shared-constructor test for 17 cross-type bodies

VERDICT=H1

Static only. One run. No gamemd.exe launch, no whole-text detail mode, no invariant writes, no backticks.
Reproduce: python3 _r295/round17/cardB/evidence_b.py

## Counts

- pe_sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- corpus_sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e lines 1392706
- tables 23 slot_entries 161 distinct 121 stores 55 bodies caller_stores 41 caller_bodies 17 cross_type_bodies
- same_this 10 different_this 7 indeterminate 0
- max_distinct_names 7 at 0x5add10
- byte_consistency 58/58
- checks 17/17

## Controls

- real store 0x5cbd8d writes 0x7ee938 into [esi+0], this_src 0x5cbd26 8bf1: PASS.
- fake 0x7eeb00 zero RTTI names: PASS.
- synthetic same-this two-store H1: PASS.

## Method

This pointer is the incoming ECX of each ret-bounded store body. mov and lea propagate a (base, disp) offset from that one captured this; call kills only volatile eax/ecx/edx. A store is same-this when its destination base register carries the captured-this lineage and the effective offset is this+disp. Cross-type H1 requires two distinct RTTI names at the same this-relative object offset inside one ret-bounded store function body. Distinct types at different this-relative offsets in one body are separate member subobjects and count as different-this; a shared caller body that only calls separate subconstructors is also different-this. No runtime object identity is claimed.

## Artifacts

- evidence_b.py, result_b.txt, SUMMARY_B.md in _r295/round17/cardB/.
