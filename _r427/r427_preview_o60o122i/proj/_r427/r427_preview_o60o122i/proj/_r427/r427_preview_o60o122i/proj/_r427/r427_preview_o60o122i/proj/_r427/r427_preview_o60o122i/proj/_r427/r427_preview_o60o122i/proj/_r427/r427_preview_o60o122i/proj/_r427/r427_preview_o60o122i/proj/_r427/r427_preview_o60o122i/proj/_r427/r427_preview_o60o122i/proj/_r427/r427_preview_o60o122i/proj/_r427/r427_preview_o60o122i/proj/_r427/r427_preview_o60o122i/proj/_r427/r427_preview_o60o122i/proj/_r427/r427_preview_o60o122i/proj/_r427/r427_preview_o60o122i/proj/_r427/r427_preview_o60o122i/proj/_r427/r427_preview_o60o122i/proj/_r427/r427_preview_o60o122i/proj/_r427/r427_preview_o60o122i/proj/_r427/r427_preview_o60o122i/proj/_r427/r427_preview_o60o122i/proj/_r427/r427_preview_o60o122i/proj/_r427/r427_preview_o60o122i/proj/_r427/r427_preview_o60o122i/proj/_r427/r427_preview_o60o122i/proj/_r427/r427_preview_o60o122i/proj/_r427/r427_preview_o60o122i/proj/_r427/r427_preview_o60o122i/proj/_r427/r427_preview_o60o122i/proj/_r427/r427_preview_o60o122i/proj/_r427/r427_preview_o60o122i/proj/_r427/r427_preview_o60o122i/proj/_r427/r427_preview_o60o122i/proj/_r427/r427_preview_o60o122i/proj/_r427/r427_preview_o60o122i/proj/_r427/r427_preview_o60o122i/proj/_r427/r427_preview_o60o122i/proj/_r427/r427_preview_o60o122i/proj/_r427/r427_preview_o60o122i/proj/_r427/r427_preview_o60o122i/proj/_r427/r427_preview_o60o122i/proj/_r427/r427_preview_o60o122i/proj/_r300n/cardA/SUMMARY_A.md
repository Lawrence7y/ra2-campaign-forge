R300N Card A Summary

Verdict: H2
Direct decoded calls to 0x7d06e8: 3 at 0x7c9461,0x7d1063,0x7d33df
Property 1 all push esi: False
Property 2 all immediate test eax,eax: True
Property 3 vtable or heap signature in every strict body: False
Call 0x7c9461: push_esi=False test_eax_eax=True vtable_writes=0 heap_iat_calls=0
Call 0x7d1063: push_esi=True test_eax_eax=True vtable_writes=0 heap_iat_calls=2
Call 0x7d33df: push_esi=True test_eax_eax=True vtable_writes=0 heap_iat_calls=1
Negative control 0x7d06e9 decoded direct calls: 0
PE positive-control anchors verified: 7/7
PE versus TSV agreement count: 17/17
TSV sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e (lines 1392706)
PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
sha256(result.txt): 61f2b296392833a840a6bb4e4edc732fbf2eb94daf1ad041d5cd501c2bca7465
Method: strict ret-bounded bodies from TSV order; PE bytes from section-aware VA mapping; no runtime reachability inferred.
