R323G CARD B SUMMARY

Task: R323G CARD B - DynamicVector vtable slot reads and vfunc[2] semantic binding
Family: hy4 / executor / work/cn:hy4flash-free

VERDICT: H1 SUPPORTED (facility bound; slot indexing consistent)
  - Static evidence: only one 0x7ED94C vtable write, at 0x595CF4,
    inside body starting 0x595CE0 (direct ref from 0x596274).
  - At 0x595D5F the bytes ff5008 call dword ptr [eax+8]; eax holds the
    0x7ED94C vtable from the local. Slot +8 raw dword e0cb5a00 PE-verified
    at 0x7ED954 resolves to vfunc[2] = 0x5ACBE0.
  - Facility anchor: PE string at 0x82BB0C = rmcache\*.mmp, followed by
    RandomMap / RandMap.Map / Random Map. Random-map cache enumeration.
  - Operation of 0x5ACBE0 is reserve/grow (allocate, copy, conditionally free
    old array, update count/capacity/ownership), NOT clear/reset/destructor.
  - No direct E8 calls to 0x5ACBE0 exist in TSV; dispatch is virtual only.
  - No symbol anchors within 0x400 of 0x595CE0; facility name comes from PE string.
  - No contradictory slot reads: single consistent +8 indexing scheme.

CONTROLS: 5/5 PASS
  PASS positive vtable+8 raw e0cb5a00
  PASS positive call ff5008 at 595d5f
  PASS positive write c74424184cd97e00 at 595cf4
  PASS negative fake vtable 007ed94d zero matches
  PASS negative fake call site 595d60 zero rows

PE VERIFY: cited=152 matched=151 mismatched=0

OUTPUTS:
  evidence.py sha256=90c91cd819c80fe0242f43e6142b677e2ee91e75edbe4052052e33566f3a8f60
  result.txt sha256=e1fc7b5771d4141156ae41121059f6a259740a26388071db205b4fb68724f26f
  inputs TSV=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
  input EXE=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
  input symbols=4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688
