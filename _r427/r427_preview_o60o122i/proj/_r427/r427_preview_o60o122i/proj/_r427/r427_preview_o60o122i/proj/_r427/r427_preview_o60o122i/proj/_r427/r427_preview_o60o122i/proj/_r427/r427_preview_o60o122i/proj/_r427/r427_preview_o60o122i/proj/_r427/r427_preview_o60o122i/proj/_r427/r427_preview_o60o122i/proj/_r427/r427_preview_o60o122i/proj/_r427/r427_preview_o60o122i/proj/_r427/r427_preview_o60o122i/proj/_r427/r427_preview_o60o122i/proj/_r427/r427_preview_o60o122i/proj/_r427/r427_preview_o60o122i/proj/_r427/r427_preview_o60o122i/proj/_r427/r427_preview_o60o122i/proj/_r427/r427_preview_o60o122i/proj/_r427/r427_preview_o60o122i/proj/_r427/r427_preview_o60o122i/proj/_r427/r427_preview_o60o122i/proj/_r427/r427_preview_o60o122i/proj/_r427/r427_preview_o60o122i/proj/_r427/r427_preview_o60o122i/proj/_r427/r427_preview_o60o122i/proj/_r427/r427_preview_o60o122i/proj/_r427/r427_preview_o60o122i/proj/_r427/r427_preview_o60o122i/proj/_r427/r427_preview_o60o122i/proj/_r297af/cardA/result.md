=== R297AF CARD A EVIDENCE ===
CHECK binary_sha256 PASS observed=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
CHECK corpus_sha256 PASS observed=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
CHECK corpus_parse PASS observed_rows=1392706 parsed=1076797 disordered_or_dup=201
CHECK installer_write_at_0x637060 PASS observed_bytes=890d804bac00c390
CHECK positive_control_e8_at_0x40100a PASS observed_bytes=e8f1600000 decoded=call 0x407100 target=0x407100
CHECK negative_control_0x6d024e PASS observed_bytes=8bc5ebd890909090 first_byte=0x8b
CORPUS rows=1392706 sorted_unique_index=1076797 hit_candidates=3
HITS total=3
HIT addr=0x637060 why=bytes=804bac00|operand=ac4b80 tsv_bytes=890d804bac00 pe_bytes=890d804bac00c390 insn=mov dword ptr [0xac4b80], ecx class=write refs=mem0
HIT addr=0x6379ec why=bytes=804bac00|operand=ac4b80 tsv_bytes=8b0d804bac00 pe_bytes=8b0d804bac0085c9 insn=mov ecx, dword ptr [0xac4b80] class=read refs=mem1
HIT addr=0x637a80 why=bytes=804bac00|operand=ac4b80 tsv_bytes=8b0d804bac00 pe_bytes=8b0d804bac003bcb insn=mov ecx, dword ptr [0xac4b80] class=read refs=mem1
BODIES total=2
BODY 1 reader=0x6379ec class=read refs=mem1
  RET prev=0x6379b3 confirm=PASS bytes=c3
  RET next=0x637a01 confirm=PASS bytes=c3
  CONTIGUITY PASS
  DERIVATIONS count=1
    DERIV addr=0x6379ec bytes=8b0d804bac00 insn=mov ecx, dword ptr [0xac4b80] reg=ecx kind=load-global
  FIELDS count=1
    FIELD addr=0x6379f6 bytes=8b11 insn=mov edx, dword ptr [ecx] base=ecx index=None disp=0x0 exact5518=False near5518=False
  CALLS count=1
    CALL addr=0x6379e7 bytes=e8348f1100 kind=direct-e8 target=0x750920 import=
  VTABLE_REFS count=0
  GUARDS count=4
    GUARD addr=0x6379c5 bytes=84c0 insn=test al, al
    GUARD addr=0x6379c7 bytes=7538 insn=jne 0x637a01
    GUARD addr=0x6379f2 bytes=85c9 insn=test ecx, ecx
    GUARD addr=0x6379f4 bytes=740b insn=je 0x637a01
BODY 2 reader=0x637a80 class=read refs=mem1
  RET prev=none confirm=FAIL bytes=
  RET next=none confirm=FAIL bytes=
  CONTIGUITY FAIL
  DERIVATIONS count=1
    DERIV addr=0x637a80 bytes=8b0d804bac00 insn=mov ecx, dword ptr [0xac4b80] reg=ecx kind=load-global
  FIELDS count=0
  CALLS count=0
  VTABLE_REFS count=0
  GUARDS count=0
SUMMARY hits=3 readers=2 bodies=2 layout_hit=False vtable_hit=False all_guarded=False
H2 publication only: no 0x5518-family field access and no three-vtable reference in any reader body; all_guarded=False
