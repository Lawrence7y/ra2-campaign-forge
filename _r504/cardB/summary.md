S504-R504-B forensic summary

Binary
  sha256 = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
  size = 4825360 bytes
  ImageBase = 0x400000
  .text RVA = 0x1000 VA = 0x401000 vsize = 4060045 raw_size = 4063232
Sections
  .text va=00401000 vsize=4060045 raw=4096 rsize=4063232
  .rdata va=007e1000 vsize=196724 raw=4067328 rsize=200704
  .data va=00812000 vsize=3570660 raw=4268032 rsize=442368
  .rsrc va=00b7a000 vsize=98600 raw=4710400 rsize=102400
  .detour va=00b93000 vsize=10008 raw=4812800 rsize=12288

Anchor verification
  ret_imm16_0x38 va=0x4af292 expected=c23800 actual=c23800 ok=True plus1=False plus2=False
  mov_ecx_esp14 va=0x4af26e expected=8b4c2414 actual=8b4c2414 ok=True plus1=False plus2=False
  mov_eax_ecx va=0x4af277 expected=8b01 actual=8b01 ok=True plus1=False plus2=False
  call_eax va=0x4af27b expected=ff10 actual=ff10 ok=True plus1=False plus2=False
  deadbeef literal in .text = 0
  deadbeef at anchors = 0

E8 inbound count to 0x4aed70
  primary md.disasm chunked skipdata=False = 104
  total E8 calls in .text primary sweep = 55424
  disasm_lite inventory = 1150117 call mnemonics = 55424
  pure byte E8 rel32 scan = 166
  skipdata=True inflation (口径 only) = 166
  primary equals byte mode = False
  R503 expected 104 reproduced = True
  first 10 sites = 0x4233e9, 0x4236f7, 0x423827, 0x42389e, 0x4302f6, 0x4306fa, 0x43e8e6, 0x468374, 0x46841d, 0x47efb4

Callee frame at 0x4af26e
  strict prologue shift = 160 bytes (log [('0x4aed70', 'sub', 'esp, 0x94', 148), ('0x4aed76', 'push', 'ebx', 4), ('0x4aed77', 'push', 'esi', 4), ('0x4aed78', 'push', 'edi', 4)])
  linear net shift entry to read = 352 bytes
  arg index k strict = 44
  arg index k linear = 92
  arg index k no-shift = 4
  arg count from ret imm16 = 14
  target slot is caller arg = False
  writes to [esp+0x14] in callee (first 20)
  0x4aef7c mov dword ptr [esp + 0x14], eax
  0x4aefbc mov dword ptr [esp + 0x14], esi
  0x4aefca mov dword ptr [esp + 0x14], 0
  0x4aefee mov dword ptr [esp + 0x14], 0

Net push bytes from backward walk up to 24 instructions
  net_push_bytes 20 : 1 site(s)
  net_push_bytes 28 : 4 site(s)
  net_push_bytes 32 : 1 site(s)
  net_push_bytes 36 : 2 site(s)
  net_push_bytes 40 : 1 site(s)
  net_push_bytes 44 : 9 site(s)
  net_push_bytes 48 : 12 site(s)
  net_push_bytes 52 : 12 site(s)
  net_push_bytes 56 : 60 site(s)
  net_push_bytes 60 : 2 site(s)
Classes
  exact_0x38 = 60
  less_than_0x38 = 42
  greater_than_0x38 = 2
  unattributable = 0
Walk flags = {}
Representatives
  less_than_0x38 : 0x4233e9, 0x423827, 0x42389e, 0x4302f6, 0x4306fa, 0x468374, 0x46841d, 0x47efb4
  exact_0x38 : 0x4236f7, 0x47f80b, 0x4b865f, 0x4b8d66, 0x4d1c00, 0x4d1f3e, 0x4d1fbe, 0x4d230c
  greater_than_0x38 : 0x43e8e6, 0x607b03

Push kinds in previous 8 instructions
  push_reg : 362
  push_imm : 58

Callee [esp+0x14] target slot source categories (prologue-shifted k)
  not_caller_arg_callee_local : 104

Alternative no-shift k=5 slot source categories (comparison only)
  load_mem : 43
  slot_outside_prev8_or_unknown : 21
  reg_unknown : 21
  lea_ptr : 9
  imm : 7
  mov_reg_or_imm : 3

Post-call esp adjustments within 8 instructions
  sites with add/sub/mov/lea esp = 26
  op counts = {'add': 24, 'mov': 1, 'sub': 3}
  representatives = 0x42389e, 0x4302f6, 0x43e8e6, 0x46841d, 0x47efb4, 0x47f632, 0x47fb81, 0x547362, 0x5cbc9b, 0x5cc23d, 0x5cc50f, 0x5cc67b, 0x5cc72e, 0x5d3319, 0x5fdcaa, 0x5fe606

Controls
  positive = {'inbound_e8_gt0': True, 'stack_balance_samples_gt0': True, 'target_slot_source_samples_gt0': True}
  negative = {'wrong_anchor_plus1_all_zero': True, 'wrong_anchor_plus2_all_zero': True, 'deadbeef_at_anchors_zero': True}

Hypothesis judgement
  verdict = H2
  note = push counts spread across multiple values; not a single stable 0x38 ABI

H1 standard stdcall 14 args: supported if exact_0x38 dominates and target slot maps to a caller arg.
H2 variable ABI: would show push counts spread across multiple values with no dominant 0x38.
H3 parameter block pointer: would show lea-reg then push-reg dominating the target slot.
H4 static undecidable: would show many unattributable sites or indirect/jump-table origins.

Still missing
  Runtime object identity behind the target slot cannot be proved statically; needs win-main dynamic sampling.
  Callee linear net shift ignores callee-side ret imm16 cleanup of nested stdcall calls.
