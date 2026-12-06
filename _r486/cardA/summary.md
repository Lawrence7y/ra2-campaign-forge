# R486 Card A - vtable entry semantics and installer decomposition

Static only. gamemd.exe was never started. EXE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
Full .text sweep used disasm_lite in chunks of 65536 bytes; 1150117 instructions decoded and 55424 direct E8 calls counted. detail=True was opened only on the 31 vtable entries and the 8 installer entries.

## 1. Table decode and method bodies

0x7e8b38 decoded 25 code pointers; 0x7e8b1c decoded 6 code pointers; all 31 landed in .text and all were distinct.
Each entry was disassembled for 12 instructions with detail=True and extended to 40 instructions for ret, slot and thunk signatures. Full per-instruction bytes, mnemonics, operand strings and operand dictionaries are in evidence.json under method_entries.

COM thunk triad: 0x7e8b1c entries 0, 1, 2 at 0x4105e0, 0x4105f0, 0x410600 are each a sub dword ptr [esp+4],4 followed by jmp into 0x7e8b38 entries 0, 1, 2 at 0x410260, 0x410300, 0x410310. This is the COM IUnknown thunk idiom in measured form.
  0x4105e0 -> 0x410260; target semantic label=QueryInterface-like GUID-match; target ret=ret_imm_12; target refcount ops=0
  0x4105f0 -> 0x410300; target semantic label=AddRef/Release-like constant-one stub; target ret=ret_imm_4; target refcount ops=0
  0x410600 -> 0x410310; target semantic label=AddRef/Release-like constant-one stub; target ret=ret_imm_4; target refcount ops=0

0x410260 has the measured QueryInterface-like signature: E_NOINTERFACE 0x80004003 on null, GUID comparisons with repe cmpsd, and ret 0xc. 0x410300 and 0x410310 are constant-one stubs with ret 4 and no object-state writes, matching AddRef/Release-like no-op implementations. Concrete AddRef-versus-Release slot order is fixed by the thunk chain but not proven by the static signature alone.

Destructor/reset-like group: 1 entries show zero-writes to object slots or release/delete-like calls; VAs 0x410230.
  0x410230 zero-slot writes [{'addr': '0x410240', 'text': 'mov dword ptr [ecx + 0xc], eax', 'base': 'ecx', 'disp': 12, 'access': 2}]
A cluster of slot-copy methods (exemplars 0x4104c0, 0x4104f0, 0x410540) writes [this+0], [this+4], [this+8] from global or vtable-derived sources; their measured signature supports a vtable-swap/reset role but no constructor/destructor identity can be assigned statically.

## 2. Signature clusters

Clusters were formed from the exact deterministic signature key this/wr/rd/ret/thunk/head-of-3.
Total clusters: 24.
  exemplar 0x410210 count 1 tables {'0x7e8b38': 0, '0x7e8b1c': 1} zero_slot_writes=False key this=edx;wr=none;rd=44;ret=ret_imm_4;thunk=no;head=mov|mov|lea
  exemplar 0x410220 count 1 tables {'0x7e8b38': 0, '0x7e8b1c': 1} zero_slot_writes=False key this=none;wr=none;rd=none;ret=ret_imm_4;thunk=no;head=mov|mov|ret
  exemplar 0x410230 count 1 tables {'0x7e8b38': 0, '0x7e8b1c': 1} zero_slot_writes=True key this=ecx,edx;wr=12;rd=none;ret=ret_imm_4;thunk=no;head=mov|test|jne
  exemplar 0x410260 count 1 tables {'0x7e8b38': 1, '0x7e8b1c': 0} zero_slot_writes=False key this=none;wr=none;rd=none;ret=ret_imm_12;thunk=no;head=mov|push|test
  exemplar 0x410300 count 2 tables {'0x7e8b38': 2, '0x7e8b1c': 0} zero_slot_writes=False key this=none;wr=none;rd=none;ret=ret_imm_4;thunk=no;head=mov|ret|nop
  exemplar 0x4103e0 count 1 tables {'0x7e8b38': 1, '0x7e8b1c': 0} zero_slot_writes=False key this=ecx;wr=none;rd=none;ret=ret_imm_8;thunk=no;head=push|mov|test
  exemplar 0x410440 count 3 tables {'0x7e8b38': 3, '0x7e8b1c': 0} zero_slot_writes=False key this=none;wr=none;rd=none;ret=ret_plain;thunk=no;head=mov|ret|nop
  exemplar 0x410450 count 1 tables {'0x7e8b38': 1, '0x7e8b1c': 0} zero_slot_writes=False key this=ecx;wr=none;rd=32;ret=ret_imm_4;thunk=no;head=mov|xor|mov
  exemplar 0x410470 count 2 tables {'0x7e8b38': 2, '0x7e8b1c': 0} zero_slot_writes=False key this=none;wr=none;rd=none;ret=ret_plain;thunk=no;head=ret|nop|nop
  exemplar 0x410480 count 1 tables {'0x7e8b38': 1, '0x7e8b1c': 0} zero_slot_writes=False key this=none;wr=none;rd=none;ret=ret_imm_8;thunk=no;head=ret|nop|nop
  exemplar 0x410490 count 1 tables {'0x7e8b38': 1, '0x7e8b1c': 0} zero_slot_writes=False key this=none;wr=none;rd=none;ret=ret_plain;thunk=no;head=or|ret|nop
  exemplar 0x4104a0 count 4 tables {'0x7e8b38': 4, '0x7e8b1c': 0} zero_slot_writes=False key this=none;wr=none;rd=none;ret=ret_plain;thunk=no;head=xor|ret|nop
  exemplar 0x4104c0 count 1 tables {'0x7e8b38': 1, '0x7e8b1c': 0} zero_slot_writes=False key this=ecx;wr=0,4,8;rd=none;ret=ret_imm_4;thunk=no;head=mov|mov|mov
  exemplar 0x4104f0 count 1 tables {'0x7e8b38': 1, '0x7e8b1c': 0} zero_slot_writes=False key this=ecx,edx;wr=0,4,8;rd=0,4,8;ret=ret_imm_8;thunk=no;head=mov|sub|lea
  exemplar 0x410540 count 1 tables {'0x7e8b38': 1, '0x7e8b1c': 0} zero_slot_writes=False key this=ecx,edx;wr=0,4,8;rd=0,4,8;ret=ret_imm_4;thunk=no;head=mov|sub|lea
  exemplar 0x4105e0 count 1 tables {'0x7e8b38': 0, '0x7e8b1c': 1} zero_slot_writes=False key this=none;wr=none;rd=none;ret=no_ret_in_40;thunk=to0x410260;head=sub|jmp|int3
  exemplar 0x4105f0 count 1 tables {'0x7e8b38': 0, '0x7e8b1c': 1} zero_slot_writes=False key this=none;wr=none;rd=none;ret=no_ret_in_40;thunk=to0x410300;head=sub|jmp|int3
  exemplar 0x410600 count 1 tables {'0x7e8b38': 0, '0x7e8b1c': 1} zero_slot_writes=False key this=none;wr=none;rd=none;ret=no_ret_in_40;thunk=to0x410310;head=sub|jmp|int3
  exemplar 0x4d24a0 count 1 tables {'0x7e8b38': 1, '0x7e8b1c': 0} zero_slot_writes=False key this=ecx,edx;wr=none;rd=16;ret=no_ret_in_40;thunk=no;head=mov|push|mov
  exemplar 0x4d2510 count 1 tables {'0x7e8b38': 1, '0x7e8b1c': 0} zero_slot_writes=False key this=none;wr=none;rd=none;ret=no_ret_in_40;thunk=no;head=sub|push|mov
  exemplar 0x4d27d0 count 1 tables {'0x7e8b38': 1, '0x7e8b1c': 0} zero_slot_writes=False key this=none;wr=none;rd=none;ret=ret_imm_8;thunk=no;head=mov|test|jne
  exemplar 0x4d2810 count 1 tables {'0x7e8b38': 1, '0x7e8b1c': 0} zero_slot_writes=False key this=none;wr=none;rd=none;ret=no_ret_in_40;thunk=no;head=push|push|mov
  exemplar 0x4d28d0 count 1 tables {'0x7e8b38': 1, '0x7e8b1c': 0} zero_slot_writes=False key this=ecx;wr=none;rd=52,56;ret=ret_imm_4;thunk=no;head=push|mov|cdq
  exemplar 0x4d2910 count 1 tables {'0x7e8b38': 1, '0x7e8b1c': 0} zero_slot_writes=False key this=none;wr=none;rd=none;ret=ret_imm_4;thunk=no;head=push|mov|call

## 3. Installer functions

Eight installer sites were assigned to eight distinct function entries. Entry alignment was checked by disassembling from the candidate entry and requiring an instruction to land exactly on the site VAs.
  site 0x4d088d entry 0x4d088a distance 3 base esi calls40 1 other_slot_disp [40, 52, 56]
  site 0x4d0909 entry 0x4d0906 distance 3 base esi calls40 1 other_slot_disp [40]
  site 0x4d0a06 entry 0x4d0a02 distance 4 base esi calls40 3 other_slot_disp [40]
  site 0x4d0cb2 entry 0x4d0cae distance 4 base esi calls40 2 other_slot_disp [16, 20]
  site 0x4d0fa5 entry 0x4d0fa2 distance 3 base edi calls40 2 other_slot_disp [16, 20]
  site 0x4d140e entry 0x4d140a distance 4 base esi calls40 1 other_slot_disp []
  site 0x4d1663 entry 0x4d1661 distance 2 base edi calls40 1 other_slot_disp []
  site 0x4d255c entry 0x4d2559 distance 3 base edi calls40 3 other_slot_disp []

## 4. Direct E8 inbound scan and controls

The same linear sweep counted direct E8 calls to each of the 31 method VAs. Zero-inbound entries: 25 of 31. Nonzero-inbound entries: 6.
  0x410210 count=0 callers=[]
  0x410220 count=14 callers=['0x413e89', '0x414174', '0x422a5f', '0x43bbd5', '0x43bfa7']
  0x410230 count=33 callers=['0x413dac', '0x41c91a', '0x42203d', '0x42774b', '0x43ba15']
  0x410260 count=1 callers=['0x4142a2']
  0x410300 count=1 callers=['0x4142f5']
  0x410310 count=1 callers=['0x414305']
  0x4103e0 count=2 callers=['0x5f997a', '0x7220ac']
  0x410440 count=0 callers=[]
  0x410450 count=0 callers=[]
  0x410470 count=0 callers=[]
  0x410480 count=0 callers=[]
  0x410490 count=0 callers=[]
  0x4104a0 count=0 callers=[]
  0x4104b0 count=0 callers=[]
  0x4104c0 count=0 callers=[]
  0x4104f0 count=0 callers=[]
  0x410520 count=0 callers=[]
  0x410530 count=0 callers=[]
  0x410540 count=0 callers=[]
  0x410570 count=0 callers=[]
  0x4105e0 count=0 callers=[]
  0x4105f0 count=0 callers=[]
  0x410600 count=0 callers=[]
  0x4d24a0 count=0 callers=[]
  0x4d2510 count=0 callers=[]
  0x4d27b0 count=0 callers=[]
  0x4d27c0 count=0 callers=[]
  0x4d27d0 count=0 callers=[]
  0x4d2810 count=0 callers=[]
  0x4d28d0 count=0 callers=[]
  0x4d2910 count=0 callers=[]

Positive control 0x7c8b3d has 3790 E8 inbound under the identical scan and starts with ['push', 'call', 'pop', 'ret'].
Negative controls: 8 deterministic random .text addresses with zero E8 inbound; 0x4a44b7, 0x42a85c, 0x5a6dd8, 0x61ec79, 0x561434, 0x62252e, 0x54618f, 0x7bd412.

## 5. Verdict

Excluded by measured signatures:
  - The three 0x7e8b1c entries 0-2 are independent method implementations: excluded, each is a sub [esp+4],imm then jmp thunk into the first three 0x7e8b38 entries.
  - A single shared installer function called from eight sites: excluded, the eight sites lie in eight distinct function entries with distinct entry VAs.
  - All 31 method bodies are reached only through direct E8 calls from .text: excluded for 25 of the 31, which have zero direct E8 inbound while six entries have measured nonzero inbound and the positive control has 3790 inbound under the identical scan.
  - The eight installers write object slots 0x10/0x14/0x28/0x34/0x38 in the scanned body: excluded where other_slot_writes is empty; see per-site recorded writes.

Undecidable without runtime identity:
  - Which concrete C++ class or COM interface each installer constructs; identical pointer sets are consistent with sibling classes sharing an interface layout but do not prove a single inheritance family.
  - Constructor/destructor pairing: no runtime object identity or owner-of-release evidence is available statically; a destructor-like group is identified only by measured slot-reset signatures.
  - Whether any of the 31 entries is reached through an indirect call via the installed slots rather than a direct E8; static zero-inbound cannot distinguish indirect dispatch from dead code.
  - Exact IUnknown method names beyond the thunk idiom; individual AddRef/Release/QueryInterface identity depends on runtime vtable slot order and measured refcount/ret signatures only constrain it.

Self-tests 25/25 pass.
