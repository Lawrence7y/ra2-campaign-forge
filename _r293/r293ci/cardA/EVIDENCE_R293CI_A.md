# R293CI Card A — saved EDX vtable slot1 identity and call site dispatch

Static-only forensics. `gamemd.exe` never launched. All numbers measured from PE bytes.

## Provenance
- EXE: `/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe`
- image_base: 0x400000
- function window: 0x5d7590..0x5d7cc8 (inclusive scan)
- vptr-installing function range: 0x5d7d3c..0x5d7e4a
- sha256(gamemd.exe): `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- sha256(symbols.json): `4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688`
- capstone: lite linear scan; detail=True only on small windows around hits (A1/A5).

## A1 — raw bytes / disassembly at the four chain addresses
- 0x5d759a  raw8=`8954246c68180a83`  mov dword ptr [esp + 0x6c], edx  ops=['[esp+0x6c]', 'edx']  section=.text off=0x1d759a
- 0x5d79b5  raw8=`8b4c2478508d4424`  mov ecx, dword ptr [esp + 0x78]  ops=['ecx', '[esp+0x78]']  section=.text off=0x1d79b5
- 0x5d79be  raw8=`8b11508d44242450`  mov edx, dword ptr [ecx]  ops=['edx', '[ecx]']  section=.text off=0x1d79be
- 0x5d79d0  raw8=`ff520433f6894424`  call dword ptr [edx + 4]  ops=['[edx+0x4]']  section=.text off=0x1d79d0

Expected prefixes: `8954246c`, `8b4c2478`, `8b11`, `ff5204` → **PASS**

## A2 — every immediate-dword vptr write in the function window
Scanner: linear `disasm_lite` over the exact function bytes; record any instruction whose encoded bytes
contain imm32 == one of the six vptr constants, restricted to C7 (/0) dword stores and B8+rd mov reg,imm32.
For each hit, also search the *next* 8 instructions for a store of that register (mov-reg-then-store pattern).
Instruction count in window: 471
C7 immediate vptr stores found: 0
mov reg,imm32 + follow-up store chains found: 0
  (none — zero static vptr writes of the six constants in 0x5d7590..0x5d7cc8)

## Caller-side dominance note
Direct E8 from 0x5d7d5a (`call 0x5d7590`) sits in the vptr-installing stub 0x5d7ce0..0x5d7d6b.
At 0x5d7d45 that stub stores imm32 0x7eeebc to [esp+0x10]; at 0x5d7d52..0x5d7d5a it loads
`edx = lea [esp+0xc]` and calls 0x5d7590 with that pointer in EDX. This is a caller-side
vptr installation for one construction path, but the card's H1 requires a dominating write
*within 0x5d7590..0x5d7cc8*. The function itself contains no such write (A2/A3), so this
external evidence explains where EDX comes from yet does not convert H2 into H1 under the
card's stated criterion. The concrete EDX object still depends on which caller/stub runs.

## A3 — direct E8 call edges to the vptr-installing range
Direct E8 calls in function: 85
  - 0x5d75ae -> 0x4739f0 vptr_range=False
  - 0x5d75bd -> 0x473c50 vptr_range=False
  - 0x5d75d6 -> 0x52ace0 vptr_range=False
  - 0x5d7625 -> 0x525a10 vptr_range=False
  - 0x5d7637 -> 0x526a30 vptr_range=False
  - 0x5d766b -> 0x526d90 vptr_range=False
  - 0x5d7674 -> 0x7b6280 vptr_range=False
  - 0x5d767f -> 0x7b4620 vptr_range=False
  - 0x5d768d -> 0x7b4630 vptr_range=False
  - 0x5d76a9 -> 0x528c00 vptr_range=False
  - 0x5d76b4 -> 0x7b46f0 vptr_range=False
  - 0x5d76c5 -> 0x7b4620 vptr_range=False
  - 0x5d76d9 -> 0x7b5f10 vptr_range=False
  - 0x5d76e4 -> 0x7b54b0 vptr_range=False
  - 0x5d76fa -> 0x7b4630 vptr_range=False
  - 0x5d7708 -> 0x7b51d0 vptr_range=False
  - 0x5d7711 -> 0x7b46f0 vptr_range=False
  - 0x5d771f -> 0x7b4630 vptr_range=False
  - 0x5d772d -> 0x7b5230 vptr_range=False
  - 0x5d7736 -> 0x7b46f0 vptr_range=False
  - 0x5d7749 -> 0x7b5400 vptr_range=False
  - 0x5d7752 -> 0x734e60 vptr_range=False
  - 0x5d775c -> 0x7b66d0 vptr_range=False
  - 0x5d7765 -> 0x7b4620 vptr_range=False
  - 0x5d7779 -> 0x7b5f10 vptr_range=False
  - 0x5d7784 -> 0x7b54b0 vptr_range=False
  - 0x5d779a -> 0x7b4630 vptr_range=False
  - 0x5d77a8 -> 0x7b51d0 vptr_range=False
  - 0x5d77b1 -> 0x7b46f0 vptr_range=False
  - 0x5d77bf -> 0x7b4630 vptr_range=False
  - 0x5d77cd -> 0x7b5230 vptr_range=False
  - 0x5d77d6 -> 0x7b46f0 vptr_range=False
  - 0x5d77e9 -> 0x7b5400 vptr_range=False
  - 0x5d77f2 -> 0x734e60 vptr_range=False
  - 0x5d77fc -> 0x7b66d0 vptr_range=False
  - 0x5d7805 -> 0x7b4620 vptr_range=False
  - 0x5d7819 -> 0x7b5f10 vptr_range=False
  - 0x5d7824 -> 0x7b54b0 vptr_range=False
  - 0x5d783a -> 0x7b4630 vptr_range=False
  - 0x5d7848 -> 0x7b51d0 vptr_range=False
  - 0x5d7851 -> 0x7b46f0 vptr_range=False
  - 0x5d785f -> 0x7b4630 vptr_range=False
  - 0x5d786d -> 0x7b5230 vptr_range=False
  - 0x5d7876 -> 0x7b46f0 vptr_range=False
  - 0x5d787f -> 0x7b4620 vptr_range=False
  - 0x5d7893 -> 0x7b5f10 vptr_range=False
  - 0x5d78a3 -> 0x7b4630 vptr_range=False
  - 0x5d78b1 -> 0x7b51d0 vptr_range=False
  - 0x5d78ba -> 0x7b46f0 vptr_range=False
  - 0x5d78c8 -> 0x7b4630 vptr_range=False
  - 0x5d78d6 -> 0x7b5230 vptr_range=False
  - 0x5d78df -> 0x7b46f0 vptr_range=False
  - 0x5d78e8 -> 0x7b4620 vptr_range=False
  - 0x5d78fc -> 0x7b5f10 vptr_range=False
  - 0x5d790a -> 0x7b4630 vptr_range=False
  - 0x5d7918 -> 0x7b51d0 vptr_range=False
  - 0x5d7921 -> 0x7b46f0 vptr_range=False
  - 0x5d792f -> 0x7b4630 vptr_range=False
  - 0x5d793d -> 0x7b5230 vptr_range=False
  - 0x5d7946 -> 0x7b46f0 vptr_range=False
  - 0x5d7954 -> 0x7b54b0 vptr_range=False
  - 0x5d7966 -> 0x7b5400 vptr_range=False
  - 0x5d796c -> 0x7c8d20 vptr_range=False
  - 0x5d7981 -> 0x7b71b0 vptr_range=False
  - 0x5d7992 -> 0x7b54b0 vptr_range=False
  - 0x5d79a3 -> 0x7b54b0 vptr_range=False
  - 0x5d79f0 -> 0x5d89f0 vptr_range=False
  - 0x5d7a11 -> 0x7c978a vptr_range=False
  - 0x5d7a68 -> 0x7c978a vptr_range=False
  - 0x5d7ad3 -> 0x7c978a vptr_range=False
  - 0x5d7b3c -> 0x7ca090 vptr_range=False
  - 0x5d7b8f -> 0x7c978a vptr_range=False
  - 0x5d7bff -> 0x7ca090 vptr_range=False
  - 0x5d7c1e -> 0x7b46f0 vptr_range=False
  - 0x5d7c27 -> 0x7b46f0 vptr_range=False
  - 0x5d7c30 -> 0x7b46f0 vptr_range=False
  - 0x5d7c39 -> 0x7b6760 vptr_range=False
  - 0x5d7c42 -> 0x7b46f0 vptr_range=False
  - 0x5d7c4b -> 0x7b6760 vptr_range=False
  - 0x5d7c54 -> 0x7b46f0 vptr_range=False
  - 0x5d7c5d -> 0x7b46f0 vptr_range=False
  - 0x5d7c66 -> 0x7b46f0 vptr_range=False
  - 0x5d7c86 -> 0x5256f0 vptr_range=False
  - 0x5d7ca4 -> 0x43ae50 vptr_range=False
  - 0x5d7cbb -> 0x431b80 vptr_range=False
Calls into 0x5d7d3c..0x5d7e4a: 0
**Has 0x5d7590 any such call?** NO

## A4 — six vtables: slot1 dword, symbols mapping, and direct E8 call edges in .text
Scanning .text with `disasm_lite` for direct E8 edges to each slot1 VA.
.text scan range: 0x401000..0x7e038d (4060045 bytes, 155215 decoded instructions)
  - vtable 0x7eeebc  class=?$Initializer@VMultiplayerBattle@@@MultiplayerGameMode
      slot1 @0x7eeec0 raw=`70815d00` -> 0x5d8170 (.text)  symbols_slot1=0x5d8170 match=True  direct_E8_callers=NONE
  - vtable 0x7eeeb0  class=?$Initializer@VMultiplayerManBattle@@@MultiplayerGameMode
      slot1 @0x7eeeb4 raw=`b0815d00` -> 0x5d81b0 (.text)  symbols_slot1=0x5d81b0 match=True  direct_E8_callers=NONE
  - vtable 0x7eeea4  class=?$Initializer@VMultiplayerSiege@@@MultiplayerGameMode
      slot1 @0x7eeea8 raw=`f0815d00` -> 0x5d81f0 (.text)  symbols_slot1=0x5d81f0 match=True  direct_E8_callers=NONE
  - vtable 0x7eee98  class=?$Initializer@VUnholyAlliance@@@MultiplayerGameMode
      slot1 @0x7eee9c raw=`30825d00` -> 0x5d8230 (.text)  symbols_slot1=0x5d8230 match=True  direct_E8_callers=NONE
  - vtable 0x7eee8c  class=?$Initializer@VFreeForAll@@@MultiplayerGameMode
      slot1 @0x7eee90 raw=`70825d00` -> 0x5d8270 (.text)  symbols_slot1=0x5d8270 match=True  direct_E8_callers=NONE
  - vtable 0x7eee80  class=?$Initializer@VMPCooperative@@@MultiplayerGameMode
      slot1 @0x7eee84 raw=`b0825d00` -> 0x5d82b0 (.text)  symbols_slot1=0x5d82b0 match=True  direct_E8_callers=NONE

## A5 — positive control: known vptr stores 0x5d7d45 and 0x5d7582
  - 0x5d7582 raw=`c70074ee7e00` mov dword ptr [eax], 0x7eee74 imm32=0x7eee74 detail_ops=['[eax]', '0x7eee74']
  - 0x5d7d45 raw=`c7442410bcee7e00` mov dword ptr [esp + 0x10], 0x7eeebc imm32=0x7eeebc detail_ops=['[esp+0x10]', '0x7eeebc']
A2/C7-scanner detection of positive controls: {"0x5d7d45": {"imm32": "0x7eeebc", "in_six": true, "detected_by_C7_scanner": true, "inside_function_window": false}, "0x5d7582": {"imm32": "0x7eee74", "in_six": false, "detected_by_C7_scanner": true, "inside_function_window": false}}
Positive control PASS (both stores carry an imm32 C7 dword): True

## A6 — negative control: 0x7eee78 and 0x7fffffff produce zero writes in function window
  - imm32 0x7eee78 writes in 0x5d7590..0x5d7cc8: 0
  - imm32 0x7fffffff writes in 0x5d7590..0x5d7cc8: 0
Negative control PASS: True

## A7 — verdict
**H2**: no static vptr write of any of the six constants exists in 0x5d7590..0x5d7cc8,
and no direct E8 call edge to 0x5d7d3c..0x5d7e4a. The slot-1 target at 0x5d79d0 is run-time selected.
Distinguishing evidence: A1 confirms the exact chain (`8954246c`, `8b4c2478`, `8b11`, `ff5204`);
A2 finds **zero** C7 imm32 stores of 0x7eeebc/0x7eeeb0/0x7eeea4/0x7eee98/0x7eee8c/0x7eee80
and zero mov-reg-imm + store chains; A3 finds **zero** E8 edges into the vptr-installing range;
A5/A6 prove the scanner's sensitivity (positives detected, negatives absent).
Missing runtime information (cannot be recovered statically):
  - the actual runtime value loaded into EDX at function entry (the `mov [esp+0x6c],edx` source),
  - which Initializer subclass object the caller installed a vptr into before entering 0x5d7590,
  - the dynamic concrete object identity/state that determines the vptr in [esp+0x78] slot.
Without a runtime trace or an interprocedural caller-side vptr store that dominates this call,
slot 1 (`call [edx+4]`) cannot be bound to one of the six vtables from static bytes alone.

## Final JSON
```json
{
  "Q1": "Can static bytes/control flow around 0x5d79d0 select one of the six Initializer subclass vtables?",
  "verdict": "H2",
  "writes": {
    "c7_immediate_stores": [],
    "mov_imm_then_store": [],
    "vptr_installing_calls_in_function": [],
    "total": 0
  },
  "slot1": [
    {
      "vtable_va": "0x7eeebc",
      "class_name": "?$Initializer@VMultiplayerBattle@@@MultiplayerGameMode",
      "slot1_va": "0x5d8170",
      "slot1_section": ".text",
      "slot1_raw": "70815d00",
      "slot1_file_off": "0x3eeec0",
      "symbols_slot1": "0x5d8170",
      "symbols_match_slot1": true,
      "direct_e8_callers": [],
      "has_direct_e8_edge": false,
      "summary_class": "?$Initializer@VMultiplayerBattle@@@MultiplayerGameMode",
      "rtti_type_descriptor": "V?$Initializer@VMultiplayerBattle@@@MultiplayerGameMode"
    },
    {
      "vtable_va": "0x7eeeb0",
      "class_name": "?$Initializer@VMultiplayerManBattle@@@MultiplayerGameMode",
      "slot1_va": "0x5d81b0",
      "slot1_section": ".text",
      "slot1_raw": "b0815d00",
      "slot1_file_off": "0x3eeeb4",
      "symbols_slot1": "0x5d81b0",
      "symbols_match_slot1": true,
      "direct_e8_callers": [],
      "has_direct_e8_edge": false,
      "summary_class": "?$Initializer@VMultiplayerManBattle@@@MultiplayerGameMode",
      "rtti_type_descriptor": "V?$Initializer@VMultiplayerManBattle@@@MultiplayerGameMode"
    },
    {
      "vtable_va": "0x7eeea4",
      "class_name": "?$Initializer@VMultiplayerSiege@@@MultiplayerGameMode",
      "slot1_va": "0x5d81f0",
      "slot1_section": ".text",
      "slot1_raw": "f0815d00",
      "slot1_file_off": "0x3eeea8",
      "symbols_slot1": "0x5d81f0",
      "symbols_match_slot1": true,
      "direct_e8_callers": [],
      "has_direct_e8_edge": false,
      "summary_class": "?$Initializer@VMultiplayerSiege@@@MultiplayerGameMode",
      "rtti_type_descriptor": "V?$Initializer@VMultiplayerSiege@@@MultiplayerGameMode"
    },
    {
      "vtable_va": "0x7eee98",
      "class_name": "?$Initializer@VUnholyAlliance@@@MultiplayerGameMode",
      "slot1_va": "0x5d8230",
      "slot1_section": ".text",
      "slot1_raw": "30825d00",
      "slot1_file_off": "0x3eee9c",
      "symbols_slot1": "0x5d8230",
      "symbols_match_slot1": true,
      "direct_e8_callers": [],
      "has_direct_e8_edge": false,
      "summary_class": "?$Initializer@VUnholyAlliance@@@MultiplayerGameMode",
      "rtti_type_descriptor": "V?$Initializer@VUnholyAlliance@@@MultiplayerGameMode"
    },
    {
      "vtable_va": "0x7eee8c",
      "class_name": "?$Initializer@VFreeForAll@@@MultiplayerGameMode",
      "slot1_va": "0x5d8270",
      "slot1_section": ".text",
      "slot1_raw": "70825d00",
      "slot1_file_off": "0x3eee90",
      "symbols_slot1": "0x5d8270",
      "symbols_match_slot1": true,
      "direct_e8_callers": [],
      "has_direct_e8_edge": false,
      "summary_class": "?$Initializer@VFreeForAll@@@MultiplayerGameMode",
      "rtti_type_descriptor": "V?$Initializer@VFreeForAll@@@MultiplayerGameMode"
    },
    {
      "vtable_va": "0x7eee80",
      "class_name": "?$Initializer@VMPCooperative@@@MultiplayerGameMode",
      "slot1_va": "0x5d82b0",
      "slot1_section": ".text",
      "slot1_raw": "b0825d00",
      "slot1_file_off": "0x3eee84",
      "symbols_slot1": "0x5d82b0",
      "symbols_match_slot1": true,
      "direct_e8_callers": [],
      "has_direct_e8_edge": false,
      "summary_class": "?$Initializer@VMPCooperative@@@MultiplayerGameMode",
      "rtti_type_descriptor": "V?$Initializer@VMPCooperative@@@MultiplayerGameMode"
    }
  ],
  "controls_pass": true,
  "sha256": {
    "gamemd.exe": "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
    "symbols.json": "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688"
  }
}
```
