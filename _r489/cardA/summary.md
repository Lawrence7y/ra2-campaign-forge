# R489 Card A - installer slot-copy sites and vtable pointer writes

Requested budget: 80 rounds. Static-only t628; gamemd.exe was never executed.
All numbers below are measured by forensic.py into evidence.json.

## PE identity and mapping

- file: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- size: 4825360 bytes; sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- ImageBase: 0x400000; SizeOfHeaders: 4096; section count: 5
- section .text VA 0x401000 raw 0x1000 vsize 4060045 raw_size 4063232
- section .rdata VA 0x7e1000 raw 0x3e1000 vsize 196724 raw_size 200704
- section .data VA 0x812000 raw 0x412000 vsize 3570660 raw_size 442368
- section .rsrc VA 0xb7a000 raw 0x47e000 vsize 98600 raw_size 102400
- section .detour VA 0xb93000 raw 0x497000 vsize 10008 raw_size 12288

## Table arrays

- 25-slot array at 0x7e8b1c raw 0x3e8b1c section .rdata; 32-slot array at 0x7e8b38 raw 0x3e8b38 section .rdata.
- table_25 first three: 0x4105e0, 0x4105f0, 0x410600; last three: 0x4104a0, 0x4104b0, 0x410440.
- table_32 first three: 0x410260, 0x410300, 0x410310; last three: 0x4d2930, 0x4d2cd0, 0x4d2960.
- shared target VALUE count (set intersection): 18 (0x410260, 0x410300, 0x410310, 0x4103e0, 0x410440, 0x410450, 0x410470, 0x410480, 0x410490, 0x4104a0, 0x4104b0, 0x4d24a0, 0x4d2510, 0x4d27b0, 0x4d27c0, 0x4d27d0, 0x4d2810, 0x4d2910).
- VA ranges overlap: ['0x7e8b38', '0x7e8b80']; overlapping dword slots: 18 (yes).
- inside text / outside text: table_25 24 / 1; table_32 31 / 1. Rule: text_lo <= target < text_lo + max(VirtualSize, SizeOfRawData)
- table_25 first16 e0054100f00541000006410010024100 at 0x7e8b1c raw 0x3e8b1c; last16 90044100a0044100b004410040044100 at 0x7e8b70 raw 0x3e8b70.
- table_32 first16 600241000003410010034100d0274d00 at 0x7e8b38 raw 0x3e8b38; last16 c02b4d0030294d00d02c4d0060294d00 at 0x7e8ba8 raw 0x3e8ba8.

## Raw dword occurrences and 64-byte windows

- table_25_0x7e8b1c: constant 0x7e8b1c, 8 raw file occurrences.
  - off 0xd0896 VA 0x4d0896 section .text window 0xd0876..0xd08b6 insns 16 imm-writes 6 t25-writes 1 t32-writes 1 both=True bases=esi adjacent=True pairs=4 -> 0 (base esi delta -4) skipped=3
    - write at 0x4d087c mov [esi+0x5c] imm 0x7e8ba0 table none
    - write at 0x4d0883 mov [esi+0x70] imm 0xa table none
    - write at 0x4d088d mov [esi+0x0] imm 0x7e8b38 table table_32
    - write at 0x4d0893 mov [esi+0x4] imm 0x7e8b1c table table_25
    - write at 0x4d089a mov [esi+0x8] imm 0x7e8b14 table none
    - write at 0x4d08a1 mov [esi+0xc] imm 0x7e8b0c table none
  - off 0xd0912 VA 0x4d0912 section .text window 0xd08f2..0xd0932 insns 12 imm-writes 6 t25-writes 1 t32-writes 1 both=True bases=esi adjacent=True pairs=4 -> 0 (base esi delta -4) skipped=0
    - write at 0x4d08f5 mov [esi+0x5c] imm 0x7e8ba0 table none
    - write at 0x4d08fc mov [esi+0x70] imm 0xa table none
    - write at 0x4d0909 mov [esi+0x0] imm 0x7e8b38 table table_32
    - write at 0x4d090f mov [esi+0x4] imm 0x7e8b1c table table_25
    - write at 0x4d0916 mov [esi+0x8] imm 0x7e8b14 table none
    - write at 0x4d091d mov [esi+0xc] imm 0x7e8b0c table none
  - off 0xd0a0f VA 0x4d0a0f section .text window 0xd09ef..0xd0a2f insns 15 imm-writes 6 t25-writes 1 t32-writes 1 both=True bases=edi,esi adjacent=True pairs=4 -> 0 (base esi delta -4) skipped=0
    - write at 0x4d09f2 mov [edi+0x14] imm 0xa table none
    - write at 0x4d0a02 mov [esi+0x74] imm 0x1 table none
    - write at 0x4d0a06 mov [esi+0x0] imm 0x7e8b38 table table_32
    - write at 0x4d0a0c mov [esi+0x4] imm 0x7e8b1c table table_25
    - write at 0x4d0a13 mov [esi+0x8] imm 0x7e8b14 table none
    - write at 0x4d0a1a mov [esi+0xc] imm 0x7e8b0c table none
  - off 0xd0cbb VA 0x4d0cbb section .text window 0xd0c9b..0xd0cdb insns 14 imm-writes 6 t25-writes 1 t32-writes 1 both=True bases=ebp,esi adjacent=True pairs=4 -> 0 (base esi delta -4) skipped=1
    - write at 0x4d0c9e mov [ebp+0x14] imm 0xa table none
    - write at 0x4d0cae mov [esi+0x74] imm 0x1 table none
    - write at 0x4d0cb2 mov [esi+0x0] imm 0x7e8b38 table table_32
    - write at 0x4d0cb8 mov [esi+0x4] imm 0x7e8b1c table table_25
    - write at 0x4d0cbf mov [esi+0x8] imm 0x7e8b14 table none
    - write at 0x4d0cc6 mov [esi+0xc] imm 0x7e8b0c table none
  - off 0xd0fae VA 0x4d0fae section .text window 0xd0f8e..0xd0fce insns 14 imm-writes 6 t25-writes 1 t32-writes 1 both=True bases=edi,esi adjacent=True pairs=4 -> 0 (base edi delta -4) skipped=1
    - write at 0x4d0f90 mov [esi+0x14] imm 0xa table none
    - write at 0x4d0f97 mov [esi+0x10] imm 0x0 table none
    - write at 0x4d0fa5 mov [edi+0x0] imm 0x7e8b38 table table_32
    - write at 0x4d0fab mov [edi+0x4] imm 0x7e8b1c table table_25
    - write at 0x4d0fb2 mov [edi+0x8] imm 0x7e8b14 table none
    - write at 0x4d0fb9 mov [edi+0xc] imm 0x7e8b0c table none
  - off 0xd1417 VA 0x4d1417 section .text window 0xd13f7..0xd1437 insns 17 imm-writes 5 t25-writes 1 t32-writes 1 both=True bases=esi adjacent=True pairs=4 -> 0 (base esi delta -4) skipped=0
    - write at 0x4d140a mov [esi+0x74] imm 0x1 table none
    - write at 0x4d140e mov [esi+0x0] imm 0x7e8b38 table table_32
    - write at 0x4d1414 mov [esi+0x4] imm 0x7e8b1c table table_25
    - write at 0x4d141b mov [esi+0x8] imm 0x7e8b14 table none
    - write at 0x4d1422 mov [esi+0xc] imm 0x7e8b0c table none
  - off 0xd166c VA 0x4d166c section .text window 0xd164c..0xd168c insns 20 imm-writes 4 t25-writes 1 t32-writes 1 both=True bases=edi adjacent=True pairs=4 -> 0 (base edi delta -4) skipped=1
    - write at 0x4d1663 mov [edi+0x0] imm 0x7e8b38 table table_32
    - write at 0x4d1669 mov [edi+0x4] imm 0x7e8b1c table table_25
    - write at 0x4d1670 mov [edi+0x8] imm 0x7e8b14 table none
    - write at 0x4d1677 mov [edi+0xc] imm 0x7e8b0c table none
  - off 0xd2565 VA 0x4d2565 section .text window 0xd2545..0xd2585 insns 13 imm-writes 6 t25-writes 1 t32-writes 1 both=True bases=edi,esi adjacent=True pairs=4 -> 0 (base edi delta -4) skipped=0
    - write at 0x4d254c mov [esi+0x0] imm 0x7e8ba0 table none
    - write at 0x4d2552 mov [esi+0x14] imm 0xa table none
    - write at 0x4d255c mov [edi+0x0] imm 0x7e8b38 table table_32
    - write at 0x4d2562 mov [edi+0x4] imm 0x7e8b1c table table_25
    - write at 0x4d2569 mov [edi+0x8] imm 0x7e8b14 table none
    - write at 0x4d2570 mov [edi+0xc] imm 0x7e8b0c table none
- table_32_0x7e8b38: constant 0x7e8b38, 8 raw file occurrences.
  - off 0xd088f VA 0x4d088f section .text window 0xd086f..0xd08af insns 15 imm-writes 7 t25-writes 1 t32-writes 1 both=True bases=esi adjacent=True pairs=4 -> 0 (base esi delta -4) skipped=0
    - write at 0x4d086f mov [esi+0x68] imm 0x1 table none
    - write at 0x4d087c mov [esi+0x5c] imm 0x7e8ba0 table none
    - write at 0x4d0883 mov [esi+0x70] imm 0xa table none
    - write at 0x4d088d mov [esi+0x0] imm 0x7e8b38 table table_32
    - write at 0x4d0893 mov [esi+0x4] imm 0x7e8b1c table table_25
    - write at 0x4d089a mov [esi+0x8] imm 0x7e8b14 table none
    - write at 0x4d08a1 mov [esi+0xc] imm 0x7e8b0c table none
  - off 0xd090b VA 0x4d090b section .text window 0xd08eb..0xd092b insns 13 imm-writes 6 t25-writes 1 t32-writes 1 both=True bases=esi adjacent=True pairs=4 -> 0 (base esi delta -4) skipped=1
    - write at 0x4d08f5 mov [esi+0x5c] imm 0x7e8ba0 table none
    - write at 0x4d08fc mov [esi+0x70] imm 0xa table none
    - write at 0x4d0909 mov [esi+0x0] imm 0x7e8b38 table table_32
    - write at 0x4d090f mov [esi+0x4] imm 0x7e8b1c table table_25
    - write at 0x4d0916 mov [esi+0x8] imm 0x7e8b14 table none
    - write at 0x4d091d mov [esi+0xc] imm 0x7e8b0c table none
  - off 0xd0a08 VA 0x4d0a08 section .text window 0xd09e8..0xd0a28 insns 13 imm-writes 7 t25-writes 1 t32-writes 1 both=True bases=edi,esi adjacent=True pairs=4 -> 0 (base esi delta -4) skipped=2
    - write at 0x4d09ec mov [edi+0x0] imm 0x7e8ba0 table none
    - write at 0x4d09f2 mov [edi+0x14] imm 0xa table none
    - write at 0x4d0a02 mov [esi+0x74] imm 0x1 table none
    - write at 0x4d0a06 mov [esi+0x0] imm 0x7e8b38 table table_32
    - write at 0x4d0a0c mov [esi+0x4] imm 0x7e8b1c table table_25
    - write at 0x4d0a13 mov [esi+0x8] imm 0x7e8b14 table none
    - write at 0x4d0a1a mov [esi+0xc] imm 0x7e8b0c table none
  - off 0xd0cb4 VA 0x4d0cb4 section .text window 0xd0c94..0xd0cd4 insns 17 imm-writes 4 t25-writes 1 t32-writes 1 both=True bases=esi adjacent=True pairs=4 -> 0 (base esi delta -4) skipped=0
    - write at 0x4d0cb2 mov [esi+0x0] imm 0x7e8b38 table table_32
    - write at 0x4d0cb8 mov [esi+0x4] imm 0x7e8b1c table table_25
    - write at 0x4d0cbf mov [esi+0x8] imm 0x7e8b14 table none
    - write at 0x4d0cc6 mov [esi+0xc] imm 0x7e8b0c table none
  - off 0xd0fa7 VA 0x4d0fa7 section .text window 0xd0f87..0xd0fc7 insns 14 imm-writes 7 t25-writes 1 t32-writes 1 both=True bases=edi,esi adjacent=True pairs=4 -> 0 (base edi delta -4) skipped=2
    - write at 0x4d0f8a mov [esi+0x0] imm 0x7e8ba0 table none
    - write at 0x4d0f90 mov [esi+0x14] imm 0xa table none
    - write at 0x4d0f97 mov [esi+0x10] imm 0x0 table none
    - write at 0x4d0fa5 mov [edi+0x0] imm 0x7e8b38 table table_32
    - write at 0x4d0fab mov [edi+0x4] imm 0x7e8b1c table table_25
    - write at 0x4d0fb2 mov [edi+0x8] imm 0x7e8b14 table none
    - write at 0x4d0fb9 mov [edi+0xc] imm 0x7e8b0c table none
  - off 0xd1410 VA 0x4d1410 section .text window 0xd13f0..0xd1430 insns 14 imm-writes 7 t25-writes 1 t32-writes 1 both=True bases=edi,esi adjacent=True pairs=4 -> 0 (base esi delta -4) skipped=2
    - write at 0x4d13f6 mov [edi+0x0] imm 0x7e8ba0 table none
    - write at 0x4d13fc mov [edi+0x14] imm 0xa table none
    - write at 0x4d140a mov [esi+0x74] imm 0x1 table none
    - write at 0x4d140e mov [esi+0x0] imm 0x7e8b38 table table_32
    - write at 0x4d1414 mov [esi+0x4] imm 0x7e8b1c table table_25
    - write at 0x4d141b mov [esi+0x8] imm 0x7e8b14 table none
    - write at 0x4d1422 mov [esi+0xc] imm 0x7e8b0c table none
  - off 0xd1665 VA 0x4d1665 section .text window 0xd1645..0xd1685 insns 21 imm-writes 4 t25-writes 1 t32-writes 1 both=True bases=edi adjacent=True pairs=4 -> 0 (base edi delta -4) skipped=1
    - write at 0x4d1663 mov [edi+0x0] imm 0x7e8b38 table table_32
    - write at 0x4d1669 mov [edi+0x4] imm 0x7e8b1c table table_25
    - write at 0x4d1670 mov [edi+0x8] imm 0x7e8b14 table none
    - write at 0x4d1677 mov [edi+0xc] imm 0x7e8b0c table none
  - off 0xd255e VA 0x4d255e section .text window 0xd253e..0xd257e insns 12 imm-writes 6 t25-writes 1 t32-writes 1 both=True bases=edi,esi adjacent=True pairs=4 -> 0 (base edi delta -4) skipped=3
    - write at 0x4d254c mov [esi+0x0] imm 0x7e8ba0 table none
    - write at 0x4d2552 mov [esi+0x14] imm 0xa table none
    - write at 0x4d255c mov [edi+0x0] imm 0x7e8b38 table table_32
    - write at 0x4d2562 mov [edi+0x4] imm 0x7e8b1c table table_25
    - write at 0x4d2569 mov [edi+0x8] imm 0x7e8b14 table none
    - write at 0x4d2570 mov [edi+0xc] imm 0x7e8b0c table none

## Slot-copy helpers

- entry 0x4104c0 section .text insns 9 first_ret 0x4104e0 stopped_at_ret True
  read slots [4, 8943232, 8943236, 8943240] from bases ['esp']; write slots [0, 4, 8] to bases ['ecx']
  inferred copies: none
  jumps/calls: ['ret 4']
  table-constant immediates: none; static cross-table copy observed: False
    - 0x4104c0 mov eax, dword ptr [esp + 4]
    - 0x4104c4 mov edx, dword ptr [0x887680]
    - 0x4104ca mov ecx, eax
    - 0x4104cc mov dword ptr [ecx], edx
    - 0x4104ce mov edx, dword ptr [0x887684]
    - 0x4104d4 mov dword ptr [ecx + 4], edx
    - 0x4104d7 mov edx, dword ptr [0x887688]
    - 0x4104dd mov dword ptr [ecx + 8], edx
    - 0x4104e0 ret 4
- entry 0x4104f0 section .text insns 18 first_ret 0x41051a stopped_at_ret True
  read slots [0, 4, 8, 20, 72] from bases ['eax', 'ecx', 'esp']; write slots [0, 4, 8] to bases ['edx']
  inferred copies: none
  jumps/calls: ['call dword ptr [eax + 0x48]', 'ret 8']
  table-constant immediates: none; static cross-table copy observed: False
    - 0x4104f0 mov eax, dword ptr [ecx]
    - 0x4104f2 sub esp, 0xc
    - 0x4104f5 lea edx, [esp]
    - 0x4104f9 push esi
    - 0x4104fa push edx
    - 0x4104fb call dword ptr [eax + 0x48]
    - 0x4104fe mov ecx, eax
    - 0x410500 mov eax, dword ptr [esp + 0x14]
    - 0x410504 mov edx, eax
    - 0x410506 mov esi, dword ptr [ecx]
    - 0x410508 mov dword ptr [edx], esi
    - 0x41050a mov esi, dword ptr [ecx + 4]
    - 0x41050d mov dword ptr [edx + 4], esi
    - 0x410510 pop esi
    - 0x410511 mov ecx, dword ptr [ecx + 8]
    - 0x410514 mov dword ptr [edx + 8], ecx
    - 0x410517 add esp, 0xc
    - 0x41051a ret 8
- entry 0x410540 section .text insns 18 first_ret 0x41056a stopped_at_ret True
  read slots [0, 4, 8, 20, 72] from bases ['eax', 'ecx', 'esp']; write slots [0, 4, 8] to bases ['edx']
  inferred copies: none
  jumps/calls: ['call dword ptr [eax + 0x48]', 'ret 4']
  table-constant immediates: none; static cross-table copy observed: False
    - 0x410540 mov eax, dword ptr [ecx]
    - 0x410542 sub esp, 0xc
    - 0x410545 lea edx, [esp]
    - 0x410549 push esi
    - 0x41054a push edx
    - 0x41054b call dword ptr [eax + 0x48]
    - 0x41054e mov ecx, eax
    - 0x410550 mov eax, dword ptr [esp + 0x14]
    - 0x410554 mov edx, eax
    - 0x410556 mov esi, dword ptr [ecx]
    - 0x410558 mov dword ptr [edx], esi
    - 0x41055a mov esi, dword ptr [ecx + 4]
    - 0x41055d mov dword ptr [edx + 4], esi
    - 0x410560 pop esi
    - 0x410561 mov ecx, dword ptr [ecx + 8]
    - 0x410564 mov dword ptr [edx + 8], ecx
    - 0x410567 add esp, 0xc
    - 0x41056a ret 4

## Controls and self-tests

- positive writer specified site 0x4d255e (instruction at 0x4d255c) expect 0x7e8b38: PASS; decode start 0x4d253e; matching writers 1
  - 0x4d255c mov [edi+0x0] imm 0x7e8b38
- positive writer specified site 0x4d2565 (instruction at 0x4d2562) expect 0x7e8b1c: PASS; decode start 0x4d253e; matching writers 1
  - 0x4d2562 mov [edi+0x4] imm 0x7e8b1c
- negative controls: 16 windows checked; shift+1 matches 0; shift+2 matches 0; deadbeef at installer offsets 0; whole-file deadbeef count 0
- self-tests: 20/20 passed

## Verdict

- installer windows measured: 16
- windows writing both constants: 16
- windows with same-base adjacent dword writes: 16
- window split: table25-only 0, table32-only 0, neither 0
- slot-copy helpers: 3; static cross-table copies observed: False
- table VA ranges overlap: True (18 slots), so shared pointer values and shared slot addresses are partially structural, not necessarily shared objects.
- undecidable statically: whether the two adjacent slot writes target the same heap object instance
- undecidable statically: whether either slot is actually consumed as a 25-entry or 32-entry vtable at runtime
- undecidable statically: whether a helper register base holds the same object as an installer register base

Artifacts: forensic.py, evidence.json, summary.md in _r489/cardA.
