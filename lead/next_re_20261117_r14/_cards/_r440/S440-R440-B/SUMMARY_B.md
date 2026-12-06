# R440 Card B verdict

file: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
identity: PASS
controls: 4 total, 4 PASS

## Static findings
- 0x007CF7BD (F_BD): entry16=a1948bb7008d0c80a1988bb7008d0c88 first_ret=0x007CF7E7 body_bytes=43 instructions=14 class=H1_SUPPORTED_NO_MEMORY_WRITES rmw=0 mem_reads=6 mem_writes=0 direct_E8=0 indirect_FF=0
- 0x007CF7E8 (F_E8): entry16=558bec83ec148b550c8b4d0853568b41 first_ret=NONE body_bytes=384 instructions=138 class=H2_SUPPORTED_STATE_UPDATING rmw=94 mem_reads=52 mem_writes=28 direct_E8=0 indirect_FF=0
- caller 0x007C93E8: direct E8 targets 0x007CD9F5,0x007CF7BD,0x007CF7E8,0x007CDA56,0x007CDA56,0x007C9442,0x007C946E,0x007D06E8,0x007CD9F5,0x007CFB13,0x007CDA56,0x007CB3F9,0x007C94EB,0x007CB44B; 0x7CF7BD=PASS 0x7CF7E8=PASS

## Read-modify-write candidates (first 12; full list in result.txt)
- F_E8 0x007CF814 bytes=897dfc8d8c014401 pattern=[ebp+-*1+0x-4] kind=cross_instruction_pattern_RW_with_0x007CF8BC
- F_E8 0x007CF814 bytes=897dfc8d8c014401 pattern=[ebp+-*1+0x-4] kind=cross_instruction_pattern_RW_with_0x007CF8CB
- F_E8 0x007CF814 bytes=897dfc8d8c014401 pattern=[ebp+-*1+0x-4] kind=cross_instruction_pattern_RW_with_0x007CF8CE
- F_E8 0x007CF814 bytes=897dfc8d8c014401 pattern=[ebp+-*1+0x-4] kind=cross_instruction_pattern_RW_with_0x007CF8E7
- F_E8 0x007CF82A bytes=894df8757fc1f904 pattern=[ebp+-*1+0x-8] kind=cross_instruction_pattern_RW_with_0x007CF8A5
- F_E8 0x007CF82A bytes=894df8757fc1f904 pattern=[ebp+-*1+0x-8] kind=cross_instruction_pattern_RW_with_0x007CF8FD
- F_E8 0x007CF82A bytes=894df8757fc1f904 pattern=[ebp+-*1+0x-8] kind=cross_instruction_pattern_RW_with_0x007CF950
- F_E8 0x007CF82A bytes=894df8757fc1f904 pattern=[ebp+-*1+0x-8] kind=cross_instruction_pattern_RW_with_0x007CF95C
- F_E8 0x007CF836 bytes=894d0c3bcf760389 pattern=[ebp+-*1+0xC] kind=cross_instruction_pattern_RW_with_0x007CF7EE
- F_E8 0x007CF836 bytes=894d0c3bcf760389 pattern=[ebp+-*1+0xC] kind=cross_instruction_pattern_RW_with_0x007CF84A
- F_E8 0x007CF836 bytes=894d0c3bcf760389 pattern=[ebp+-*1+0xC] kind=cross_instruction_pattern_RW_with_0x007CF878
- F_E8 0x007CF836 bytes=894d0c3bcf760389 pattern=[ebp+-*1+0xC] kind=cross_instruction_pattern_RW_with_0x007CF908
- total candidates: 94

## Verdict
H2 over H1: at least one bounded body has a same-pattern read-modify-write on a memory operand.
No runtime values, object identities, symbols or class names are inferred.
