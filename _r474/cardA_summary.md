==============================================================================
R474 Card A reproducible summary (all numbers measured in this run)
==============================================================================
EXE=/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe len=4825360 sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
SLOT_IDENTITY=PASS idx=48 IAT_VA=0x007E1190 API=HeapDestroy
ANCHOR target_count=2 VAs=['0x007CF6E0', '0x007CF759']
CONTROL NEG +1   ff1591117e00 count=0
CONTROL NEG +2   ff1592117e00 count=0
CONTROL NEG 01   ff1590117e01 count=0
CONTROL NEG dead ff15efbeadde count=0
CONTROL POS Ctl  ff157c127e00 count=4
call_sites=2 distinct_function_entries=2 entry_VAs=['0x007CF6B1', '0x007CF6ED']
E8_rel32_calls=6958 chunks=62
VERDICT=H2 REASON=调用点分布在不同函数或写回/参数域不相交
DISCRIMINATOR: both calls take dword[0xB78B9C] handle; neither writes EAX back; call sites in distinct functions 0x7CF6B1 / 0x7CF6ED
STATICALLY_UNDETERMINABLE: runtime HANDLE value / actual heap destruction / reachability / runtime global values
ROUNDS: card self-report budget=80; executor self-report tool-rounds used=26 (script executions=4, includes debug fixes); re-tool authoritative count may differ; OVERTIME=NO
BACKGROUND: no background process started by this card; no orphan processes at close
