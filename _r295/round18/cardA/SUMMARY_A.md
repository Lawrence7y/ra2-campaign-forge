# R295 round18 card A: all-value all-slot dispatch chains

CHAIN_VERDICT=H1

## Counts
pe_sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
corpus_sha256=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e lines=1392706
symbols_sha256=4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688
strict_tables=23 slot_addresses=161 distinct_slot_values=121 addr_value_overlap=0
slot_offsets=0,4,8,12,16,20,24
table_base_immediate_stores=89 stack=2 indirect=87 absolute=0
register_indirect_calls_disp0_24=6677
fully_qualified_chains=1 distinct_values_with_chain=1
function_windows=ret_or_int3_bounded
checks_passed=15/15 selfcheck_mismatch=0

## Qualified chains
addr=0x5d001c bytes=ff5208 base_reg=edx stack_slot=ebp+0x0 table_base=0x7eeb14 slot_index=2 slot_value=0x5d0ec0 window=0x5cf8d5-0x5d006c

## Predicate and verdict rule
A strict table has an RTTI COL name resolving through symbols.json, seven consecutive dword slot pointers at offsets 0,4,8,12,16,20,24 all within .text, and an address/value set intersection of zero. A qualified chain requires, in one ret/int3-bounded function window, an immediate store of the exact owning table base into a stack slot, a load of that same stack slot into the call base register with no intervening write to that register, and a register-indirect call dword ptr [reg+disp] whose disp equals the entry byte offset. H1 if any chain exists, otherwise H2. No runtime object identity or cross-function dataflow is claimed.

## Controls
positive real store 0x5cbd8d c70638e97e00 value 0x7ee938: PASS
synthetic chain c7042438e97e00 8b0c24 ff11 recovered_chains=1: PASS
negative fake table 0x7eeb00 rtti_ok=False tables=0 stores=0 chains=0: PASS
byte selfcheck cited=6769 mismatch=0: PASS

## Reproduce
python3 /home/t628/projects/ra2-campaign-forge/_r295/round18/cardA/evidence_a.py
script_sha256=b34ae286000a128bd02f1cc56ccb90196867b94f879398362aa4e7c715b47b3e
result_sha256=30c50518d6c8d5048e0c9a1b1c1aa8e676a13cd97ca434823cc8d24fdf459015
