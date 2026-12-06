# S474-R474-B card B summary (measured)

## Identity
- length=4825360 match=True
- sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 match=True

## VirtualProtect slot
- idx=0 hint=707 OFT=0x793150 FT=0x3e10d0
- name_table_raw=c3025669727475616c50726f7465637400
- IAT slot VA=0x7e10d0 bare_anchor=ff15d0107e00

## Counts
- VP hits=0 VAs=(none)
- VA(ff1594127e00) hits=2 VF(ff1590127e00) hits=1
- VP co-located within 0x80 of VA/VF=0 (not applicable)
- E8 total=64072 sites near VP/VA/VF=0/0/0

## Gate present state
- check_disc.py rc=0 FAIL_lines=1 unpinned_lines=1 C7C11_NOTE_lines=7
- C7 literal lines=25 C11 literal lines=25 R137 FAIL-desc lines=20

## Verdict
- H3: VirtualProtect bare anchor ff15+IAT(0x7E10D0) has ZERO hits; no direct ff15 call site in image; static bytes insufficient to bind call sites
- full evidence: _r474/cardB_evidence.txt

## Round record
- card self-reported budget: 80 rounds
- executor actual: 10 tool rounds (incl. 3 OOM diagnosis + 1 minimal probe + 1 partial full run + 1 completion); re-tool authoritative count may differ
- OVERTIME: NO
- background processes started by this card: NONE
- orphan processes at close: NONE
