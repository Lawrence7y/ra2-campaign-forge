== PE HEADER ==
Magic=0x10B Machine=0x14C Sections=5 ImageBase=0x400000
SEC .text    VA=0x00401000 VS=0x3DF38D RAWPTR=0x1000 RAWSZ=0x3E0000
SEC .rdata   VA=0x007E1000 VS=0x30074 RAWPTR=0x3E1000 RAWSZ=0x31000
SEC .data    VA=0x00812000 VS=0x367BE4 RAWPTR=0x412000 RAWSZ=0x6C000
SEC .rsrc    VA=0x00B7A000 VS=0x18128 RAWPTR=0x47E000 RAWSZ=0x19000
SEC .detour  VA=0x00B93000 VS=0x2718 RAWPTR=0x497000 RAWSZ=0x3000
TEXT VA=0x00401000 bytes=0x3DF38D

== RAW LE32 HITS IN .text ==
VA=0x00B78B94 count=16 addrs=0x7CF6F2,0x7CF73B,0x7CF7A5,0x7CF7BE,0x7CFAB3,0x7CFAE3,0x7CFB1A,0x7CFE1D,0x7CFE5B,0x7CFEBE,0x7D033D,0x7D0356,0x7D0383,0x7D0399,0x7D03C9,0x7D0670
VA=0x00B78B98 count=13 addrs=0x7CF700,0x7CF745,0x7CF795,0x7CF7C6,0x7CFAB9,0x7CFAF4,0x7CFB20,0x7CFE39,0x7CFE56,0x7CFE61,0x7D035C,0x7D03A9,0x7D03C1
VA=0x00B78B9C count=17 addrs=0x7C9424,0x7C94AF,0x7CF6CB,0x7CF6DC,0x7CF72F,0x7CF74D,0x7CF755,0x7CF788,0x7CFAA8,0x7CFE40,0x7CFE71,0x7CFEA5,0x7D034B,0x7D0FF6,0x7D1049,0x7D10B2,0x7D33C5
VA=0x00B78B9D count=0 addrs=
BASELINE_EXPECTED 16/13/17 -> MEASURED 16/13/17 MATCH=True

== TSV ==
rows=1392706 first=0x401000 last=0x7E038C

== DECODED HIT ROWS ==
hit_rows=46
g=0x00B78B94 raw=0x7CF6F2 insn=0x7CF6F0 bytes=391d948bb700 mn=cmp
g=0x00B78B94 raw=0x7CF73B insn=0x7CF739 bytes=3b1d948bb700 mn=cmp
g=0x00B78B94 raw=0x7CF7A5 insn=0x7CF7A3 bytes=8325948bb70000 mn=and
g=0x00B78B94 raw=0x7CF7BE insn=0x7CF7BD bytes=a1948bb700 mn=mov
g=0x00B78B94 raw=0x7CFAB3 insn=0x7CFAB2 bytes=a1948bb700 mn=mov
g=0x00B78B94 raw=0x7CFAE3 insn=0x7CFAE1 bytes=ff0d948bb700 mn=dec
g=0x00B78B94 raw=0x7CFB1A insn=0x7CFB19 bytes=a1948bb700 mn=mov
g=0x00B78B94 raw=0x7CFE1D insn=0x7CFE1C bytes=a1948bb700 mn=mov
g=0x00B78B94 raw=0x7CFE5B insn=0x7CFE5A bytes=a1948bb700 mn=mov
g=0x00B78B94 raw=0x7CFEBE insn=0x7CFEBC bytes=ff05948bb700 mn=inc
g=0x00B78B94 raw=0x7D033D insn=0x7D033B bytes=833d948bb70001 mn=cmp
g=0x00B78B94 raw=0x7D0356 insn=0x7D0355 bytes=a1948bb700 mn=mov
g=0x00B78B94 raw=0x7D0383 insn=0x7D0381 bytes=ff0d948bb700 mn=dec
g=0x00B78B94 raw=0x7D0399 insn=0x7D0398 bytes=a1948bb700 mn=mov
g=0x00B78B94 raw=0x7D03C9 insn=0x7D03C7 bytes=393d948bb700 mn=cmp
g=0x00B78B94 raw=0x7D0670 insn=0x7D066E bytes=3b05948bb700 mn=cmp
g=0x00B78B98 raw=0x7CF700 insn=0x7CF6FF bytes=a1988bb700 mn=mov
g=0x00B78B98 raw=0x7CF745 insn=0x7CF743 bytes=ff35988bb700 mn=push
g=0x00B78B98 raw=0x7CF795 insn=0x7CF794 bytes=a3988bb700 mn=mov
g=0x00B78B98 raw=0x7CF7C6 insn=0x7CF7C5 bytes=a1988bb700 mn=mov
g=0x00B78B98 raw=0x7CFAB9 insn=0x7CFAB7 bytes=8b15988bb700 mn=mov
g=0x00B78B98 raw=0x7CFAF4 insn=0x7CFAF2 bytes=8b0d988bb700 mn=mov
g=0x00B78B98 raw=0x7CFB20 insn=0x7CFB1E bytes=8b15988bb700 mn=mov
g=0x00B78B98 raw=0x7CFE39 insn=0x7CFE37 bytes=ff35988bb700 mn=push
g=0x00B78B98 raw=0x7CFE56 insn=0x7CFE55 bytes=a3988bb700 mn=mov
g=0x00B78B98 raw=0x7CFE61 insn=0x7CFE5F bytes=8b0d988bb700 mn=mov
g=0x00B78B98 raw=0x7D035C insn=0x7D035A bytes=8b15988bb700 mn=mov
g=0x00B78B98 raw=0x7D03A9 insn=0x7D03A7 bytes=ff35988bb700 mn=push
g=0x00B78B98 raw=0x7D03C1 insn=0x7D03BF bytes=8b1d988bb700 mn=mov
g=0x00B78B9C raw=0x7C9424 insn=0x7C9422 bytes=ff359c8bb700 mn=push
g=0x00B78B9C raw=0x7C94AF insn=0x7C94AD bytes=ff359c8bb700 mn=push
g=0x00B78B9C raw=0x7CF6CB insn=0x7CF6CA bytes=a39c8bb700 mn=mov
g=0x00B78B9C raw=0x7CF6DC insn=0x7CF6DA bytes=ff359c8bb700 mn=push
g=0x00B78B9C raw=0x7CF72F insn=0x7CF72D bytes=ff359c8bb700 mn=push
g=0x00B78B9C raw=0x7CF74D insn=0x7CF74B bytes=ff359c8bb700 mn=push
g=0x00B78B9C raw=0x7CF755 insn=0x7CF753 bytes=ff359c8bb700 mn=push
g=0x00B78B9C raw=0x7CF788 insn=0x7CF786 bytes=ff359c8bb700 mn=push
g=0x00B78B9C raw=0x7CFAA8 insn=0x7CFAA6 bytes=ff359c8bb700 mn=push
g=0x00B78B9C raw=0x7CFE40 insn=0x7CFE3E bytes=ff359c8bb700 mn=push
g=0x00B78B9C raw=0x7CFE71 insn=0x7CFE6F bytes=ff359c8bb700 mn=push
g=0x00B78B9C raw=0x7CFEA5 insn=0x7CFEA3 bytes=ff359c8bb700 mn=push
g=0x00B78B9C raw=0x7D034B insn=0x7D0349 bytes=ff359c8bb700 mn=push
g=0x00B78B9C raw=0x7D0FF6 insn=0x7D0FF4 bytes=ff359c8bb700 mn=push
g=0x00B78B9C raw=0x7D1049 insn=0x7D1047 bytes=ff359c8bb700 mn=push
g=0x00B78B9C raw=0x7D10B2 insn=0x7D10B0 bytes=ff359c8bb700 mn=push
g=0x00B78B9C raw=0x7D33C5 insn=0x7D33C3 bytes=ff359c8bb700 mn=push

== BODY BOUNDARIES ==
distinct_bodies=15
body=(0x7C9416,0x7C942F]
body=(0x7C946D,0x7C94BB]
body=(0x7CF6B0,0x7CF6E8]
body=(0x7CF6EC,0x7CF761]
body=(0x7CF77E,0x7CF79B]
body=(0x7CF79B,0x7CF7BC]
body=(0x7CF7BC,0x7CF7E7]
body=(0x7CF7E7,0x7CFB12]
body=(0x7CFB12,0x7CFE1B]
body=(0x7CFE1B,0x7CFECC]
body=(0x7D02BD,0x7D038E]
body=(0x7D038E,0x7D0680]
body=(0x7D0F44,0x7D107C]
body=(0x7D107C,0x7D10C1]
body=(0x7D3373,0x7D33FC]

== E8/E9 IN-EDGES ==
total_E8_E9=71538
body=(0x7C9416,0x7C942F] in_edges=0
body=(0x7C946D,0x7C94BB] in_edges=1
  src=0x7C944D bytes=e81c000000 dec=call target=0x7C946E src_body=(0x7C9441,0x7C946D]
body=(0x7CF6B0,0x7CF6E8] in_edges=1
  src=0x7CD868 bytes=e8441e0000 dec=call target=0x7CF6B1 src_body=(0x7CD80E,0x7CD90B]
body=(0x7CF6EC,0x7CF761] in_edges=0
body=(0x7CF77E,0x7CF79B] in_edges=1
  src=0x7CF6D1 bytes=e8a9000000 dec=call target=0x7CF77F src_body=(0x7CF6B0,0x7CF6E8]
body=(0x7CF79B,0x7CF7BC] in_edges=0
body=(0x7CF7BC,0x7CF7E7] in_edges=3
  src=0x7C93F9 bytes=e8bf630000 dec=call target=0x7CF7BD src_body=(0x7C937F,0x7C9416]
  src=0x7D0F88 bytes=e830e8ffff dec=call target=0x7CF7BD src_body=(0x7D0F44,0x7D107C]
  src=0x7D108A bytes=e82ee7ffff dec=call target=0x7CF7BD src_body=(0x7D107C,0x7D10C1]
body=(0x7CF7E7,0x7CFB12] in_edges=3
  src=0x7C9406 bytes=e8dd630000 dec=call target=0x7CF7E8 src_body=(0x7C937F,0x7C9416]
  src=0x7D0FD8 bytes=e80be8ffff dec=call target=0x7CF7E8 src_body=(0x7D0F44,0x7D107C]
  src=0x7D101C bytes=e8c7e7ffff dec=call target=0x7CF7E8 src_body=(0x7D0F44,0x7D107C]
body=(0x7CFB12,0x7CFE1B] in_edges=4
  src=0x7C9484 bytes=e88a660000 dec=call target=0x7CFB13 src_body=(0x7C946D,0x7C94BB]
  src=0x7CFC03 bytes=e90f020000 dec=jmp target=0x7CFE17 src_body=(0x7CFB12,0x7CFE1B]
  src=0x7D0FB6 bytes=e858ebffff dec=call target=0x7CFB13 src_body=(0x7D0F44,0x7D107C]
  src=0x7D33AB bytes=e863c7ffff dec=call target=0x7CFB13 src_body=(0x7D3373,0x7D33FC]
body=(0x7CFE1B,0x7CFECC] in_edges=1
  src=0x7CFBDF bytes=e838020000 dec=call target=0x7CFE1C src_body=(0x7CFB12,0x7CFE1B]
body=(0x7D02BD,0x7D038E] in_edges=0
body=(0x7D038E,0x7D0680] in_edges=1
  src=0x7D03BA bytes=e9bd020000 dec=jmp target=0x7D067C src_body=(0x7D038E,0x7D0680]
body=(0x7D0F44,0x7D107C] in_edges=6
  src=0x7C9745 bytes=e8fb770000 dec=call target=0x7D0F45 src_body=(0x7C96F7,0x7C9789]
  src=0x7D0F5B bytes=e918010000 dec=jmp target=0x7D1078 src_body=(0x7D0F44,0x7D107C]
  src=0x7D0F70 bytes=e903010000 dec=jmp target=0x7D1078 src_body=(0x7D0F44,0x7D107C]
  src=0x7D1071 bytes=e9f8feffff dec=jmp target=0x7D0F6E src_body=(0x7D0F44,0x7D107C]
  src=0x7DAABA bytes=e88664ffff dec=call target=0x7D0F45 src_body=(0x7DAA38,0x7DAB9E]
  src=0x7DAAE2 bytes=e85e64ffff dec=call target=0x7D0F45 src_body=(0x7DAA38,0x7DAB9E]
body=(0x7D107C,0x7D10C1] in_edges=2
  src=0x7C9718 bytes=e860790000 dec=call target=0x7D107D src_body=(0x7C96F7,0x7C9789]
  src=0x7C9736 bytes=e842790000 dec=call target=0x7D107D src_body=(0x7C96F7,0x7C9789]
body=(0x7D3373,0x7D33FC] in_edges=6
  src=0x7CB35F bytes=e810800000 dec=call target=0x7D3374 src_body=(0x7CB33C,0x7CB3E4]
  src=0x7CB378 bytes=e8f77f0000 dec=call target=0x7D3374 src_body=(0x7CB33C,0x7CB3E4]
  src=0x7D13A0 bytes=e8cf1f0000 dec=call target=0x7D3374 src_body=(0x7D1385,0x7D13D5]
  src=0x7D142B bytes=e8441f0000 dec=call target=0x7D3374 src_body=(0x7D140A,0x7D1471]
  src=0x7D60C6 bytes=e8a9d2ffff dec=call target=0x7D3374 src_body=(0x7D60B4,0x7D60D7]
  src=0x7D683E bytes=e831cbffff dec=call target=0x7D3374 src_body=(0x7D6818,0x7D684F]

== LIFECYCLE ROLE CLASSIFICATION (byte evidence only) ==
body=(0x7C9416,0x7C942F] globals={'0x00B78B9C': 1} role=READ_OR_PASS reads=1 writes=0 mods=0 calls=2
body=(0x7C946D,0x7C94BB] globals={'0x00B78B9C': 1} role=READ_OR_PASS reads=1 writes=0 mods=0 calls=4
body=(0x7CF6B0,0x7CF6E8] globals={'0x00B78B9C': 2} role=READ_OR_PASS reads=2 writes=0 mods=0 calls=3
body=(0x7CF6EC,0x7CF761] globals={'0x00B78B94': 2, '0x00B78B98': 2, '0x00B78B9C': 3} role=READ_OR_PASS reads=7 writes=0 mods=0 calls=1
body=(0x7CF77E,0x7CF79B] globals={'0x00B78B9C': 1, '0x00B78B98': 1} role=READ_OR_PASS reads=2 writes=0 mods=0 calls=1
body=(0x7CF79B,0x7CF7BC] globals={'0x00B78B94': 1} role=WRITE_OR_MODIFY reads=0 writes=0 mods=1 calls=0
body=(0x7CF7BC,0x7CF7E7] globals={'0x00B78B94': 1, '0x00B78B98': 1} role=READ_OR_PASS reads=2 writes=0 mods=0 calls=0
body=(0x7CF7E7,0x7CFB12] globals={'0x00B78B9C': 1, '0x00B78B94': 2, '0x00B78B98': 2} role=WRITE_OR_MODIFY reads=4 writes=0 mods=1 calls=2
body=(0x7CFB12,0x7CFE1B] globals={'0x00B78B94': 1, '0x00B78B98': 1} role=READ_OR_PASS reads=2 writes=0 mods=0 calls=3
body=(0x7CFE1B,0x7CFECC] globals={'0x00B78B94': 3, '0x00B78B98': 3, '0x00B78B9C': 3} role=WRITE_OR_MODIFY reads=8 writes=0 mods=1 calls=4
body=(0x7D02BD,0x7D038E] globals={'0x00B78B94': 3, '0x00B78B9C': 1, '0x00B78B98': 1} role=WRITE_OR_MODIFY reads=4 writes=0 mods=1 calls=3
body=(0x7D038E,0x7D0680] globals={'0x00B78B94': 3, '0x00B78B98': 2} role=READ_OR_PASS reads=5 writes=0 mods=0 calls=4
body=(0x7D0F44,0x7D107C] globals={'0x00B78B9C': 2} role=READ_OR_PASS reads=2 writes=0 mods=0 calls=18
body=(0x7D107C,0x7D10C1] globals={'0x00B78B9C': 1} role=READ_OR_PASS reads=1 writes=0 mods=0 calls=5
body=(0x7D3373,0x7D33FC] globals={'0x00B78B9C': 1} role=READ_OR_PASS reads=1 writes=0 mods=0 calls=6

== POSITIVE CONTROL ==
known_E8 at 0x7CFBDF bytes=e838020000 dec=call computed_dest=0x7CFE1C expected=0x7CFE1C match=True
known_body_entry 0x7CFE1C in_bodies=True

== NEGATIVE CONTROL ==
nonmatching_disp=0x00B78B9D raw_text_hits=0
raw_LE32_zero_hit_address=0x00B78B9D count=0

== VERDICT ==
counts=16/13/17 bodies=15
distinct_caller_sets=12
VERDICT=H2

== EVIDENCE SHA256 ==
