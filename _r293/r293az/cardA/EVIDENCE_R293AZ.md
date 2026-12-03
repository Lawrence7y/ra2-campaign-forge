# R293AZ Card A evidence

=== R293AZ Card A :: baseline and hashes ===
gamemd.exe sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
insn.tsv sha256=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
cardA.py sha256=96b8fd5de209d69205a92ed868e1456b3ffbddac3f4bc6611158772b2315b32d
PE ImageBase=0x400000 .text VA=0x401000 off=0x1000 raw=0x3e0000 vsize=0x3df38d .rdata VA=0x7e1000 off=0x3e1000
SECTIONS .text VA=0x401000 off=0x1000 raw=0x3e0000 | .rdata VA=0x7e1000 off=0x3e1000 raw=0x31000 | .data VA=0x812000 off=0x412000 raw=0x6c000 | .rsrc VA=0xb7a000 off=0x47e000 raw=0x19000 | .detour VA=0xb93000 off=0x497000 raw=0x3000
SELF_CHECK baseline_gamemd_sha PASS
SELF_CHECK baseline_insn_sha PASS
SELF_CHECK PE_layout PASS

=== A1 :: 55 consecutive .text pointers from table 0x7e1964 ===
slot=00 slotVA=0x007e1964 target=0x004f4240 inside_text=yes
slot=01 slotVA=0x007e1968 target=0x0040d230 inside_text=yes
slot=02 slotVA=0x007e196c target=0x0040d240 inside_text=yes
slot=03 slotVA=0x007e1970 target=0x005656d0 inside_text=yes
slot=04 slotVA=0x007e1974 target=0x0040d290 inside_text=yes
slot=05 slotVA=0x007e1978 target=0x005bdf30 inside_text=yes
slot=06 slotVA=0x007e197c target=0x004f42b0 inside_text=yes
slot=07 slotVA=0x007e1980 target=0x005bdf50 inside_text=yes
slot=08 slotVA=0x007e1984 target=0x0040d270 inside_text=yes
slot=09 slotVA=0x007e1988 target=0x004f4320 inside_text=yes
slot=10 slotVA=0x007e198c target=0x005bddc0 inside_text=yes
slot=11 slotVA=0x007e1990 target=0x004f43f0 inside_text=yes
slot=12 slotVA=0x007e1994 target=0x004f4410 inside_text=yes
slot=13 slotVA=0x007e1998 target=0x004f4450 inside_text=yes
slot=14 slotVA=0x007e199c target=0x004f42f0 inside_text=yes
slot=15 slotVA=0x007e19a0 target=0x004f4480 inside_text=yes
slot=16 slotVA=0x007e19a4 target=0x006d0a20 inside_text=yes
slot=17 slotVA=0x007e19a8 target=0x004f45b0 inside_text=yes
slot=18 slotVA=0x007e19ac target=0x005bda80 inside_text=yes
slot=19 slotVA=0x007e19b0 target=0x005bdc80 inside_text=yes
slot=20 slotVA=0x007e19b4 target=0x005bdaa0 inside_text=yes
slot=21 slotVA=0x007e19b8 target=0x005bdab0 inside_text=yes
slot=22 slotVA=0x007e19bc target=0x00565aa0 inside_text=yes
slot=23 slotVA=0x007e19c0 target=0x00565b00 inside_text=yes
slot=24 slotVA=0x007e19c4 target=0x00565bc0 inside_text=yes
slot=25 slotVA=0x007e19c8 target=0x00577920 inside_text=yes
slot=26 slotVA=0x007e19cc target=0x00693060 inside_text=yes
slot=27 slotVA=0x007e19d0 target=0x0056bbe0 inside_text=yes
slot=28 slotVA=0x007e19d4 target=0x00653f50 inside_text=yes
slot=29 slotVA=0x007e19d8 target=0x00654490 inside_text=yes
slot=30 slotVA=0x007e19dc target=0x005bdf70 inside_text=yes
slot=31 slotVA=0x007e19e0 target=0x005be6d0 inside_text=yes
slot=32 slotVA=0x007e19e4 target=0x004ace70 inside_text=yes
slot=33 slotVA=0x007e19e8 target=0x006d1800 inside_text=yes
slot=34 slotVA=0x007e19ec target=0x006abd30 inside_text=yes
slot=35 slotVA=0x007e19f0 target=0x006938c0 inside_text=yes
slot=36 slotVA=0x007e19f4 target=0x00653810 inside_text=yes
slot=37 slotVA=0x007e19f8 target=0x00653830 inside_text=yes
slot=38 slotVA=0x007e19fc target=0x004a9dd0 inside_text=yes
slot=39 slotVA=0x007e1a00 target=0x004aa050 inside_text=yes
slot=40 slotVA=0x007e1a04 target=0x0040d280 inside_text=yes
slot=41 slotVA=0x007e1a08 target=0x004a9840 inside_text=yes
slot=42 slotVA=0x007e1a0c target=0x004a8960 inside_text=yes
slot=43 slotVA=0x007e1a10 target=0x0040d250 inside_text=yes
slot=44 slotVA=0x007e1a14 target=0x00693880 inside_text=yes
slot=45 slotVA=0x007e1a18 target=0x004ac310 inside_text=yes
slot=46 slotVA=0x007e1a1c target=0x004aae90 inside_text=yes
slot=47 slotVA=0x007e1a20 target=0x004ac380 inside_text=yes
slot=48 slotVA=0x007e1a24 target=0x004ab9b0 inside_text=yes
slot=49 slotVA=0x007e1a28 target=0x00693840 inside_text=yes
slot=50 slotVA=0x007e1a2c target=0x006d0270 inside_text=yes
slot=51 slotVA=0x007e1a30 target=0x00653760 inside_text=yes
slot=52 slotVA=0x007e1a34 target=0x00653f70 inside_text=yes
slot=53 slotVA=0x007e1a38 target=0x006d02b0 inside_text=yes
slot=54 slotVA=0x007e1a3c target=0x006d04f0 inside_text=yes
stop_slot_VA=0x007e1a40 dword=0x007faba0 (must be outside .text)
A1_count=55 all_inside_text=True stop_outside=yes
SELF_CHECK A1_55_text_pointers PASS

=== A2/A6 :: exhaustive raw scan for literal 0x7e1964 and misaligned 0x7e1965 ===
raw_occurrences_of_64_19_e1_00=4 valid_C7_store_sites=4
insn.tsv lines=1392706 push_ebp_markers=7995 ret_markers=31082 direct_e8_targets=6728
A2 siteVA=0x0040d1b2 role=IMM_VALUE bytes=c705e8f7870064197e00 capstone_ops=dword ptr [0x87f7e8], 0x7e1964 dest=ABSOLUTE_GLOBAL modrm=0x05 member=base=none index=none scale=1 disp=0x87f7e8 push_ebp=0x40ce51 prev_ret=0x40d1a5 tsv_bytes=c705e8f7870064197e00 tsv_mnem=mov tsv_ops=dword ptr [0x87f7e8], 0x7e1964
A2 siteVA=0x0040d295 role=IMM_VALUE bytes=c70364197e00 capstone_ops=dword ptr [ebx], 0x7e1964 dest=THIS_ZERO_DISP_FIELD modrm=0x03 member=base=ebx index=none scale=1 disp=0x0 push_ebp=0x40ce51 prev_ret=0x40d286 tsv_bytes=c70364197e00 tsv_mnem=mov tsv_ops=dword ptr [ebx], 0x7e1964
A2 siteVA=0x005bda4a role=IMM_VALUE bytes=c70664197e00 capstone_ops=dword ptr [esi], 0x7e1964 dest=THIS_ZERO_DISP_FIELD modrm=0x06 member=base=esi index=none scale=1 disp=0x0 push_ebp=0x5bd5c6 prev_ret=0x5bda34 tsv_bytes=c70664197e00 tsv_mnem=mov tsv_ops=dword ptr [esi], 0x7e1964
A2 siteVA=0x005be0ad role=IMM_VALUE bytes=c7450064197e00 capstone_ops=dword ptr [ebp], 0x7e1964 dest=STACK_RELATIVE modrm=0x45 member=base=ebp index=none scale=1 disp=0x0 push_ebp=0x5be08e prev_ret=0x5bdf67 tsv_bytes=c7450064197e00 tsv_mnem=mov tsv_ops=dword ptr [ebp], 0x7e1964
A2 constructor_style_value_writes=2
A6_pos_control known_write_0x5be0ad FOUND [(6021293, 'IMM_VALUE')]
SELF_CHECK A6_positive_control PASS
A6_neg_control raw_occurrences_of_65_19_e1_00=0 valid_C7_store_sites=0
SELF_CHECK A6_negative_control PASS

=== A3 :: indirect calls via [reg+0x48/0x58/0x60/0x70] ===
A3_total_matching_calls=1342 groups=21
GROUP offset=0x48 reg=eax count=305
  callVA=0x004104fb bytes=ff5048 operands=dword ptr [eax + 0x48]
  callVA=0x0041054b bytes=ff5048 operands=dword ptr [eax + 0x48]
  callVA=0x0041523f bytes=ff5048 operands=dword ptr [eax + 0x48]
  callVA=0x00415c93 bytes=ff5048 operands=dword ptr [eax + 0x48]
  callVA=0x004167ec bytes=ff5048 operands=dword ptr [eax + 0x48]
  callVA=0x004174d0 bytes=ff5048 operands=dword ptr [eax + 0x48]
  callVA=0x00417d89 bytes=ff5048 operands=dword ptr [eax + 0x48]
  callVA=0x00418208 bytes=ff5048 operands=dword ptr [eax + 0x48]
  callVA=0x004184ad bytes=ff5048 operands=dword ptr [eax + 0x48]
  callVA=0x0041870b bytes=ff5048 operands=dword ptr [eax + 0x48]
  callVA=0x0041885b bytes=ff5048 operands=dword ptr [eax + 0x48]
  callVA=0x0041896a bytes=ff5048 operands=dword ptr [eax + 0x48]
  callVA=0x00418a79 bytes=ff5048 operands=dword ptr [eax + 0x48]
  callVA=0x00418ec1 bytes=ff5048 operands=dword ptr [eax + 0x48]
  callVA=0x00419813 bytes=ff5048 operands=dword ptr [eax + 0x48]
  callVA=0x00419877 bytes=ff5048 operands=dword ptr [eax + 0x48]
  callVA=0x004199f6 bytes=ff5048 operands=dword ptr [eax + 0x48]
  callVA=0x0041a1e1 bytes=ff5048 operands=dword ptr [eax + 0x48]
  callVA=0x0041bd4f bytes=ff5048 operands=dword ptr [eax + 0x48]
  callVA=0x0041bddb bytes=ff5048 operands=dword ptr [eax + 0x48]
GROUP offset=0x48 reg=ebp count=1
  callVA=0x007101bf bytes=ff5548 operands=dword ptr [ebp + 0x48]
GROUP offset=0x48 reg=ebx count=2
  callVA=0x00458d57 bytes=ff5348 operands=dword ptr [ebx + 0x48]
  callVA=0x004df794 bytes=ff5348 operands=dword ptr [ebx + 0x48]
GROUP offset=0x48 reg=ecx count=34
  callVA=0x0040971a bytes=ff5148 operands=dword ptr [ecx + 0x48]
  callVA=0x00409740 bytes=ff5148 operands=dword ptr [ecx + 0x48]
  callVA=0x0040a23c bytes=ff5148 operands=dword ptr [ecx + 0x48]
  callVA=0x0040a62c bytes=ff5148 operands=dword ptr [ecx + 0x48]
  callVA=0x0040a660 bytes=ff5148 operands=dword ptr [ecx + 0x48]
  callVA=0x0040a818 bytes=ff5148 operands=dword ptr [ecx + 0x48]
  callVA=0x0040a873 bytes=ff5148 operands=dword ptr [ecx + 0x48]
  callVA=0x0040a94c bytes=ff5148 operands=dword ptr [ecx + 0x48]
  callVA=0x00411d62 bytes=ff5148 operands=dword ptr [ecx + 0x48]
  callVA=0x00411eb8 bytes=ff5148 operands=dword ptr [ecx + 0x48]
  callVA=0x00412575 bytes=ff5148 operands=dword ptr [ecx + 0x48]
  callVA=0x004afe74 bytes=ff5148 operands=dword ptr [ecx + 0x48]
  callVA=0x004c581e bytes=ff5148 operands=dword ptr [ecx + 0x48]
  callVA=0x004cfd70 bytes=ff5148 operands=dword ptr [ecx + 0x48]
  callVA=0x004d55e0 bytes=ff5148 operands=dword ptr [ecx + 0x48]
  callVA=0x004d96b9 bytes=ff5148 operands=dword ptr [ecx + 0x48]
  callVA=0x0051657c bytes=ff5148 operands=dword ptr [ecx + 0x48]
  callVA=0x005168c3 bytes=ff5148 operands=dword ptr [ecx + 0x48]
  callVA=0x00521677 bytes=ff5148 operands=dword ptr [ecx + 0x48]
  callVA=0x0052249c bytes=ff5148 operands=dword ptr [ecx + 0x48]
GROUP offset=0x48 reg=edi count=5
  callVA=0x004ab3a9 bytes=ff5748 operands=dword ptr [edi + 0x48]
  callVA=0x004ab4e1 bytes=ff5748 operands=dword ptr [edi + 0x48]
  callVA=0x004ab774 bytes=ff5748 operands=dword ptr [edi + 0x48]
  callVA=0x0050d1cb bytes=ff5748 operands=dword ptr [edi + 0x48]
  callVA=0x007094af bytes=ff5748 operands=dword ptr [edi + 0x48]
GROUP offset=0x48 reg=edx count=575
  callVA=0x004118ed bytes=ff5248 operands=dword ptr [edx + 0x48]
  callVA=0x004119dd bytes=ff5248 operands=dword ptr [edx + 0x48]
  callVA=0x00411acc bytes=ff5248 operands=dword ptr [edx + 0x48]
  callVA=0x00412267 bytes=ff5248 operands=dword ptr [edx + 0x48]
  callVA=0x00412359 bytes=ff5248 operands=dword ptr [edx + 0x48]
  callVA=0x0041245e bytes=ff5248 operands=dword ptr [edx + 0x48]
  callVA=0x00412b6e bytes=ff5248 operands=dword ptr [edx + 0x48]
  callVA=0x00415e3e bytes=ff5248 operands=dword ptr [edx + 0x48]
  callVA=0x004160d8 bytes=ff5248 operands=dword ptr [edx + 0x48]
  callVA=0x004160e6 bytes=ff5248 operands=dword ptr [edx + 0x48]
  callVA=0x0041650b bytes=ff5248 operands=dword ptr [edx + 0x48]
  callVA=0x00416f54 bytes=ff5248 operands=dword ptr [edx + 0x48]
  callVA=0x00418b75 bytes=ff5248 operands=dword ptr [edx + 0x48]
  callVA=0x004195b9 bytes=ff5248 operands=dword ptr [edx + 0x48]
  callVA=0x00419631 bytes=ff5248 operands=dword ptr [edx + 0x48]
  callVA=0x0041978a bytes=ff5248 operands=dword ptr [edx + 0x48]
  callVA=0x00419f6e bytes=ff5248 operands=dword ptr [edx + 0x48]
  callVA=0x0041a1ef bytes=ff5248 operands=dword ptr [edx + 0x48]
  callVA=0x0041a401 bytes=ff5248 operands=dword ptr [edx + 0x48]
  callVA=0x0041a40f bytes=ff5248 operands=dword ptr [edx + 0x48]
GROUP offset=0x48 reg=esi count=6
  callVA=0x006ffbd2 bytes=ff5648 operands=dword ptr [esi + 0x48]
  callVA=0x007be88c bytes=ff5648 operands=dword ptr [esi + 0x48]
  callVA=0x007be908 bytes=ff5648 operands=dword ptr [esi + 0x48]
  callVA=0x007be9e3 bytes=ff5648 operands=dword ptr [esi + 0x48]
  callVA=0x007bed45 bytes=ff5648 operands=dword ptr [esi + 0x48]
  callVA=0x007c379b bytes=ff5648 operands=dword ptr [esi + 0x48]
GROUP offset=0x48 reg=esp count=1
  callVA=0x005db567 bytes=ff542448 operands=dword ptr [esp + 0x48]
GROUP offset=0x58 reg=eax count=18
  callVA=0x00467d02 bytes=ff5058 operands=dword ptr [eax + 0x58]
  callVA=0x00468ce6 bytes=ff5058 operands=dword ptr [eax + 0x58]
  callVA=0x004b9264 bytes=ff5058 operands=dword ptr [eax + 0x58]
  callVA=0x004c1740 bytes=ff5058 operands=dword ptr [eax + 0x58]
  callVA=0x004c31cd bytes=ff5058 operands=dword ptr [eax + 0x58]
  callVA=0x004c32ea bytes=ff5058 operands=dword ptr [eax + 0x58]
  callVA=0x00565832 bytes=ff5058 operands=dword ptr [eax + 0x58]
  callVA=0x005be12d bytes=ff5058 operands=dword ptr [eax + 0x58]
  callVA=0x0063b571 bytes=ff5058 operands=dword ptr [eax + 0x58]
  callVA=0x0063be81 bytes=ff5058 operands=dword ptr [eax + 0x58]
  callVA=0x00643529 bytes=ff5058 operands=dword ptr [eax + 0x58]
  callVA=0x006fd38a bytes=ff5058 operands=dword ptr [eax + 0x58]
  callVA=0x0070abc8 bytes=ff5058 operands=dword ptr [eax + 0x58]
  callVA=0x007200f7 bytes=ff5058 operands=dword ptr [eax + 0x58]
  callVA=0x0073808c bytes=ff5058 operands=dword ptr [eax + 0x58]
  callVA=0x007b3fb9 bytes=ff5058 operands=dword ptr [eax + 0x58]
  callVA=0x007bd594 bytes=ff5058 operands=dword ptr [eax + 0x58]
  callVA=0x007bd5ad bytes=ff5058 operands=dword ptr [eax + 0x58]
GROUP offset=0x58 reg=ebx count=2
  callVA=0x005e46b5 bytes=ff5358 operands=dword ptr [ebx + 0x58]
  callVA=0x007c2a8c bytes=ff5358 operands=dword ptr [ebx + 0x58]
GROUP offset=0x58 reg=ecx count=11
  callVA=0x0044c394 bytes=ff5158 operands=dword ptr [ecx + 0x58]
  callVA=0x004593e4 bytes=ff5158 operands=dword ptr [ecx + 0x58]
  callVA=0x00459709 bytes=ff5158 operands=dword ptr [ecx + 0x58]
  callVA=0x004a4718 bytes=ff5158 operands=dword ptr [ecx + 0x58]
  callVA=0x004ba67a bytes=ff5158 operands=dword ptr [ecx + 0x58]
  callVA=0x004ba91f bytes=ff5158 operands=dword ptr [ecx + 0x58]
  callVA=0x004bacba bytes=ff5158 operands=dword ptr [ecx + 0x58]
  callVA=0x004c1923 bytes=ff5158 operands=dword ptr [ecx + 0x58]
  callVA=0x004d721e bytes=ff5158 operands=dword ptr [ecx + 0x58]
  callVA=0x0070fc15 bytes=ff5158 operands=dword ptr [ecx + 0x58]
  callVA=0x0074314c bytes=ff5158 operands=dword ptr [ecx + 0x58]
GROUP offset=0x58 reg=edi count=1
  callVA=0x0042e229 bytes=ff5758 operands=dword ptr [edi + 0x58]
GROUP offset=0x58 reg=edx count=41
  callVA=0x0041ad83 bytes=ff5258 operands=dword ptr [edx + 0x58]
  callVA=0x0042e1ac bytes=ff5258 operands=dword ptr [edx + 0x58]
  callVA=0x004304e4 bytes=ff5258 operands=dword ptr [edx + 0x58]
  callVA=0x0044c61b bytes=ff5258 operands=dword ptr [edx + 0x58]
  callVA=0x0044c808 bytes=ff5258 operands=dword ptr [edx + 0x58]
  callVA=0x00466b5d bytes=ff5258 operands=dword ptr [edx + 0x58]
  callVA=0x00468707 bytes=ff5258 operands=dword ptr [edx + 0x58]
  callVA=0x00468f88 bytes=ff5258 operands=dword ptr [edx + 0x58]
  callVA=0x00478feb bytes=ff5258 operands=dword ptr [edx + 0x58]
  callVA=0x00488c0c bytes=ff5258 operands=dword ptr [edx + 0x58]
  callVA=0x004a5df1 bytes=ff5258 operands=dword ptr [edx + 0x58]
  callVA=0x004a5e33 bytes=ff5258 operands=dword ptr [edx + 0x58]
  callVA=0x004a75de bytes=ff5258 operands=dword ptr [edx + 0x58]
  callVA=0x004c3362 bytes=ff5258 operands=dword ptr [edx + 0x58]
  callVA=0x004d8584 bytes=ff5258 operands=dword ptr [edx + 0x58]
  callVA=0x004d859a bytes=ff5258 operands=dword ptr [edx + 0x58]
  callVA=0x005d4a1b bytes=ff5258 operands=dword ptr [edx + 0x58]
  callVA=0x00633c1e bytes=ff5258 operands=dword ptr [edx + 0x58]
  callVA=0x00637ed4 bytes=ff5258 operands=dword ptr [edx + 0x58]
  callVA=0x00638029 bytes=ff5258 operands=dword ptr [edx + 0x58]
GROUP offset=0x58 reg=esi count=6
  callVA=0x007bd1e0 bytes=ff5658 operands=dword ptr [esi + 0x58]
  callVA=0x007bd223 bytes=ff5658 operands=dword ptr [esi + 0x58]
  callVA=0x007bd23e bytes=ff5658 operands=dword ptr [esi + 0x58]
  callVA=0x007bd27a bytes=ff5658 operands=dword ptr [esi + 0x58]
  callVA=0x007bd29a bytes=ff5658 operands=dword ptr [esi + 0x58]
  callVA=0x007bd2ba bytes=ff5658 operands=dword ptr [esi + 0x58]
GROUP offset=0x60 reg=eax count=88
  callVA=0x00410dab bytes=ff5060 operands=dword ptr [eax + 0x60]
  callVA=0x00410e3f bytes=ff5060 operands=dword ptr [eax + 0x60]
  callVA=0x00411354 bytes=ff5060 operands=dword ptr [eax + 0x60]
  callVA=0x004114cd bytes=ff5060 operands=dword ptr [eax + 0x60]
  callVA=0x004255c3 bytes=ff5060 operands=dword ptr [eax + 0x60]
  callVA=0x004331db bytes=ff5060 operands=dword ptr [eax + 0x60]
  callVA=0x00434999 bytes=ff5060 operands=dword ptr [eax + 0x60]
  callVA=0x0043798b bytes=ff5060 operands=dword ptr [eax + 0x60]
  callVA=0x00437d42 bytes=ff5060 operands=dword ptr [eax + 0x60]
  callVA=0x00437ef5 bytes=ff5060 operands=dword ptr [eax + 0x60]
  callVA=0x004ada06 bytes=ff5060 operands=dword ptr [eax + 0x60]
  callVA=0x004badf5 bytes=ff5060 operands=dword ptr [eax + 0x60]
  callVA=0x004bafa4 bytes=ff5060 operands=dword ptr [eax + 0x60]
  callVA=0x004bb069 bytes=ff5060 operands=dword ptr [eax + 0x60]
  callVA=0x004bb273 bytes=ff5060 operands=dword ptr [eax + 0x60]
  callVA=0x004bb6ec bytes=ff5060 operands=dword ptr [eax + 0x60]
  callVA=0x004bcaac bytes=ff5060 operands=dword ptr [eax + 0x60]
  callVA=0x004bdeee bytes=ff5060 operands=dword ptr [eax + 0x60]
  callVA=0x004c0e1d bytes=ff5060 operands=dword ptr [eax + 0x60]
  callVA=0x004ccbc7 bytes=ff5060 operands=dword ptr [eax + 0x60]
GROUP offset=0x60 reg=ecx count=35
  callVA=0x0041ad50 bytes=ff5160 operands=dword ptr [ecx + 0x60]
  callVA=0x0044c1fd bytes=ff5160 operands=dword ptr [ecx + 0x60]
  callVA=0x0044c26a bytes=ff5160 operands=dword ptr [ecx + 0x60]
  callVA=0x0044c350 bytes=ff5160 operands=dword ptr [ecx + 0x60]
  callVA=0x0044c5e7 bytes=ff5160 operands=dword ptr [ecx + 0x60]
  callVA=0x004bada9 bytes=ff5160 operands=dword ptr [ecx + 0x60]
  callVA=0x004badca bytes=ff5160 operands=dword ptr [ecx + 0x60]
  callVA=0x004baf60 bytes=ff5160 operands=dword ptr [ecx + 0x60]
  callVA=0x004baf7d bytes=ff5160 operands=dword ptr [ecx + 0x60]
  callVA=0x004bafea bytes=ff5160 operands=dword ptr [ecx + 0x60]
  callVA=0x004bb025 bytes=ff5160 operands=dword ptr [ecx + 0x60]
  callVA=0x004bb042 bytes=ff5160 operands=dword ptr [ecx + 0x60]
  callVA=0x004bb21f bytes=ff5160 operands=dword ptr [ecx + 0x60]
  callVA=0x004bb240 bytes=ff5160 operands=dword ptr [ecx + 0x60]
  callVA=0x004ce5c6 bytes=ff5160 operands=dword ptr [ecx + 0x60]
  callVA=0x00515f99 bytes=ff5160 operands=dword ptr [ecx + 0x60]
  callVA=0x0055a8fb bytes=ff5160 operands=dword ptr [ecx + 0x60]
  callVA=0x0055a91b bytes=ff5160 operands=dword ptr [ecx + 0x60]
  callVA=0x00742f65 bytes=ff5160 operands=dword ptr [ecx + 0x60]
  callVA=0x00743b89 bytes=ff5160 operands=dword ptr [ecx + 0x60]
GROUP offset=0x60 reg=edx count=111
  callVA=0x004220c8 bytes=ff5260 operands=dword ptr [edx + 0x60]
  callVA=0x00425188 bytes=ff5260 operands=dword ptr [edx + 0x60]
  callVA=0x00426db6 bytes=ff5260 operands=dword ptr [edx + 0x60]
  callVA=0x00432fe6 bytes=ff5260 operands=dword ptr [edx + 0x60]
  callVA=0x0043315f bytes=ff5260 operands=dword ptr [edx + 0x60]
  callVA=0x0043325b bytes=ff5260 operands=dword ptr [edx + 0x60]
  callVA=0x0043354d bytes=ff5260 operands=dword ptr [edx + 0x60]
  callVA=0x00437982 bytes=ff5260 operands=dword ptr [edx + 0x60]
  callVA=0x00437ee9 bytes=ff5260 operands=dword ptr [edx + 0x60]
  callVA=0x004acef8 bytes=ff5260 operands=dword ptr [edx + 0x60]
  callVA=0x004ad9fb bytes=ff5260 operands=dword ptr [edx + 0x60]
  callVA=0x004bb6a0 bytes=ff5260 operands=dword ptr [edx + 0x60]
  callVA=0x004bb6c1 bytes=ff5260 operands=dword ptr [edx + 0x60]
  callVA=0x004bbae8 bytes=ff5260 operands=dword ptr [edx + 0x60]
  callVA=0x004bc28a bytes=ff5260 operands=dword ptr [edx + 0x60]
  callVA=0x004bc4ee bytes=ff5260 operands=dword ptr [edx + 0x60]
  callVA=0x004bc734 bytes=ff5260 operands=dword ptr [edx + 0x60]
  callVA=0x004bcbeb bytes=ff5260 operands=dword ptr [edx + 0x60]
  callVA=0x004bd0b7 bytes=ff5260 operands=dword ptr [edx + 0x60]
  callVA=0x004bd544 bytes=ff5260 operands=dword ptr [edx + 0x60]
GROUP offset=0x70 reg=eax count=45
  callVA=0x00411601 bytes=ff5070 operands=dword ptr [eax + 0x70]
  callVA=0x00417dc8 bytes=ff5070 operands=dword ptr [eax + 0x70]
  callVA=0x00426b40 bytes=ff5070 operands=dword ptr [eax + 0x70]
  callVA=0x004371b5 bytes=ff5070 operands=dword ptr [eax + 0x70]
  callVA=0x0044e160 bytes=ff5070 operands=dword ptr [eax + 0x70]
  callVA=0x0048e74e bytes=ff5070 operands=dword ptr [eax + 0x70]
  callVA=0x004a3c48 bytes=ff5070 operands=dword ptr [eax + 0x70]
  callVA=0x004acf0d bytes=ff5070 operands=dword ptr [eax + 0x70]
  callVA=0x004ad456 bytes=ff5070 operands=dword ptr [eax + 0x70]
  callVA=0x004ad509 bytes=ff5070 operands=dword ptr [eax + 0x70]
  callVA=0x004ad5bc bytes=ff5070 operands=dword ptr [eax + 0x70]
  callVA=0x004ad66f bytes=ff5070 operands=dword ptr [eax + 0x70]
  callVA=0x004ae8ba bytes=ff5070 operands=dword ptr [eax + 0x70]
  callVA=0x004ae921 bytes=ff5070 operands=dword ptr [eax + 0x70]
  callVA=0x004ae976 bytes=ff5070 operands=dword ptr [eax + 0x70]
  callVA=0x004ba9c1 bytes=ff5070 operands=dword ptr [eax + 0x70]
  callVA=0x004bae93 bytes=ff5070 operands=dword ptr [eax + 0x70]
  callVA=0x004bb187 bytes=ff5070 operands=dword ptr [eax + 0x70]
  callVA=0x004bb83f bytes=ff5070 operands=dword ptr [eax + 0x70]
  callVA=0x004bf803 bytes=ff5070 operands=dword ptr [eax + 0x70]
GROUP offset=0x70 reg=ecx count=6
  callVA=0x004ba6d6 bytes=ff5170 operands=dword ptr [ecx + 0x70]
  callVA=0x004ba9a7 bytes=ff5170 operands=dword ptr [ecx + 0x70]
  callVA=0x004c1ae6 bytes=ff5170 operands=dword ptr [ecx + 0x70]
  callVA=0x0062ab24 bytes=ff5170 operands=dword ptr [ecx + 0x70]
  callVA=0x006ccaa2 bytes=ff5170 operands=dword ptr [ecx + 0x70]
  callVA=0x007101b3 bytes=ff5170 operands=dword ptr [ecx + 0x70]
GROUP offset=0x70 reg=edx count=47
  callVA=0x004371fc bytes=ff5270 operands=dword ptr [edx + 0x70]
  callVA=0x004372bc bytes=ff5270 operands=dword ptr [edx + 0x70]
  callVA=0x004375af bytes=ff5270 operands=dword ptr [edx + 0x70]
  callVA=0x0044dfa1 bytes=ff5270 operands=dword ptr [edx + 0x70]
  callVA=0x004591af bytes=ff5270 operands=dword ptr [edx + 0x70]
  callVA=0x0045943b bytes=ff5270 operands=dword ptr [edx + 0x70]
  callVA=0x00459760 bytes=ff5270 operands=dword ptr [edx + 0x70]
  callVA=0x004ad3df bytes=ff5270 operands=dword ptr [edx + 0x70]
  callVA=0x004ad492 bytes=ff5270 operands=dword ptr [edx + 0x70]
  callVA=0x004ad545 bytes=ff5270 operands=dword ptr [edx + 0x70]
  callVA=0x004ad5f8 bytes=ff5270 operands=dword ptr [edx + 0x70]
  callVA=0x004ad6a7 bytes=ff5270 operands=dword ptr [edx + 0x70]
  callVA=0x004ad93d bytes=ff5270 operands=dword ptr [edx + 0x70]
  callVA=0x004bb191 bytes=ff5270 operands=dword ptr [edx + 0x70]
  callVA=0x004bbf19 bytes=ff5270 operands=dword ptr [edx + 0x70]
  callVA=0x004be24f bytes=ff5270 operands=dword ptr [edx + 0x70]
  callVA=0x004bed0b bytes=ff5270 operands=dword ptr [edx + 0x70]
  callVA=0x004bffe7 bytes=ff5270 operands=dword ptr [edx + 0x70]
  callVA=0x004d7da6 bytes=ff5270 operands=dword ptr [edx + 0x70]
  callVA=0x004dcba8 bytes=ff5270 operands=dword ptr [edx + 0x70]
GROUP offset=0x70 reg=esi count=2
  callVA=0x00409b41 bytes=ff5670 operands=dword ptr [esi + 0x70]
  callVA=0x00409b65 bytes=ff5670 operands=dword ptr [esi + 0x70]
SELF_CHECK A3_indirect_calls_present PASS

=== A4 :: targeted capstone re-disassembly around 0x5be130 ===
A4 addr=0x005be130 bytes=8b5500 mnemonic=mov ops=edx, dword ptr [ebp] detail=reg=edx,mem(base=ebp index=none scale=1 disp=0x0)
A4 addr=0x005be133 bytes=8bcd mnemonic=mov ops=ecx, ebp detail=reg=ecx,reg=ebp
A4 addr=0x005be135 bytes=ff5260 mnemonic=call ops=dword ptr [edx + 0x60] detail=mem(base=edx index=none scale=1 disp=0x60)
A4 addr=0x005be138 bytes=8b4500 mnemonic=mov ops=eax, dword ptr [ebp] detail=reg=eax,mem(base=ebp index=none scale=1 disp=0x0)
A4 addr=0x005be13b bytes=33ff mnemonic=xor ops=edi, edi detail=reg=edi,reg=edi
A4 addr=0x005be13d bytes=57 mnemonic=push ops=edi detail=reg=edi
A4 addr=0x005be13e bytes=57 mnemonic=push ops=edi detail=reg=edi
A4 addr=0x005be13f bytes=8d8dec000000 mnemonic=lea ops=ecx, [ebp + 0xec] detail=reg=ecx,mem(base=ebp index=none scale=1 disp=0xec)
A4 addr=0x005be145 bytes=6a01 mnemonic=push ops=1 detail=imm=0x1
A4 addr=0x005be147 bytes=51 mnemonic=push ops=ecx detail=reg=ecx
A4 addr=0x005be148 bytes=8bcd mnemonic=mov ops=ecx, ebp detail=reg=ecx,reg=ebp
A4 addr=0x005be14a bytes=897d70 mnemonic=mov ops=dword ptr [ebp + 0x70], edi detail=mem(base=ebp index=none scale=1 disp=0x70),reg=edi
A4 addr=0x005be14d bytes=897d68 mnemonic=mov ops=dword ptr [ebp + 0x68], edi detail=mem(base=ebp index=none scale=1 disp=0x68),reg=edi
A4 matched sequence at 0x005be130..0x005be138
SELF_CHECK A4_mov_edx_ebp_mov_ecx_ebp_call_edx_60 PASS

=== A5 :: slot targets versus indirect-call offsets and direct E8 targets ===
A5 slot0x48_VA=0x007e19ac target=0x005bda80 expected_0x5bda80_match=yes
A5 slot0x58_VA=0x007e19bc target=0x00565aa0
A5 slot0x60_VA=0x007e19c4 target=0x00565bc0 expected_0x565bc0_match=yes
A5 slot0x70_VA=0x007e19d4 target=0x00653f50
A5 table_target_set_size=55 direct_e8_target_set_size=6728 overlap_count=36
A5 overlap_targets=0x4a8960,0x4a9840,0x4a9dd0,0x4aa050,0x4aae90,0x4ab9b0,0x4ac310,0x4ac380,0x4ace70,0x4f42f0,0x4f4320,0x4f4410,0x4f4450,0x4f4480,0x565b00,0x56bbe0,0x577920,0x5bda80,0x5bdaa0,0x5bdc80,0x5bdf30,0x5bdf50,0x5bdf70,0x5be6d0,0x653760,0x653810,0x653830,0x653f50,0x653f70,0x654490,0x6938c0,0x6abd30,0x6d0270,0x6d02b0,0x6d04f0,0x6d1800
SELF_CHECK A5_slot48_0x5bda80 PASS
SELF_CHECK A5_slot60_0x565bc0 PASS

=== verdict ===
constructor_style_writes=2 indirect_call_groups=21 table_is_text_code_array=True targeted_sequence=True
VERDICT GENUINE_VTABLE_SUPPORTED
NOTE dynamic equality of indirect call targets and slot contents is not statically decidable; only slot contents and direct-call overlap were measured
SELF_CHECK no_backticks_in_evidence PASS
SELF_CHECK all_self_checks PASS
