# S465-R465-A card A reproducible summary

- EXE: `/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe`
- size=4825360 sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 ImageBase=0x400000
- .text VA=[0x401000,0x7E1000) raw=[0x1000,0x3E1000)
- anchors (name:count): 898684c48700 mov [esi+0x87c484],eax:2, 8b8684c48700 mov eax,[esi+0x87c484]:2, 8b348584c48700 mov esi,[eax*4+0x87c484]:1, ff9688c48700 call [esi+0x87c488]:1, a184c48700 mov eax,[0x87c484]:2, a384c48700 mov [0x87c484],eax:1, ff0584c48700 push [0x87c484]:0, ff3584c48700 push [0x87c484]:5
- deadbeef_control=0; wrong_anchor_controls_all_zero=True
- disp32 0x87c484 refs total=15 mnemonic_counts={'and': 1, 'mov': 9, 'push': 5}
- disp32 0x87c488 refs total=1 mnemonic_counts={'call': 1}
- +4 indirect call unique=YES VAs=007CDE2B
- 0x7cdd5a -> 0x7cdb14 calls=
- 0x7cdb14 -> 0x7cdd5a calls=007CDB63,007CDC5C,007CDCF1
- stride12 chain counts: chainA_0x7cddac_8d347f=1, chainA_8d1cbd9882b700=1, chainA_c1e602=28, chainB_0x7cdb6f_8d0476=59, chainB_8b348584c48700=1, chainC_0x7cdd04_83c70c4381ffc0c48700=1, chainD_0x7cdc12_83c30c81fbbcc48700=1
- semantic_verdict=仅结构可定；运行期目标 VA 不可判定；未将数据等价升格为函数指针语义
- rounds: card_claimed=80, tool_rounds=1, retool_authoritative=NOT_RECORDED_HERE, overtime=NO
- background=NO, orphan_at_close=NO

Full evidence: cardA_evidence.txt
