## R444 · 2026-12-06 · 0x7CF7E8 写回值 H1 与 0x7D0308 二级解引用纠偏 H3
- 2468 Card A（HY4-free 请80/实25轮4.68min）：0x7CFB03 a3908bb700 写 [0xB78B90],eax、0x7CFB08 8935888bb700 写 [0xB78B88],esi；0x7CFB00 mov eax,[ebp+8] 重载，esi=shr0xf 索引；写回值与调用方 0x7C93F9 call 0x7CF7BD 返回值非同一值，判基址+索引 H1，运行期身份 H3。
- 2469 Card B（HY4-free 请80/实16轮3.88min）：0x7D0308 8b4010 = [[0xB78B90]+0x10] 非 eax+0xc；0x7D0302 8b0d888bb700 覆写 0x7D02D9 add ecx 结果，纠正 R443 同一 ecx 链；二级解引用不逃逸但索引受控未闭合判 H3；0xB78B8C 字面 4 处独立槽，反控 0xB78B8E 零命中。
- 主会话 _r444/verify_cards.py 16/16 PASS；看板 254 行未达归档线；四件套 wx 备份+sha/CR 断言；C16 floor 待重钉；未改 EXE/FACT_INDEX、未启动 gamemd.exe、无孤儿。
