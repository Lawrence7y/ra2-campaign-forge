## ACG · R17 第 444 轮（2026-12-06）· 0x7CF7E8 写回值 H1 与 0x7D0308 二级解引用纠偏 H3
- 2468 S444-R444-A HY4-free 请80/实25轮：0x7CFB03 a3908bb700 写 [0xB78B90],eax、0x7CFB08 8935888bb700 写 [0xB78B88],esi；eax 在 0x7CFB00 mov eax,[ebp+8] 重载，esi 为 shr0xf 索引，判基址+索引 H1，运行期身份 H3 不升格。
- 2469 S444-R444-B HY4-free 请80/实16轮：0x7D0308 8b4010 = [eax+0x10] 非 eax+0xc；0x7D0302 8b0d888bb700 覆写 0x7D02D9 add ecx 结果，纠正 R443 同一 ecx 链；二级解引用不逃逸但索引受控未闭合，判 H3；0xB78B8C 字面 4 处独立槽。
- 主会话 _r444/verify_cards.py 16/16 PASS；四件套 wx 备份+sha/CR 断言；C16 floor 732 待重钉；未改 EXE/FACT_INDEX、未启动 gamemd.exe、无孤儿进程。
