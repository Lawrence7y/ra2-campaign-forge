## §1779（2026-12-06 · R444）
- 写回值定义链 H1：0x7CFB03 a3908bb700 写 [0xB78B90],eax、0x7CFB08 8935888bb700 写 [0xB78B88],esi；eax 在 0x7CFB00 mov eax,[ebp+8] 重载，esi 为 shr 0xf 标量索引，调用方 0x7C93F9 call 后到 push 前无改写。判“对象基址+索引”H1，运行期值/身份不可判。
- 读取侧关键纠偏：0x7D0308 实测 8b4010 = mov eax,[eax+0x10]，非 R443 的 eax+0xc；0x7D0302 8b0d888bb700 覆写 0x7D02D9 add ecx 结果，故 0x7D030B 83a488c400000000 的 ecx 不是该 add 结果。二级解引用不逃逸但索引受控链未闭合，判 H3 静态不可判，不升格函数指针。
- 0xB78B8C 字面 4 处（0x7CF7AD/0x7CFAF8/0x7CFB63/0x7CFC0A）独立槽 H2；虚构反控 0xB78B8E 0 命中。
- 任务2468/2469 均 HY4-free 请80/实25与16轮、无 OVERTIME；主会话规则 D 复算 16/16 PASS；未改 EXE/FACT_INDEX、未启动 gamemd.exe、未做整段 detail。
