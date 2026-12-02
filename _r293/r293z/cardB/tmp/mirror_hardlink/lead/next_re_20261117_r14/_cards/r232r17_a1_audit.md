# R232 审计卡 a1（deepseek 只读复核，禁写文件）

## 环境
- 目录 /home/t628/projects/ra2-campaign-forge，二进制 ra2bench/gamemd.exe（PE32，ImageBase 0x400000，4,825,360 字节）。
- 可只读运行 python3 脚本，可 import _r232_r17/lib.py（bytes_at/dword/u16/u8/cstr/insn_at/cfg/extent/fmt/stream_sites(lo,hi)/EM_STARTS/e8_sites(lo,hi)）。
- 禁止写任何文件；禁止 md.detail=True；禁止对整段 .text 一次性 md.disasm()。
- 已有产物（只读参考）：_r232_r17/m1_rtti.py+m1.out、m2_vtmodel.py+m2.out、m5_recompute.py+m5.out、scan.pkl、e1/out.txt、e2/out.txt。

## 待审结论（逐条判 TRUE / PARTIAL / FALSE，并给出你自己的复算命令与数字）
C1. _r232_r17/m1.out 声称：988 条类记录中 954 条带 vtable_va；对这 954 条，dword(vtable-4) 全部落在 .rdata（954/954），该记录的 +0x0c 恰等于 symbols.json 的 type_descriptor_va（954/954），+0x10 指向的 CHD 的 +0x08 恰等于 bases 个数（954/954），CHD 基类数组 entry0 的 TD 等于自身 TD（954/954），13204 个 vfunc 槽全部落在 .text。请独立复算这五组数字（可只抽样 30 条 + 说明抽样口径，但 954/954 必须至少全量复算其中两项）。
C2. _r232_r17/m2.out 声称：954 个 vtable 互不重叠且表尾 4 字节对齐；表尾下一个 dword 从不是 .text 指针（0/954）；952 个 vtable 被字面 mov dword ptr [mem],imm32 写入对象偏移 0，共 4616 处；15700 处 call dword ptr [reg+off] 的 off 全部 4 字节对齐，其中 15359 处（97.8%）在同函数前 16 条权威指令内存在 mov reg,dword ptr [X] 的取表动作；对 954 条按游程自定界得到的槽数恰等于 symbols.json 的 vfunc_count（954/954）。请独立复算「表尾不是 .text 指针」「游程长度==vfunc_count」「15359/15700 取表动作」三项。
C3. m2.out 声称签名扫描（dword(V) 是 .text 且 dword(V-4) 的 +0xc 指向 .?A 名字）得到 1214 条，覆盖全部 954 条，多出 260 条全部是 MI 次对象（按 TD 分组，每组主对象恰为 symbols.json 的那一条，260 条中 0 条是主对象）。请独立复算 1214 / 954 / 260 三数与「260 条中主对象为 0」。
C4. _r232_r17/m5.out 声称：0x7d75e0 的 extent 恰为 0x7d75e0..0x7d7638（40 条指令 / 88 字节）、两个 ret 在 0x7d7632 与 0x7d7637、参数槽 dst=[esp+4] / fill=[esp+8] / count=[esp+0xc]、count==0 早退、4 字节填充用 f3ab、E8 调用者恰 8 处。请独立复算 extent 起止与指令数、ret 地址集合、8 处调用者地址清单。
C5. m5.out 声称：MultiByteToWideChar 的 IAT 槽是 0x7e11c4（不是 0x7e12xx），WideCharToMultiByte 是 0x7e124c；0x7d9729 体内恰两处 MB2W 调用（0x7d97ee / 0x7d9844），第一处 cchWideChar=0 与 lpWideCharStr=0 均来自同一寄存器 ebx（值为 0），第二处 cchWideChar=[ebp-0x20] 且 lpWideCharStr=esi；两处 CodePage 实参都是 [ebp+0x18]，其值由调用者 0x7d375e 推入的 [0xb78840] 决定。请独立复算 IAT 定名、两处调用地址、两处六参栈序（用栈模拟，不要用固定回看窗口）。
C6. m5.out 声称：指令流中落在 [0xb78840,0xb788c0) 的命中恰 27 条；0xb7884f 与 0xb78861 零命中；0xb78850 的 3 处命中全是 mov edi,imm32（仅取址，0x7d35b1/0x7d35fb/0x7d36bc）；0xb78860 的 4 处命中全是 byte ptr [eax+0xb78860] 的写（0x7d37e1/0x7d37fe/0x7d382b/0x7d384b）；且这 3 条取址指令后 0x40 字节内无 [edi+off] 解引用。请独立复算 27 与 7 条精确值命中的地址清单与操作数形态。
C7. m5.out 声称：0x87ca54 / 0x87ca60 / 0x87ca64 / 0x87ca68 的 imm32 引用数恰为 1 / 11 / 6 / 6，且 0x87ca58 / 0x87ca5c / 0x87ca6c 零引用。请独立复算这四个计数与零引用反控。

## 输出纪律
- 逐条给 [C1..C7] TRUE / PARTIAL / FALSE + 复算数字 + 复算命令的要点（不必贴完整脚本）。
- 至少要有一处「若我算出的数与卡面不同」的具体差异说明，否则请明确写「7 条全部一致」。
- 不得修改任何文件；不得提出元审计类问题（不追查 harness / re-tool / COMPACT_STATE 内部实现）。卡与产出不使用反引号。
