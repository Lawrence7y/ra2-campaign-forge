# R282-C · 跨家族只读复核（deepseek），逐条复算主会话 R282 的 8 条主张

角色：audit（只读复核）。禁止修改任何文件，禁止派发子代理，禁止运行 gamemd.exe。50 轮配额。
一次取证纪律：把每条主张的复算压进尽量少的命令，禁止一条命令只查一个地址。

## 环境
- 镜像：/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe（只读）
- 共享读取器：/home/t628/projects/ra2-campaign-forge/_r279/common.py
  提供 B（bytes）、SECS、TIVFT=0x7f9594、sec_of(va)->(段名, 文件偏移)、dw(va)、raw_span(段名)。
  sec_of 返回 (None,None) 表示该 VA 无文件后备，必须当 None 处理。
- 段表：.text VA 0x401000 vsize 0x3df38d raw 0x1000；.rdata VA 0x7e1000 raw 0x3e1000；.data VA 0x812000 raw 0x412000
- 库：python3 + capstone（capstone.x86 的 X86_OP_MEM 必须显式 from ... import，import * 不含）

## 结构布局（主会话已实测，复核时直接用同一套定义，不要另立一套）
- COL：4 字节对齐、+0 == 0、+4 mdisp、+0xc pTypeDescriptor、+0x10 pCHD
- TypeDescriptor：+0 == 0x7f9594、+8 名字（.?AV...@@）
- CHD：+8 numBaseClasses（数组长度）、+0xc pBCDArray（长度个单位 DWORD 指针）
- BCD：0x14 字节，+0 pTD、+4 numContainedBases、+8 mdisp、+0xc pdisp、+0x10 vdisp
- vtable VA 的判定：某 4 字节槽内 dword 值 V 本身是合法 COL VA，且紧邻下一个 dword 落在 .text，则该槽地址+4 即 vtable VA

## 待复核的 8 条主张（逐条给 CONFIRMED / REFUTED / 数字修正）
A1 全镜像 COL 共 1216 个；可解出 vtable 的 1214 个（2 个 COL 无对应 vtable）；
   非空 CHD 共 954 个；其中 BCD 条目数 >= 2 的有 698 个。
A2 数组长度律：对 954 个 CHD，BCD 数组长度 == BCD[0].numContainedBases + 1，成立 954/954，违例 0。
   反控：把 +1 去掉（比较 长度 == ncb）必须只有 0 个成立。
A3 vptr 装载位移律（本次新提）：对 .text 里所有 mov dword ptr [reg+disp], <vtable VA>（C7 /0 且 mod!=3）共 5731 处，
   按以下四类完全分割、互斥、合计 5731、无第五类：
   (i) disp == 该 vtable 的 COL.mdisp：3888
   (ii) disp != 0 且该 vtable 的 mdisp == 0（把主视图装到子对象基址）：1456
   (iii) 基址形如 [disp32] 绝对地址（无对象基址）：341
   (iv) disp == 0 且该 vtable 的 mdisp != 0（把次视图装到主基址）：46
A4 位移 0x5518 在 .text 中恰好 8 条指令使用（6 条 mov 存储 + 2 条 lea）：
   0x40d29b / 0x5bda68 / 0x5be0b4 存 0x7e195c（MouseClass mdisp=21784）；
   0x5be9cd 存 0x7edfac（TabClass）；0x6922cb 存 0x7f108c（ScrollClass）；
   0x5be9bd 存 0x7e1fbc（INoticeSink 独立视图）；
   0x6cfe30 lea edi,[esi+0x5518] 与 0x6d0239 lea eax,[esi+0x5518]。
   正控：位移 0x6a5 应命中 6 条；负控：位移 0x5f5f5f 应 0 条。
A5 构造器 0x410170 的字节中同时装 4 个视图：mov [eax],0x7e1f50 / [eax+4],0x7e1f34 /
   [eax+8],0x7e1fbc / [eax+0xc],0x7e1fb4；且 0x7e1f50 的 COL 名 AbstractClass mdisp=0，
   0x7e1f34 mdisp=4、0x7e1fbc 为 INoticeSink 独立视图（其 COL 0x7fafc0 mdisp=0）、0x7e1fb4 为 INoticeSource。
   AbstractClass 的 CHD(0x7fb108) 里 mdisp 与接口名的对应为：
   0 -> IUnknown、4 -> IRTTITypeInfo、8 -> INoticeSink、12 -> INoticeSource。
A6 桩出现次数：0x410580 在 .rdata 出现 75 次、在 .text 出现 0 次；0x410590 在 .rdata 78 次、.text 0 次；
   0x4105a0 全镜像只出现 1 次，位置 0x7e1f70（作为 0x7e1f50 那张 vtable 的第 19 号槽）。
A7 BCD 槽 1 无统一语义：698 个有槽 1 的 CHD 里，槽 1 的 TypeDescriptor 共 299 个不同值，
   出现最多的单一值是 IClassFactory（0x823ed8）78 次；即槽 1 不是「槽 0 的基类」的固定位置。
A8 函数 0x6d1770（MouseClass 家族 mdisp=21784 视图槽 0）：参数 1 与 0x11c7 比较、不等再与 0x11c8 比较；
   默认路径 mov al,1; ret 8（返回真），0x410580 桩返回 al=0（返回假）。

## 要求
- 每条给出数字与 CONFIRMED/REFUTED/修正值；只报实测，不采信主会话结论。
- A3 的分类必须给出四类计数与合计，并明确说明是否有落不进四类的样本（给出样本地址）。
- A4 必须说明正控与负控的命中数。
- 可以用单条命令跑一个脚本算完全部 8 条；脚本写到 /home/t628/projects/ra2-campaign-forge/_r282/audit.py（唯一的写入许可）。
- 报告写到 /home/t628/projects/ra2-campaign-forge/_r282/audit.txt，禁止写反引号字符。
- 严禁对整段 .text 开 detail=True 一次性 disasm；用字节模式定位后局部解码，或 disasm_lite 分块流式。
