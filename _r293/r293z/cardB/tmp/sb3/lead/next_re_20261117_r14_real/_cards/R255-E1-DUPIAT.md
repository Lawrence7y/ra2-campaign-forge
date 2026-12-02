# R255-E1 · 独立复算：.rdata 内 IAT 是否被整块复制

## 目标
用一条命令完成全部取证，独立回答：gamemd.exe 的 .rdata 中，PE 导入目录声明的 IAT 块是否在另一地址存在逐字节副本？该副本是否被任何代码引用？并复核 R254 的「702 个未覆盖 .text 指针全部归因」账目。

## 环境
- 工作目录 /home/t628/projects/ra2-campaign-forge
- 目标文件 ra2bench/gamemd.exe，已有脚本 _r255_r17/m1_dupiat.py 与 _r255_r17/p2_iat.py 可参考但**必须自己重写一遍**，不要直接复述它们的输出当作结论。
- 可用 python3 + pefile + struct。禁止对整段 .text 开 capstone detail=True；本卡不需要反汇编，纯字节/结构比对。

## 必须实测并逐项报数（一项一行，数字必须来自你自己的脚本输出）
1. .rdata 的 VA、VirtualSize、PointerToRawData、SizeOfRawData。
2. PE OptionalHeader DataDirectory[12]（IAT）的 RVA 与 Size；换算 VA 区间。写明该 Size 与「所有导入项 FirstThunk 槽的最大最小跨度」是否相等，差多少 dword。
3. 导入描述符所在节名与 VA（16 个 DLL 逐个给 Descriptor VA + 所在节）。
4. 从 IAT 起点取 Size 字节作为探针，在 .rdata 原始字节中搜全部出现位置（允许部分匹配，报告每个位置的偏移与匹配长度）。是不是恰好 2 处？第二处 VA 是多少？
5. 对第二处做前向/后向逐字节比较，给出「完全相同的连续字节区间」起止 VA 与总长（不是一个整块也要报真实边界）。
6. 引用统计（三者分开报）：
   a. .text 中形如 ff 25 imm32 且 imm32 落在声明 IAT 区间内的站点数、去重槽数；
   b. .text 中形如 ff 15 imm32 且 imm32 落在声明 IAT 区间内的站点数；
   c. 任何节（.text/.data/.rsrc/.detour）中出现 imm32 == 副本区间内任一 4 字节对齐地址的原始字节命中数（逐个对齐地址搜）。
7. 账目复核：枚举 .rdata 全部 4 字节对齐 dword，取值为 .text 区间内地址（.text VA 0x401000，VirtualSize 0x3df38d）且**不落在任何 RTTI 虚表槽位**的 dword 集合 G。虚表清单从 _r253_r17/m/extent.json 的 lawA 键读取（十六进制字符串），每张表的槽数按「从 V 起连续为 .text 指针的 dword 个数」计。
   报：|G| 总数；G 中落在声明 IAT 区间的个数；落在副本区间的个数；其余按连续段列出（起始 VA + 段内个数 + 该段是否为 ASCII 可读）。
8. 判定：副本是「被使用的第二张表」还是「无人引用的死数据」？给出你依据的第 6 项哪个数字。
9. 负控：把副本区间的起始地址人为改成副本+4 后重做第 7 项窗口统计，报告数字变化；再把 .text 区间判据改成 .rdata 区间重做一次，报告 G 变成多少（应显著变化），证明你的判据不是恒真。

## 输出
一条命令跑完，把全部输出贴回；最后给 10 行以内的结论，明确写出哪些数字与 R254 记录一致、哪些不一致。禁止只给结论不给数字。
