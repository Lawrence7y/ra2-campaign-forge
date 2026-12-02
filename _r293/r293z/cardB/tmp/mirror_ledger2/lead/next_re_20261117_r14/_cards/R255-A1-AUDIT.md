# R255-A1 · 跨家族只读审计：次级虚表 voff 语义 与 IAT 副本

## 背景
上轮 R254 遗留两条待办：(a) voff=21784 的 3 张 1 槽次级虚表语义未探；(b) 0x80f220 起「11 个非 RTTI 函数表」用途未定。本轮主会话得到两条主张，需要独立复核。你只读、不改文件、不做执行类动作。

## 数据源（只读）
- /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- /home/t628/projects/ra2-campaign-forge/_r253_r17/m/extent.json  （键 lawA = 1214 个 vtable VA 的十六进制字符串）
- 虚表槽数判据：从 V 起连续为 .text 指针（.text VA 0x401000，VirtualSize 0x3df38d）的 dword 个数，不设窗口上限。

## 待复核主张（逐条给 CONFIRMED / REFUTED，并给出你自己的实测数字）
- A1：MSVC RTTI ClassHierarchyDescriptor 布局为 CHD+8=nBase、CHD+0xC=pBaseArray，数组元素是**指针**（需再解引用一层才到 BaseClassDescriptor），BCD 布局 = +0 TD / +4 ncb / +8 mdisp / +0xC pdisp / +0x10 vdisp。
- A2：全部 1214 张表中，COL+4 的值都等于其自身 CHD 里某个 BCD 的 mdisp（应得 1214/1214，violations 0）。
- A3：BCD[0].mdisp 全部为 0（1214/1214），pdisp 全部为 -1（1214/1214）。
- A4：voff != 0 的 260 张表里，匹配到的 mdisp 位置**全部严格大于 0**（即从不命中自身 index 0），260/260。
- A5：voff 取值集合恰为 {0,4,8,12,24,36,40,44,1728,21784}，共 10 个不同值；21784 是其中唯一大于 4096 的值，且只被 3 张表使用。
- A6：这 3 张表（0x7e195c MouseClass / 0x7edfac TabClass / 0x7f108c ScrollClass）各自只有 1 个槽，槽值都是 0x6d1770；它们匹配到的基类 TD 都是 .?AVINoticeSink@@，mdisp 都是 21784；三张表与其对应主表（0x7e1964 / 0x7edfb4 / 0x7f1094）共享同一个 CHD。
- A7：代码侧存在 c7 83 18 55 00 00 5c 19 7e 00（0x40d29b，mov dword ptr [ebx+0x5518],0x7e195c）、c7 86 18 55 00 00 ac df 7e 00（0x5be9cd，存 0x7edfac）、c7 86 18 55 00 00 8c 10 7f 00（0x6922cb，存 0x7f108c）三条立即数存点，0x5518 = 21784。
- A8：.rdata 中 PE 导入目录声明的 IAT 块（DataDirectory[12]：RVA 0x3e1000、Size 1544）在 0x80f220 处存在**逐字节完全相同**的 1544 字节副本；该副本在 .text/.data/.rsrc/.detour 中以 imm32 形式被引用的次数为 0。
- A9：R254 记录的「11 个非 RTTI 函数表 330 个指针」中，最大的那张（0x80f2f0 长 162）以及其他若干段，恰好落在上述副本块内，因此它们不是独立数据结构，而是 IAT 副本的一部分。

## 要求
1. 自己写脚本重算 A1-A9，逐条给出你实测的数字，禁止复述本卡数字当结论。
2. 对 A2 和 A4 必须给负控：把 COL+4 换成 +4/-4/随机他表 voff，报命中率变化，证明判据非恒真。
3. 明确指出我哪条数字与你不同，差多少。
4. 只读：不要修改任何仓库文件，不要 dispatch 子代理。
5. 一条命令尽量跑完，禁止逐条命令磨预算。
