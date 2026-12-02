# R263-B-GROUPS — 簇内非链表组（FPU 组与 0xabf00c 组）的宿主函数与身份

## 待回答的问题

[0xabefc0, 0xabf018] 窗口内，除 0xabefd8/0xabefdc/0xabefe0/0xabefe4/0xabefe8/0xabefec/0xabeff0 这 7 个与链表有关的槽以外，还有两组：
- FPU 组：0xabefc0 / 0xabefc4 / 0xabefc8 / 0xabefd0，被 0x5b2bcc / 0x5b2be6 / 0x5b2c8b / 0x5b2ca0 / 0x5b2cd1 / 0x5b2d01 / 0x5b2d20 / 0x5b2d65 附近代码以 fstp QWORD / fdiv / fild DWORD 形态读写。
- 0xabf00c 组：0xabf00c / 0xabf010 / 0xabf018，被 0x5b4129 / 0x5b41bc / 0x5b41c6 / 0x5b42d3 / 0x5b4310 / 0x5b433e / 0x5b47a2 / 0x5b487c / 0x5b4890 附近代码读写。

本卡要回答：这两组各自属于哪个函数/哪段逻辑，是普通全局标量还是某个对象的内嵌成员；以及这两组代码有没有从 0xabefd8 派生指针（即是否同属一个对象）。

## 判别观察

- 若某组只以绝对地址操作数出现，且没有任何指令把该组地址装入通用寄存器当基址（mov reg,imm / lea reg,imm 指向该组），则该组是独立全局标量，不是对象成员。
- 若某组的宿主函数体内存在指向 0xabefd8 的地址常数或从链表遍历函数 0x5b3b10 的调用，则两组同属一个对象。
- FPU 组如果同时出现「整数计数器 + double 累加器 + 除法」，且宿主函数被帧循环调用，则更像性能/统计计时器；若出现文件长度、偏移换算，则更像资源/MIX 相关。用宿主函数体内的其它立即数（尤其 .data/.rdata 地址与虚表常量）作为判据。

## 输入（全部只读）

- /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- i686-w64-mingw32-objdump、python3 + pefile、rg

## 必须做到的步骤

1. 定位并完整反汇编下列宿主函数（先各自向上向下各扫 0x400 字节找出 ret 或 90/cc 填充边界，给出精确 [start,end)）：
   - 含 0x5b2c8b/0x5b2ca0/0x5b2cd1/0x5b2d01/0x5b2d20/0x5b2d65 的函数
   - 含 0x5b2bcc/0x5b2be6 的函数
   - 含 0x5b4129/0x5b41bc/0x5b41c6/0x5b42d3/0x5b4310/0x5b433e 的函数
   - 含 0x5b47a2 的函数、含 0x5b487c/0x5b4890 的函数
2. 每个函数给出：入口 VA、字节长度、指令条数、函数体内出现的全部 .data/.rdata 立即数地址（0x7e1000..0x7e4000 与 0x812000..0x817000 两段）、全部 call 目标。
3. 对每个函数的入口 VA，判断是否在 CRT 启动表内（第一张表 0x812004 起至 0x815da0 前一个 dword；第二张表 0x815dac 起 4 项）。
4. 调用者：在整个 .text 里统计以 e8/e9 相对跳转直接指向这些入口的条数，并给出最多 5 个调用点地址。
5. 同对象检验：在这 6 个函数体内搜索是否出现 0xabefd8 / 0xabefdc / 0xabefe8 / 0xabeff0 / 0xabefec / 0xabefe0 作为立即数，或是否 call 0x5b3b10 / 0x5b3e97 / 0x5b4357 / 0x5b44a1。命中条数与地址列表必须给出（可以是 0）。
6. 身份候选：把每个函数体内的 .rdata 立即数当作虚表候选，用 python3 读 gamemd.exe 的 .rdata 与 .data，检查该地址处的前 4 字节是否落在 .text 内（是则很可能是指向函数的虚表项或函数指针表），并给出该地址往后 8 个 dword 的值。据此判断该函数属于哪一类（容器/文件/计时/字符串/其它），并说明依据。
7. 反控：随机取 3 个 .text 内函数入口，重复步骤 5 的同对象检验，命中应为 0，以证明判据不是恒真。

## 输出（只写 _r263/B_groups/）

- funcs.json：每个函数的 {start, end, ninsn, data_imms, calls, in_startup, n_callers, callers}
- sameobj.json：同对象检验结果（每个函数一行的命中计数与地址）
- REPORT.md：≤70 行，给出「FPU 组 / 0xabf00c 组 是独立全局标量还是对象成员」的结论与判据，以及身份候选与证据强度

## 纪律

- 只读；只写 _r263/B_groups/。
- 禁止对整段 .text 开 capstone detail=True；用 objdump 文本流。后台命令带 timeout。
- 数字必须实测；做不出来的项写「未取得」。
- 预算 80 轮，一次命令输出全部证据。
