# R293-A · 全局模式 0xa8b238 的「谁会把它从 0 改成非 0」：0x67e440 LOADING GAME 读入路径

## 本轮待回答的问题（单一命题）
R292 已确认 0xa8b238（全局 dword，值集 0..5）的全部 30 个 mov 写站点与 181 个 cmp 读站点，但未区分「谁改」与「谁读」。
本卡只回答一件事：0x67e440 这个 LOADING GAME 函数里 0x67e4e8 的写（mov dword ptr [0xa8b238], eax）到底把什么写进去，该值来自存储读入还是恒 0。

## 已实测的起点（勿重扫 .text，全部只读 _r281_lead/insn.tsv）
- 0x67e43b..0x67e43f 是 5 条 nop；真函数体从 0x67e440 开始。
- 关键坑（已实测）：0x67e4a2 call StgOpenStorage 后 0x67e4a6 test eax,eax / 0x67e4a8 jge 0x67e4be。也就是说 0x67e4bd 的 ret 只是失败退出，0x67e4be 是同一函数内的分支落点，不是新函数入口。朴素「遇 ret 即断」的函数边界算法会把它拆成两个函数（R293 主会话已踩过）。你在做边界时必须把 jcc 目标视为同函数内。
- 调用链已实测：0x67e45a lea ecx,[esp+0x124] / 0x67e461 call 0x680ff0（构造函数）→ 0x67e4dc lea ecx,[esp+0x124] / 0x67e4e3 call 0x6812d0（getter，读 [ecx+0x3f0]）→ 0x67e4e8 mov [0xa8b238],eax。
- 0x6812c0（setter，mov [ecx+0x3f0],eax / ret 4）的唯一调用点是 0x67d006，其前一日 0x67cff8 mov edx,[0xa8b238]。
- 字面量证据：0x67e44d push 0x83d620，解析为 \nLOADING GAME [%s]\n；同一 .rdata 相邻处还有 Reading Skirmish Session.Options 与 SUN.EXE（0x83d5bc）。
- IAT：0x7e11c4=KERNEL32!MultiByteToWideChar、0x7e15e4=ole32!StgOpenStorage、0x7e1498=USER32!ShowWindow、0x7e15e8=ole32!CoFileTimeNow。

## 必须交付的证据（一次命令出全量）
1. 用严格边界重算 0x67e440 的结束地址：给出全部 ret 与全部 jcc 目标落在其内的情形，终点必须是最后一条 ret 且其后为 nop 或对齐。写出该函数的指令条数。
2. 打印 0x67e440 到终点全部指令（地址 + 原始字节 + 反汇编），标出每条 push 立即数字面量并解析为字符串。
3. 判定 [esp+0x124] 这个对象（构造函数 0x680ff0、getter 0x6812d0、load 0x681840、属性映射 0x6823d0）在 0x67e440 内是否被写入 +0x3f0：
   - 若 0x6823d0 内存在「计算偏移后写入」的形态（如 mov [ecx+edx], eax / mov [reg+reg*4+disp]），给出地址与字节，并判断属性 id 2 / 3 是否可能映射到 +0x3f0。
   - 若全语料只有 0x6812c4 一处写 +0x3f0（这是主会话的实测结论：全语料 5 处 +0x3f0 写，另 4 处 0x6f2f7f / 0x6f4393 / 0x6ff0f8 / 0x711df8 属别的类），则给出该对象的构造区间里 +0x3f0 是否被零填。
4. 用 objdump 单独反汇编 0x680ff0..0x681051（约 98 字节，允许 i686-w64-mingw32-objdump -D --start-address=0x680ff0 --stop-address=0x681051 -M intel）给出构造函数真语义。注意：insn.tsv 在 0x680ff9 处出现 .byte 0xc7 / .byte 0x80 的失步，紧接的若干条是解码垃圾，必须以 objdump 结果为准，并在报告里逐条列出失步区间。
5. 结论二选一（必须落在其中一个，并给出支持它的地址级证据）：
   - 结论 L1：mode 在 LOADING GAME 路径被存储读出的值覆盖（则该函数是「谁改」的正源）。
   - 结论 L2：mode 在该路径被构造函数的 0 覆盖（则 0x67e4e8 是「清零」而非「恢复」，mode 的初值来源仍在别处）。
6. 反控：断言 0x67e4e8 前后不再有第二个 [0xa8b238] 写；断言 0x83d620 全语料只有 0x67e44d 一处引用；断言 +0x3f0 的读点总数（主会话实测 12 处，其中 call 类 5 处属别类虚调用）。

## 硬约束
- 只读 _r281_lead/insn.tsv 与 ra2bench/gamemd.exe 的少量字节窗口；禁止整段 .text 开 detail=True；禁止全段线性反汇编；objdump 只允许上述一个窗口。
- 每条结论必须带 地址 + 原始字节 + 反汇编文本。
- 报告写 _r293/A_REPORT.md，脚本写 _r293/a_*.py，可复用 _r293/lib293.py（Corpus/Strings，含 callers/fstart/fend/dump/literals）。注意 fstart 会在 0x67e4be 误断，需自行修正。
- 报告与表格禁止出现反引号。
- 轮次预算 80 轮，取得可复算结果即交付。
