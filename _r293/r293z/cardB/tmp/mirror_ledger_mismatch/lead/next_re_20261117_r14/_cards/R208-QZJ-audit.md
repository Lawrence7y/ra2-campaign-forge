# R208-QZJ 审计卡（deepseek，只读，不执行写操作）

## 环境
- 工作目录 /home/t628/projects/ra2-campaign-forge
- 公共 PE 映射：_r185/pe185.py（P.RAW / P.r2o / P.dw / P.where / P.cstr / P.B['.text']['lo'|'hi_file']）
- 反汇编用 capstone，全段扫描只用 md.disasm_lite()，禁止整段 detail=True。
- 目标是逐条判定下面 A1..A12 的真假（TRUE/FALSE），FALSE 必须给出反证地址+字节。
  每条只判「字面是否成立」，不要猜主会话意图。

A1. 0x763610 体内调用 0x7e14b0，而 0x7e14b0 是 USER32.dll!wsprintfA（解析导入表可得）。
A2. 0x763610 用的两个格式串：0x847f44 = "%c"、0x847f3c = "%c%c"。
A3. 0x763610 分三段：ecx==-1 时写 byte[0xb72654]=0 返回该缓冲；ecx<0x1a 时 wsprintfA(buf,"%c",ecx+0x41)；
    否则先 idiv 0x1a 取余 +0x41，再用 0x4ec4ec4f 魔乘取商 +0x40，wsprintfA(buf,"%c%c",商,余)。
A4. 0x763690 是 A3 的逆函数，返回值 = 26*(C0-0x41+1)+(C1-0x41)；字面常数 0x27 出现在
    lea eax,[eax+edx*2-0x27] 这一条里。
A5. 0x407860 体恰 109 条，区间 [0x407860,0x4079bb)，有 3 个 ret 8（0x407872 / 0x40798e / 0x4079b8）。
A6. 0x407860 的 0x1b58 是**下限**：实参 0xbb8(=3000) 会被抬到 0x1b58，实参 0x4e20(=20000) 原样保留。
A7. 0x407860 只有 3 个 call 站点：0x5bc8cd、0x7522fb、0x752ae6（全 .text 内扫 call 目标即可复核）。
A8. 0x408080 体 [0x408080,0x40809e)，先 call 0x7c91d0（长度 0x50、目标 esi+0xa4），
    再于 0x408095 以 6 字节立即数写 byte[esi+0xf3]=0；体内对 byte[esi+0xf2] 零站点。
A9. call 0x408080 在全 .text 恰 3 处：0x72073e / 0x752311 / 0x752afc。
A10. 三处调用前的 edx 字符串分别为 0x844750="Music Stream"、0x84667c="EVA Stream"、0x846688="Taunt Stream"
     （均在 .data 段）。
A11. IAT 共 372 槽；0x7e1494=USER32.dll!SetTimer、0x7e14a4=USER32.dll!SendMessageA、
     0x7e11d4=KERNEL32.dll!QueryPerformanceCounter、0x7e1530=WINMM.dll!timeGetTime。
A12. 0x407b40 体 3 条把 edx 写进 [[ecx+0x14]+0x94]；0x407b50 体 3 条把 edx 写进 [[ecx+0x14]+0x9c]。

## 三问（各给一句结论 + 证据地址）
Q1. 0x4e20 与 0xbb8 这两个立即数在被 push 给 0x407860 之前，是否都属于「__cdecl 实参」而非 0x407860 内部常量？
Q2. 0x752ad0 体内是否存在对 0xb1d4cc 的写站点（若只写 0xb1d4d8 则答「无」）？
Q3. 0x408080 内对 byte[esi+0xf3] 的那条写指令，操作码字节是否恰为 c6 86 f3 00 00 00 00（7 字节）？

## 交付
只读，不改任何文件。输出一行一条 A1..A12 的 TRUE/FALSE，再给 Q1..Q3 三行结论。
