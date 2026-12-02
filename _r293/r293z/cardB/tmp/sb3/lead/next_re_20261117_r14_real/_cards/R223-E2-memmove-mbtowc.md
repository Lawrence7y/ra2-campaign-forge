# 卡 R223-E2 · 执行员（hy4）：0x7d0a20 复制引擎的四张跳转表与 0x7d461e 宽窄同步独立实测

你是 t628 本机静态逆向执行员。禁止运行 gamemd.exe，禁止修改仓库文件，禁止派发子代理。
只允许：读二进制字节、反汇编、算算术、写你自己的目录产物。

## 环境
- 二进制：/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- 可复用库：/home/t628/projects/ra2-campaign-forge/_r220_r17/lib_r220.py
  提供：bytes_at(va,n) dword(va) u16(va) u8(va) cstr(va,n) _insn(va) cfg(entry) stats(entry)
        find_e8_calls_all_text(target) refs_dword(val)；模块级 SECS / PATH / SHA / TLO / THI
- 你的输出目录：/home/t628/projects/ra2-campaign-forge/_r223_r17/e2/（自己 mkdir -p）

## 内存红线（硬性）
- 严禁对整段 .text（4MB）开 detail=True 一次性 disasm；只许逐地址 _insn 或有界 cfg。
- 所有命令 timeout 300。一次命令输出全部证据，不要逐条单点试探（你只有 40 轮）。

## 任务 A：0x7d0a20 的跳转表解析
0x7d0a20 是编译器 memmove 展开函数（有界 CFG 只有 53 条、0 个 ret，因为它靠间接跳转收尾）。
已知体内有 6 条 jmp dword ptr [reg*4 + TABLE] 形态，TABLE 候选：
  0x7d0a80(4 项) / 0x7d0afc(8 项) / 0x7d0b68(4 项) / 0x7d0b78(8 项) / 0x7d0cb0(4 项) / 0x7d0c08(4 项) / 0x7d0d00(4 项)
请：
1. 逐表 dump 全部项（dword 小端），并判定每一项是否落在 [0x7d0a20, 0x7d0d60) 区间内；不在区间内的项如实报出来（说明该表读越界或该项是数据不是地址）。
2. 用「入口 并 各表有效项 并 jcc 目标 并 顺序后继」为 leader 做图遍历，得到该函数完整指令集，输出 insns 总数、span 字节数、全部 ret 地址。
3. 判定语义：四条路径分别是什么（前向按 4 字节对齐 / 前向非对齐 / 反向 / 尾部 1~3 字节余量）？给出判定依据的字节。特别说明：
   - 0x7d0a34 与 0x7d0a3a 两个比较是什么（dst 与 src 关系判定？）
   - 0x7d0bb8 起是不是反向（std / rep movsd / cld）
   - 每个 ret 之前的 eax 是哪个实参（是否恒等于 [ebp+8]，即返回 dst）

## 任务 B：0x7d461e（宽→窄环境同步）的 CP 来源
1. stats 与逐条指令。
2. 两处 call ebx（ebx = [0x7e124c]）的**全部 8 个 push 实参**：逐条按栈序写出来，第一处 0x7d4641、第二处 0x7d4663。
   注意 WideCharToMultiByte(CodePage, dwFlags, lpWideCharStr, cchWideChar, lpMultiByteStr, cbMultiByte, lpDefaultChar, lpUsedDefaultChar) 的 cdecl 从右到左压栈。
   请明确回答：CodePage 实参到底是哪个立即数或哪个内存槽？lpDefaultChar / lpUsedDefaultChar 是否都是 NULL？
3. 逐条目循环里 call 0x7da9cd 之前压了两个什么（0x7d4669 / 0x7d466a）？返回 0 与返回 -1 的分支各在哪里？
4. 判断这个函数有没有释放它 malloc 出来的窄缓冲：给证据（有/没有 free 调用、free 站点地址）。

## 判据要求
写出 20 条以内断言清单（断言 + PASS/FAIL + 实测值 + 证据地址），脚本与 stdout 全部落盘。
所有数字必须你自己实测，不许预估，不许照抄我的描述。与预期不符的如实报出。

## 交付
- _r223_r17/e2/run.py 与 _r223_r17/e2/stdout.txt
- _r223_r17/e2/report.txt：任务 A/B 结论 + 断言清单（PASS/FAIL 计数）+ 异常
