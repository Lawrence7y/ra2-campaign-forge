# 卡 R223-E1 · 执行员（hy4）：CRT terminate/exit 链独立实测（t628 本机只读）

你是 t628 本机静态逆向执行员。禁止运行 gamemd.exe，禁止修改仓库文件，禁止派发子代理。
只允许：读二进制字节、反汇编、算算术、写你自己的目录产物。

## 环境
- 二进制：/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- 可复用库：/home/t628/projects/ra2-campaign-forge/_r220_r17/lib_r220.py
  提供：bytes_at(va,n) dword(va) u16(va) u8(va) cstr(va,n) _insn(va) cfg(entry) stats(entry)
        find_e8_calls_all_text(target) refs_dword(val)；模块级 SECS / PATH / SHA / TLO / THI
  cfg/stats 是有界 CFG（leader = 入口 并 jcc 目标 并 jcc/jmp 顺序后继），cap 30000。
- 你的输出目录：/home/t628/projects/ra2-campaign-forge/_r223_r17/e1/（自己 mkdir -p）

## 内存红线（硬性）
- 严禁对整段 .text（4MB）开 detail=True 一次性 disasm；只许逐地址 _insn 或有界 cfg。
- 所有命令 timeout 300。一次命令输出全部证据，不要逐条单点试探（你只有 40 轮）。

## 任务 A：terminate/exit 链六个函数定体
对下列地址各输出 stats（insns / bytes / ret 数 / rets 列表）与**逐条指令**（地址 + 原始字节 hex + 助记符 + 操作数）：
1. 0x7cd917
2. 0x7cd93c
3. 0x7cd960
4. 0x7cd989（若 cfg 覆盖不全，用 cfg 结果全列出）
5. 0x7d5ef8
6. 0x7d5f31
7. 0x7cbded 与 0x7cbe1c（0x7cbded 是 push 0 / push 1 / push [esp+0xc] / call 0x7cbe1c 的 3 参包装）
并对每条指令里出现的 dword ptr [0x7e1xxx] 槽，用 pefile 的 DIRECTORY_ENTRY_IMPORT 反查 IAT 名字（imp.address -> imp.name）。

## 任务 B：0x87cba8 表
结构 stride 8、上界 0x87cc38。逐项输出：序号、表地址、第一个 dword（错误码/类型码）、第二个 dword（字符串指针）、该指针处的 cstr。
共应为 18 项（(0x87cc38-0x87cba8)/8）。

## 任务 C：静态数据与死臂观察
1. 0x87c2a0 处静态 dword 值、其 E8 前向调用者（find_e8_calls_all_text 探该值）、refs_dword(0x87c2a0) 站点数。
2. 0xb78230 与 0x87c2a4 各自的静态 dword 值与 refs_dword 站点列表；逐站点打印反汇编，标注是读还是写。
3. 0x7d5f31 体内 0x7d6050 处 call 0x7dae9f：给 0x7dae9f 的 stats 与前 40 条指令，以及它用到的 IAT 名（0x7e1220 / 0x7e1250）。

## 判据要求
把你自己的结论写成 20 条以内的断言清单（每条：断言 + PASS/FAIL + 实测值 + 证据地址），脚本与 stdout 全部落盘到 e1/。
不要复述任何我没给你的数字：所有数字你必须自己实测。凡是与你预期不符的，如实写出来，不许改数。

## 交付
- _r223_r17/e1/run.py 与 _r223_r17/e1/stdout.txt
- _r223_r17/e1/report.txt：任务 A/B/C 结论 + 断言清单（PASS/FAIL 计数）+ 任何异常
