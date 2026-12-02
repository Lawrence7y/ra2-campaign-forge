# 卡 R280-A-CMDPARSE（执行类 / exec）

## 唯一任务
在 t628 本机静态分析 gamemd.exe（路径 ra2bench/gamemd.exe），把函数 0x52f620 定性为「命令行/启动参数解析器」，并逐字面量列出它对全局标志的写入效果。

## 硬约束
- 禁止对整段 .text 开 md.detail=True 一次性 disasm（会 OOM）。优先复用已有的指令缓存表 _r281_lead/insn.tsv（TSV 四列：十六进制地址 / 十六进制字节 / 助记符 / 操作数，无表头，行数 1392706）。
- 如果必须反汇编，只用 capstone 的 md.disasm_lite() 或按 <=64KB 分块，仅对命中地址单独开 detail=True。
- 所有命令必须带 timeout。
- 产物写入 _r280r/ 目录：脚本 _r280r/a_cmdparse.py，输出 _r280r/a_cmdparse.txt。脚本必须带正控与反控自测，并 print PASS/FAIL 汇总。

## 必须交付的实测项
A1. 用「向后回溯」判定函数真实起始：从 0x52f620 向前走，遇到 call 目标或 jmp 目标即为函数起点，遇到 ret/jmp 后的 nop 填充之后的指令也是起点。报告 0x52f620 的真实起始地址。反控：对 0x52f60b 做同样回溯，报告其结果（预期它不是函数起点）。
A2. 全 .text 直接 call 0x52f620 的站点列表（预期 1 处 0x6bc08c）。正控：同法统计 0x52f3f0 的直接调用点数（预期 9 处）。反控：统计一个不存在的地址 0x52f600 的调用点（预期 0 处）。
A3. 函数体内每一次 push 立即数且该立即数落在 [0x810000,0x880000) 的，用 pefile 从文件读出该 VA 处的 C 字符串（注意 .rdata 段的 raw 映射），列出「push 地址 / 字符串 VA / 字符串内容」表。
A4. 对上表每个字符串，追踪其后的分支效果：紧随的 call 0x7ca4b0（或相邻比较调用）之后 test eax,eax / je，若相等则执行了哪些写全局的指令（形如 mov byte ptr [0xa8d6xx], imm 或 mov dword ptr [0xa8d5f8], reg）。给出「字符串 → 写入地址 → 写入值/位」三元组。
A5. 重点定位：bit2（值 4）的置位点。已知 0x52f9eb a1f8d5a800 mov eax,[0xa8d5f8] / 0x52f9f0 0c04 or al,4 / 0x52f9f2 a3f8d5a800 mov [0xa8d5f8],eax。请给出该分支所属的字符串是哪一个（即 0x52f9d9 push 的 0x826520 读出来是什么），以及该分支的完整判定链（0x52f9a3..0x52f9f7 全部指令逐条）。
A6. 报告函数体 [0x52f620,0x52fb40] 内所有访问 0xa8d5f8 / 0xa8d60c / 0xa8d60d / 0xa8ed6b / 0xa8e960 / 0xa8eb88 的指令（地址+助记符+操作数）。
A7. 报告调用点 0x6bc08c 所在函数的真实起始地址（同 A1 方法），以及该起始地址的全 .text 直接调用点数量。预期结果可能为 0，若为 0 请如实报告，并额外检查该起始地址是否作为一个 dword 常量出现在文件任意位置（用文件原始字节搜 4 字节小端模式），给出命中偏移列表。

## 输出格式要求
文本文件里按 A1..A7 分节，每节先给数字结论再给明细行。最后打印一行汇总：PASS=n FAIL=m。

## 禁止事项
- 不得修改 lead/ 下任何台账、看板、LEAD_LOCK、R14_COMMON、GOAL 文件。
- 不得运行 gamemd.exe，不得做任何动态取证。
- 不得追查 harness / re-tool / server.py / re_guardian.py 源码。
