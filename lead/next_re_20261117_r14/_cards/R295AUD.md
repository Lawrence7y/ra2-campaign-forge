# 卡 R295AUD · R295 跨家族只读审计 · 0x52c9c4 宿主与 0x5d7ce0 初始化器族数字复算

你是 deepseek 只读审计员。上限 50 轮，必须一次性完成，禁止逐条命令磨预算。只读审计，不执行取证；不写入 _r295/r295lead/ 之外的任何文件，不修改 CR 不变量文件。

工作目录：/home/t628/projects/ra2-campaign-forge

审计对象：
- _r295/r295lead/R295A_REPORT.md、R295A_result.json
- _r295/r295lead/R295B_REPORT.md、R295B_result.json
- 二进制 ra2bench/gamemd.exe、指令 TSV _r281_lead/insn.tsv

请写一条批量复算脚本（落 _r295/r295lead/R295AUD_audit.py，输出 _r295/r295lead/R295AUD.md），用 pefile + TSV 文本独立复算以下断言，逐项给 PASS / REFUTED 与数字：

A 组（宿主身份）：
1. 0x52caf6 TSV 裸字节为 e8e5b10a00、助记符 call、目标 0x5d7ce0；pefile 按 VA→文件偏移读 5 字节与 TSV 一致。
2. 0x52c9c4 的直接 call/jmp 入边数为 0；0x52caf6 的直接入边数为 0；0x5d7ce0 的唯一直接入边来自 0x52caf6。
3. 0x825cf0 C 字符串为 Game Init Completed.\n；0x825d08 为 Init Commands\n；在 0x52c9c4..0x52cb4c 中两 push 地址确实存在且裸字节为 68f05c8200 / 68085d8200。
4. 0x52c9c4 宿主内 0xa8d228 起 0x70 步进循环到 0xa8d5a8（迭代次数可用常量推算），call 0x4068e0 恰好 2 次且紧随两条 push 字符串。
5. 0x52c9c4 宿主最终 ret 地址为 0x52cb4c，裸字节 c3。

B 组（初始化器族）：
6. insn.tsv 中 0x5d7d45/6c/98/c4/f0/0x5d7e1c 六处 mov dword ptr [esp+off], imm 的 imm 依次为 0x7eeebc/0x7eee80/0x7eee8c/0x7eee98/0x7eeea4/0x7eeeb0（以实际 store 顺序为准，逐条列出 VA→imm 与裸字节）。
7. 0x5d7e13 call 0x7b46f0 裸字节 e8d8c81d00；0x5d7e3f call 0x7b46f0 裸字节 e8acc81d00；0x5d7e29 call 0x7b4630 裸字节 e802c81d00；0x5d7e36 call 0x5d7590 裸字节 e855f7ffff。
8. 0x7b4630 入口裸字节 53（push ebx），0x7b46f0 入口裸字节 56（push esi）；两函数体内 call dword ptr 间接调用数与 [ecx]/[edx] 写入数按你自己的口径独立复算并与报告数字比对。
9. 0x5d7ce0 线性区间 0x5d7ce0..0x5d7e49 内 vptr store 数恰为 6，push 字面量字符串数恰为 5，第 6 个 imm 0x7eeebc 无对应 push 标签。
10. 0x5d7ce0 入口 0x5d7ce0 裸字节 83ec1c（sub esp,0x1c），末 ret 0x5d7e49 裸字节 c3；0x5d7cd6 是 ret（字节 c3），不是入口。

防 OOM：全段扫描用 disasm_lite 或 <=64KB 分块，禁止整段 detail=True md.disasm()。脚本带 timeout。所有数字先实测再填，禁止预估。若断言因口径差异不能成立，写 REFUTED 并给出你复算的数字与理由。报告末尾写 AUDIT_DONE。
