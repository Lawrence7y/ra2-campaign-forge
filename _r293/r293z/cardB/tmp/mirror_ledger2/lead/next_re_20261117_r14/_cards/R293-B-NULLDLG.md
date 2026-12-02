# R293-B · 0x5ef6ac（NullDlg 宿主）七处 mode 写入与伴随量 0xa8db30

## 本轮待回答的问题（单一命题）
0x5ef6ac..0x5efed5 这个函数体内有 7 处写 [0xa8b238]（0x5ef720 esi / 0x5ef73a eax / 0x5ef842 esi / 0x5ef85a edi / 0x5efdab esi / 0x5efdc3 立即数 0 / 0x5efde3 edi / 0x5efdf6 esi），同时 5 处写伴随量 0xa8db30（值 1 / 2 / 3 / esi）。
本卡只回答一件事：这些写入各自属于哪条游戏启动分支，写进去的数值是不是常量。

## 已实测的起点（勿重扫 .text）
- 0x5ef6ac 起：mov ecx,[0xa8db68] / repne scasb 拼串 → call 0x5f0690 → test al,al / je 0x5ef743。
- 0x5f0690 的调用者只有 0x5ef701 与 0x5f014f。
- 分支 A（0x5ef70a..0x5ef73f）：mov esi,1 / mov [0xa8db30],2 / mov [0xa8b238],esi / call 0x5b77e0 / test al,al / je 0x5ef738；0x5ef72f mov [esp+0x10],esi 后 jmp 0x5efeac；0x5ef738 xor eax,eax / 0x5ef73a mov [0xa8b238],eax。
- 分支 B（0x5efd95..0x5efdfc）：mov esi,2 / mov [0xa8db30],1 / 0x5efdab mov [0xa8b238],esi / call 0x5b49b0 / cmp al,1 / jne 0x5efdc3；0x5efdc3 mov [0xa8b238],0；另一支 0x5efdcf xor esi,esi / mov edi,2 / mov [0xa8db30],esi / 0x5efde3 mov [0xa8b238],edi / call 0x5b77e0 / je 0x5efea8 / 0x5efdf6 mov [0xa8b238],esi。
- 0x5b77e0 的调用者：0x52e1f1、0x5ef726、0x5efde9（三处，0x52e1f1 在 Init.CPP 相位机里）。
- 字面量：该函数内 push 0x831e84 共 10 处，解析为 D:\ra2mdpost\NullDlg.CPP。
- R292 已把 1 定为「单人战役」候选（0x5f0040 / 0x5f0690 / 0x5f0d60 三宿主）。

## 必须交付的证据（一次命令出全量）
1. 给出 0x5ef6ac 函数体的严格边界（起点、全部 ret、终点、指令条数），并给出 0x5ef842 / 0x5ef85a 两处写入的完整上下文（各至少前 24 条指令），指出它们是哪个分支、写的是什么值、值在写之前的最后定义点在哪。
2. 追踪分支 A 与分支 B 的条件来源：0x5f0690 返回值语义（该函数体可读，给出它的完整指令）、0x5b49b0 与 0x5b77e0 的参数与返回值用法（只要求给出调用点前后各 12 条指令与它们的 ret 附近）。
3. 给 0xa8db30 全语料写点表（主会话实测只有 5 处：0x52e1c9/0x52e1e1 为 cmp 读、0x5ef716=2、0x5ef838=3、0x5efda1=1、0x5efddd=esi），逐条说明它是不是「启动子类型」标记，并给该地址的 cmp 读点清单。
4. 回答：0x5ef720 / 0x5efdab / 0x5efde3 三处写入的值在写点前是否可能不是 1 或 2（例如来自寄存器传入），给出寄存器最后定义点的地址级证据。
5. 给 0x5ef842 与 0x5ef85a 的结论：意义是「进入另一个启动类型」还是「同一分支内的重复写」。
6. 反控：断言 0xa8db30 没有第 6 个写点；断言 0x5b77e0 的调用者恰好 3 个；断言 0x5ef6ac 无直接 call 调用者（若为虚调用或表格调用，给出证据地址）。

## 硬约束
- 只读 _r281_lead/insn.tsv 与少量字节窗口；禁止整段 .text 开 detail=True；禁止全段线性反汇编。
- 每条结论必须带 地址 + 原始字节 + 反汇编文本。
- 报告写 _r293/B_REPORT.md，脚本写 _r293/b_*.py，可复用 _r293/lib293.py。
- 报告与表格禁止出现反引号。
- 轮次预算 80 轮，取得可复算结果即交付。
