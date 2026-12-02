# R236 执行卡（hy4）：两个坏槽 0x4d82b0 / 0x4155f0 的精确分派结构

## 角色与环境
执行员。工作目录 /home/t628/projects/ra2-campaign-forge。python3 + capstone + pefile。
产物只写 _r236_r17/e1/ 下（先 mkdir -p），禁止改动任何既有文件。
复用 _r232_r17/lib.py：bytes_at / dword / u16 / u8 / sec_of / off_of / insn_at / fmt / cfg / extent / stream_sites / TEXT_VA0 / TEXT_VA1。
防 OOM：禁止整段 detail=True；只用 lib.insn_at 逐点解码；脚本带 timeout；一条命令输出全部证据。

## 背景（主会话已实测，可复核但不要重复耗时）
R235 在 954 张符号虚表里查出 13 个「非起点槽」，其中 12 个已由 5 条独立判据定为真函数入口。
剩下 2 个槽结构未定：
- 槽 A = 0x4d82b0。它紧跟在一个字节分派子表之后，附近有 jmp dword ptr [ecx*4+0x4d8244]，
  且该 dword 表之前 0x3e 项处还有一段字节表，需要判定 0x4d82b0 到底是某函数入口，
  还是「字节子表 + dword 分派表 + 90/cc 填充」连续排布里被误当成 .text 指针槽的数据。
- 槽 B = 0x4155f0。前后只有 4 个 0x90（nop）填充，没有字节子表，需要判定它是真入口
  还是 nop 填充被读成指针。

## 已知工具事实
lib.dword(va) 读 4 字节小端。lib.sec_of(va) 返回段名。.text 范围 = [lib.TEXT_VA0, lib.TEXT_VA1)。
lib.insn_at(va) 返回 (va, size, mnemonic, op_str) 或 None。

## 你要回答的问题（Q1~Q6，每条都要地址 + 十六进制字节）
Q1 打印 0x4d8244 起 0x100 字节的 hex（每行 16 字节带地址）。逐项解释这张 dword 表：
   表长多少项、每项落在哪一段、是否全是 .text 指针、表中是否有指向 0x4d82b0 的项。
Q2 找出引用这张表的那条 jmp 指令的完整地址与机器码，并向前回溯其所在函数的入口
   （用 lib.cfg 从候选入口走 CFG 或向前线性回溯到 ret/int3 边界），给出该函数起止与指令数。
Q3 判定 0x4d82b0 本身：给出它前面 16 字节与后面 16 字节的 hex；
   从 0x4d82b0 起用 lib.insn_at 正向解码 12 条指令（逐条地址/字节/助记符），
   判断这 12 条是否构成合理的函数序言（push ebp / mov ebp,esp / sub esp,N / push 寄存器等），
   并说明若把它当入口会不会与「从上一个函数末尾连续解码」冲突。
Q4 同样处理 0x4155f0：给出前 32 字节与后 32 字节 hex，正向解码 12 条，
   判定是否存在 4 个 0x90 填充，以及 0x4155f0 之后第一条真实函数序言在哪。
Q5 全镜像反控：统计 .text 里「连续 4 个 0x90」出现的总次数，以及其中有多少紧跟在
   ret/retn/jmp 之后（即真填充）。用这个基线说明「4 个 nop」是否足以判定填充。
Q6 结论：对 0x4d82b0 与 0x4155f0 各给出 (a) 真函数入口 / (b) 数据被误读 / (c) UNKNOWN，
   并给出你实际用到的判据与数字。允许写 UNKNOWN，但必须列出你查了什么、缺什么证据。

## 交付
_r236_r17/e1/run.py（一条命令输出全部证据）+ _r236_r17/e1/VERDICT.md（Q1~Q6 逐条，
含地址与 hex、PASS/FAIL 断言列表，自设断言至少 6 条且必须含正反控）。24 回合内完成。
