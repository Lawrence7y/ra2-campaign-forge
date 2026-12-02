# R283-A-INITCMD · gamemd.exe 0x532150 Init Commands 体内取证

## 目标（单一可验收事实集）
对 /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe（ImageBase 0x400000，sha256 前16位 73201cc021497c95）中函数入口 0x532150 做完整体内取证。该函数被 0x52cae4 call 命中（R282 已实测），语义候选为 Init Commands。本轮要回答的问题：0x532150 体内遍历的是哪个全局容器，遍历出的元素被调用了哪些虚槽，以及对哪些全局地址产生写。

## 必须产出的证据（全部用一条 python 脚本一次跑完，输出到 txt）
1. 函数体边界：从 0x532150 线性反汇编直到 ret / ret imm 收尾，列出起止 VA、总指令条数、全部 ret 地址清单。判据：遇到 jmp 到体外视为尾跳并记录目标。
2. 入口前 16 字节（0x532140..0x532150）与入口后 48 字节 hex。
3. 体内全部 call 站点：地址 + 目标立即数；若是 call [reg+disp] 或 call [abs]，记录完整操作数文本与 disp/abs 值。
4. 体内全部对绝对地址的 mov/movzx/lea 读写：指令地址 + 助记符 + 目标 VA + 宽度（dword/word/byte）。
5. 体内全部 [reg+disp] 形式的字段访问，按 disp 值分组统计（只统计 dword 宽度写入与读取），给每个 disp 值出现次数与首末地址。
6. 若出现容器遍历（形如 mov eax,[X] / cmp reg,[X+4] / mov reg,[X+8+idx*4] 模式），明确指出容器基址 VA、计数全局 VA、元素数组基址 VA，并给出对应三条指令的地址。
7. 对体内出现的每个 call 目标（去重，最多 12 个），输出该目标前 16 字节 hex，并用 capstone 从该目标起反汇编最多 6 条指令作为签名。

## 正反控（必须写在脚本里并打印 PASS/FAIL）
- 正控 P1：0x532150 首字节必须等于 a0 b4 b8 a8 00（mov al,[0xa8b8b4]）。
- 正控 P2：函数体内必须能命中至少 1 条 ret 指令，且其 VA > 0x532150。
- 正控 P3：调用者集合中必须包含 0x52cae4（全镜像扫描 e8 相对 call 命中 0x532150，输出全部调用站点）。
- 反控 N1：0x532150 不得被判定为 thunk（体内指令数必须 > 5）。
- 反控 N2：若脚本报告"体内 call 为 0 条"，必须打印 FAIL 而不是静默通过（该函数为 Init 类，横跨多子系统，预期有 call）。

## 硬约束（违反即视为交付失败）
- 严禁对整段 .text 开 detail=True 一次性 disasm。只对 0x532150 起的单个函数窗口开 detail=True；全镜像 call 扫描用 disasm_lite 或纯字节匹配 e8/e9 后手工换算相对位移。
- 所有后台命令必须带 timeout。
- 脚本必须可重复运行，禁止依赖上一轮产物。
- 输出目录 /home/t628/projects/ra2-campaign-forge/_r283/，文件名 A_initcmd.py 与 A_initcmd.txt。
- 禁止在交付文本中使用反引号。
- 一次跑完：所有证据在一次 python3 执行内输出完毕，不要拆成多次单点命令。

## 交付格式
最终回复给出：函数起止 VA、指令数、ret 数、call 站点数与去重目标列表、容器基址结论（有/无，若有给三条指令地址）、8 条正反控 PASS/FAIL 汇总、脚本与 txt 的绝对路径。不要粘贴大段反汇编。
