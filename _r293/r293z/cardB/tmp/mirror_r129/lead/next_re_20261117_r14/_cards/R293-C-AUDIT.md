# R293-C · 跨家族只读审计（13 条裁决）

你是只读审计员。不要重扫 .text，不要开 detail=True，只读 _r281_lead/insn.tsv 与下列产物。对每条给出 CONFIRMED / PARTIAL / REJECTED 之一，并附地址级依据。

## 待审产物
- _r293/A_REPORT.md（执行卡 A，结论 L2：LOADING GAME 只清零不恢复）
- _r293/B_REPORT.md（执行卡 B，结论：0x5ef4e0 才是真宿主、0xa8db30 只有 4 个写点、0x5f0690 只有 1 个 call 调用者）
- 主会话复算脚本 _r293/m10_recalc.py（23 PASS / 0 FAIL）与 _r293/m11_adjudicate.py（15 PASS / 0 FAIL）

## 主会话本轮已经实测的关键事实（供你核对，不要照抄）
- 属性表 0x83d658：13 个 (id, nameptr) 对，id 0x2 Scenario Description / 0x3 Player House / 0x9 Version / 0x10 Internal Version / 0xc Start Time / 0xd Last Save Time / 0xa Play Time / 0x12 Executable Name / 0x4 Player Name / 0x8 Player Name2 / 0x64 Scenario Number / 0x65 Campaign / 0x66 GameType。表尾 0x83d6c0 是字符串区起点；0x683000 是线性查找器（每项 +8，止于 0x83d6c0）。
- 载入器 0x681840：id 0x64 -> [ebx+0x18c]（0x681af8 lea ecx / 0x681aff push 0x64 / 0x681b04 call 0x682570），id 0x65 -> [ebx+0x188]，id 0x66 -> [ebx+0x3f0]（0x681b70 lea edx / 0x681b77 push 0x66 / 0x681b7c call 0x682570；另 0x682103 lea edx / 0x68210c push 0x66 / 0x68210f call 0x6824b0）。
- 0x682570 通过 edi 间接写目标：0x68258a mov dword ptr [edi],0 初始化，0x682621 mov dword ptr [edi],edx 写回 Read 取到的值；edi 来自 [esp+0x2c] 即第 3 参数。
- 0x680ff0 构造函数在 0x681009 有 mov [eax+0x3f0],ecx（ecx=0）；insn.tsv 在 0x680ff9 处出现 .byte 失步，必须以 objdump 为准。
- 0x67e440 内执行顺序：0x67e461 call 0x680ff0（构造，清零）-> 0x67e4ca call 0x681840（载入，写回 +0x3f0）-> 0x67e4e3 call 0x6812d0（getter）-> 0x67e4e8 mov [0xa8b238],eax。
- 保存侧 0x67cef0：0x67cff8 mov edx,[0xa8b238] -> 0x67d005 push edx -> 0x67d006 call 0x6812c0（setter 写 [ecx+0x3f0]）；序列化器 0x6812e0 在 0x68158d/0x681598 与 0x6817fb/0x681804 两处把 [esi+0x3f0] 以 id 0x66 写出。
- 0x559dc5（LOADING GAME 的唯一 caller）前置：0x559da9 mov ecx,0xa8b238 / 0x559dbc call 0x69bb40。

## 必须裁决的 13 条
A1 属性表 13 项且 0x66 名为 GameType —— 是否为「游戏类型」而非「存档格式版本」。注意 0x9 Version 与 0x10 Internal Version 已存在，若 0x66 也是版本类会重复。
A2 0x6812d0/0x6812c0 是否确为 +0x3f0 的唯一 getter/setter（全语料 5 处写 +0x3f0：0x6812c4 / 0x6f2f7f / 0x6f4393 / 0x6ff0f8 / 0x711df8，后四处是否属别的类）。
A3 A 报告结论 L2 是否成立。主会话判定 L2 被推翻，理由：A 未发现 0x682570 的 edi 间接写，因而漏掉载入器把读入值写进 +0x3f0 的路径；请独立判断。
A4 mode 值集 {0,1,2,3,4,5} 与 GameType 的取值域是否自洽（GameType 若为 RA2 的 game mode 枚举，通常取值 0..5）。
A5 0x67e440 的严格边界是否为 0x67e440..0x67e72c（4 个 ret：0x67e4bd / 0x67e546 / 0x67e5a1 / 0x67e72c），0x67e4bd 是否只是失败退出而非函数尾。
A6 0x67fd60 内 0x67fd84 call 0x681840 是否为第二条载入路径（不写 mode）。
B1 B 报告称真宿主为 0x5ef4e0..0x5efed5（707 条），0x5ef6ac 只是分支汇合点，是否成立。
B2 B 报告称 0xa8db30 只有 4 个写点（0x5ef716=2 / 0x5ef838=3 / 0x5efda1=1 / 0x5efddd=esi），主会话实测确认 4 个，但 B 说「卡片里把两处 cmp 读当写点」是否属实（两处 cmp 为 0x52e1c9 / 0x52e1e1）。
B3 B 报告称 0x5f0690 只有 1 个 call 调用者，主会话实测发现 0x5f014f 处是 jmp 0x5f0690（尾调用），callers 集合含 0x5f014f。请判定 B 的表述是否需要订正为「唯一 call 直调 + 一处尾跳转」。
B4 B 报告的三分支常量归类（A=1 / B=2 / C=1+0）是否与 0x5ef720/0x5ef842/0x5ef85a/0x5efdab/0x5efde3 的写点值一致。
B5 0xa8db30 语义是否为「启动分支阶段」；注意其读者含 byte 读 5b5fc8/5b6d37/5b6f47/5ba008/5ba757/5bab17/5baf27/68ece5/69b0ba 与 dword 读 48d02e/48d11c/5b6097/5b7033/5ba0d9/5bac03/5f0120。
B6 0x43e174 处 mov eax,[ebp+0x3f0] / test eax,eax / je / fld [ebp+0x3ec] 是否说明 +0x3f0 在以 0 作「无」判据 —— 若成立，则 mode=0（空/未选）与 +0x3f0=0 语义一致，支持 GameType 假设。

## 硬约束
- 只读；不得修改任何文件；不得派生子代理。
- 每条裁决必须给地址 + 反汇编文本 + 你的独立计数（如「callers 集合 = {...}，共 N 个」）。
- 报告写 _r293/C_AUDIT.md，禁止反引号。
- 上限 50 轮，一次性给出全部 13 条，不要逐条磨命令。
