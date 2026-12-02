# R293-C — 跨家族只读审计（slot3/5/6 语义与 +0x28 标量化裁决）

## 身份与任务

你是跨家族只读审计员（deepseek，role=audit）。只读复核两张执行卡的取证链，不修改任何文件，不写门禁/台账。工作目录 /home/t628/projects/ra2-campaign-forge。上限 50 轮，一次到位，禁止逐条命令磨预算。

审计对象：
- 卡A 报告 _r293/slot3456/cardA.txt（脚本 cardA.py）：slot3 0x5d8110 / slot5 0x5d8140 / slot6 0x5d8160 / slot4 0x5d87e0 函数体语义。
- 卡B 报告 _r293/x28scan/cardB.txt（脚本 cardB.py）：全局 0xabfda0 的 +0x28 (0xabfdc8) 写站点裁决。
- 主会话独立复算 _r293/recalc.py（29 项 PASS）。

## 只读语料

_r281_lead/insn.tsv（4 列制表符，1392706 行）；ra2bench/gamemd.exe（ImageBase 0x400000）；pefile/capstone 可用。防 OOM：只用文本扫描 + 小窗口（<=64 字节）PE 读取，禁止整段 .text detail 反汇编。

## 需要一次命令算完并输出的审计项

A1. 独立核验四槽函数体条数/ret/call：slot3=(19,1call,1ret)、slot5=(10,0call,2ret)、slot6=(4,0call,1ret)、slot4=(17,0call,1ret)、正控 eq 0x5d8550=(31,0call,2ret)。确认卡A「NOP 前最后 ret」定界口径是否导致正控被正确保留（首 ret 口径会截成 22/1 是错的）。

A2. 独立核验 slot3 字段写集合 {+4,+8,+0xd,+0x10} 与 allocator call 0x7c8b3d@0x5d8126；确认卡A「未发现 +0xc(Capacity) 写、未发现 vtable 写、未发现 +0x28 访问」是否属实。

A3. 独立核验 slot5 返回 (arg−[ecx+4])>>2 且带 +0xc 开关、slot6 返回 [Items+index*4]、slot4 上界用 [ecx+0x10]。判断卡A「slot5 不是无参 size getter」「slot6=operator[]」「slot4=find/index-of」三项语义裁决是否由字节证据支撑，还是过度推断。

A4. 独立核验虚表 0x7eed1c 八 dword 顺序 [0x806f28,0x5d8900,0x5d8550,0x5d8730,0x5d8110,0x5d87e0,0x5d8140,0x5d8160]；确认 slot3/5/6 确为 slot index 3/5/6。

A5. 独立核验卡B核心数字：0xabfdc8 字面 2 命中（写 0x5d58ec fstp、读 0x5d5906 fdiv）、写站点唯一且分类 scalar-float、PE16 前缀 dd1dc8fdab00、0xabfda0 字面引用 29、寄存器相对 +0x28 写 5579 条均不可归因本对象。判断卡B「H2 成立、该 double 是相邻独立全局槽位而非对象成员」是否证据充分。

A6. 找出任何被两张卡或主会话复算遗漏的边界错误、口径不一致、过度推断、正反控失效。特别关注：卡A slot4 上界 +0x10 与 R297 布局 +8 的差异是否应改写台账（审计只给建议不改）。

## 输出要求

一次命令输出全部 A1..A6 结果，每项给 PASS/FAIL 或 确认/质疑 + 关键实测数字。最后给总体裁决：两卡核心数字是否可信、哪些结论应降级为 INCONCLUSIVE。报告写 _r293/audit/audit.txt（目录可自建），禁止反引号。不得直接采信主会话复算结论，必须自己算。
