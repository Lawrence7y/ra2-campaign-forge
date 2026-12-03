# R295D-AUD — 两卡静态本体结论跨家族只读审计（deepseek/audit，50 轮）

工作目录：/home/t628/projects/ra2-campaign-forge
只读来源：_r281_lead/insn.tsv、ra2bench/gamemd.exe、out/reverse/symbols.json、_r295d/a/cardA.txt、_r295d/a/cardA.py、_r295d/b/cardB.txt、_r295d/b/cardB.py。产物目录 _r295d/audit/ 自建。全文无反引号，全 LF，CR=0。你只做只读核对，绝不修改上述任何文件，绝不修改四件套。

## 需要逐条裁决的主张（每条必须给出 PASS 或 REFUTED 及实测数字）
P1 卡A T1/T2：三体入口到第二 ret 各 27 条指令；首 ret 0x5c5a5e/0x477c0e/0x5c5aae 的前置条件均为 [esp+4]!=0 且 [esp+0xc]!=0（两条 je 都不跳，直接写第二栈参到 [esi+4]）；第二 ret 两路径为 [esp+4]==0 直接跳公共尾，或 [esp+4]!=0 且 [esp+0xc]==0 走 shl eax,2 / push eax / call 0x7c8e17 / add esp,4 / mov [esi+4],eax 分配链。请独立从 insn.tsv 复算每条指令、ret 地址、je 目标与条件。
P2 卡A T3：三体地址归一化、vt 立即数 0x7ee390/0x7e4db8/0x7ee3b0 统一为 VT、call 0x7c8e17 统一为 CALL 后，三体各 27 条且逐条差异为 0，结论 H1 同一函数族特化。请独立复算归一化对比，确认差异数。
P3 卡A T4/T5：三体分配链各 5 条且尺寸为 4*[esp+4]；PE 原始字节按 ImageBase 0x400000 逐条一致 27/27。请独立从 gamemd.exe 节表抽字节复算一致性计数。
P4 卡A T6 自测瑕疵：卡面写 0x5c5a4e 为 vt 写，实际 vt 写在 0x5c5a48，0x5c5a4e 是 je。请独立从 insn.tsv 裁决卡A是否已在报告中正确订正此点，并确认 je 0x5c5a4e 目标 0x5c5a74。
P5 卡B T1：工厂 0x5d82b0 入口到首 ret 共 20 条，唯一 push 立即数 0x344，call 0x7c8e17 与 0x5c1470，无 mov [绝对地址],reg 形式的全局写；分配指针 eax 在 0x5d82df 转 ecx 作为 0x5c1470 的 this。请独立复算指令数、push 立即数集合、全局写集合。
P6 卡B T3/T4：注册器窗 0x5d7ce0..0x5d8200 共 456 条指令、15 个不同全局地址；0xabfd70/0xabfda0/0xabfda4/0xabfda8/0xabfdac/0xabfdad/0xabfdb0/0xabfdb4 落在 abf 范围，其中 0xabfda0 写 2、0xabfda4 写 2 读 1、0xabfdb0 写 2 比较读 2、0xabfdb4 写 2；PE 映射裁决 0xabfdxx 组 UNMAPPABLE、0x830bcc..0x830c00 与 0x5d5b20 可映射。请用 pefile 独立复算节表与每个地址是否落在任意节 VirtualAddress 到 VirtualAddress+VirtualSize 的虚拟范围内（注意：BSS 虚拟区可无文件字节，不要与段外 UNMAPPABLE 混淆），逐条裁决地址映射结论。
P7 卡B T5：全 insn.tsv 直接 E8/E9 到 0x5d7ce0 唯一命中 0x52caf6（e8e5b10a00），到 0x5d82b0 与 0x52c9c4 均零命中。请独立复算入边。
P8 两卡 SELFTEST 是否属实：分别重跑 _r295d/a/cardA.py 与 _r295d/b/cardB.py（只读运行，产物按需重定向到 _r295d/audit/ 下，禁止覆盖原产物），核对 stdout 末尾 SELFTEST 行与输出 sha256 是否与报告一致；若脚本改动了其他文件立即停止。
P9 纪律：四个产物文件（cardA.py/cardA.txt/cardB.py/cardB.txt）全文反引号数是否为 0、CR 数是否为 0。

## 交付
一条命令（可含多个 python 语句）输出 _r295d/audit/audit.txt：P1..P9 每条 PASS/REFUTED、实测数字、与你意见不同的理由、以及复算脚本自身 sha256。禁止逐条命令磨预算，一次输出全部。结论必须由数字支撑，不得采信卡片自述。
