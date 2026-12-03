# 卡 R293AP-AUDIT · 跨家族只读审计

## 角色
审计员（audit），只读复核，申请 50 轮。

## 待复核命题
1. R293AP-A 的静态数组消费命题：0xb78bc0 与 0xb78bbc 在 TSV 中分别有 10 与 6 条操作数级引用，.text 裸 imm32 出现次数也是 10 与 6；这些引用中没有直接 call 或 jmp 操作数；0x7c970c 区间内 0x7c9718 的 call 目标为 0x7d107d、0x7c9778 的 add 操作数为 0xb78bbc；0x7c978a 直接 E8 caller 数 336；0xdeadbeef 裸字节 0。
2. R293AP-B 的零槽命题：0x7e1964 的 16 个 dword 全落 .text，直接 E8 call 计数依次为 0,0,0,0,0,1,0,2,0,4,0,0,10,7,113,26，合计 163；E9 全 0；操作数级引用计数与直接 E8 计数一致；九槽零是否有可静态定位的间接调用点仍未决。

## 审计要求（一次到位）
- 一次 python3 here-doc 独立读取 EXE 与 TSV，复算上述数字，不照抄主会话或执行卡报告。
- 校验 VA 到文件偏移换算使用 ImageBase 与节 VirtualAddress，给出 0x7e1964 与 0xb78bc0 的文件偏移。
- 对执行卡可能写出的过度结论逐条判定：是否把“静态登记去向可见”误写成“消费点已静态定位”；是否把“九槽零”误写成“运行期未使用”；是否把启发式序言当作函数定名。
- 输出 _r293/r293ap/audit/report.txt 与 verdicts.json，每条命题给 CONFIRMED、REFUTED 或 UNDETERMINED 及可复算依据，不改仓库既有文件。最后一行 DONE。

## 输入与基线
- EXE ra2bench/gamemd.exe，ImageBase 0x400000，sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476。
- 指令表 _r281_lead/insn.tsv，sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行。
- 主会话复算 _r293/r293ap/lead_recalc/report.json 与证据 _r293/r293ao/EVIDENCE_R293AO.md。

## 纪律
只读静态审计，不改任何仓库既有文件，不启动 gamemd.exe，不整段 detail 反汇编。所有数字实测。最后一行 DONE。
