# R295F-AUD — 0x5d7655 栈槽身份与两 callee 实参消费跨家族复核

身份：audit（只读复核），family deepseek，provider magpie-anthropic，model work/cn:deepseek-v4.1-flash。
申请 50 轮；一次到位完成全部复核，禁止逐条命令磨预算。

工作目录：/home/t628/projects/ra2-campaign-forge
只读语料：_r281_lead/insn.tsv（4 列制表符，1392706 行）；二进制 ra2bench/gamemd.exe（ImageBase 0x400000）。
工具：python3 + pefile + capstone 5.0.7。
防 OOM：detail=True 仅对命中入口各不超过 256 字节窗口开启；全段只读 insn.tsv 文本；禁止整段 .text detail 反汇编。

## 复核主张（逐条独立重算，不要采信执行卡结论）

P1. PE sha256 等于 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476。
P2. 以 depth 等于 entry_esp 减 current_esp 的正向下约定，且把每个直接 E8 callee 的首 ret imm 视为调用返回后调用方 ESP 补偿：0x5d759a 字节 8954246c，depth 0x11c，绝对槽 0x6c 减 0x11c 等于负 0xb0；0x5d75aa 字节 89742468，depth 0x120，槽 0x68 减 0x120 等于负 0xb8；0x5d7655 字节 8b74246c，depth 0x124，槽 0x6c 减 0x124 等于负 0xb8。saved-edx 槽与 read 槽不同，read 槽等于 0x5d75aa 写槽。
P3. 0x5d7653 两字节 eb04 跳过 0x5d7655；全语料中进入 0x5d7655 的唯一控制流边是 0x5d7c7a 的 jl（字节 0f8cd5f9ffff）。
P4. 0x526d90 与 0x528c00 体内指令数分别为 84 和 146；直接 E8 数 6 和 11；最后一 ret 立即数分别为 0xc 和 0x10；FF 间接调用均为 0。
P5. 全 .text 逐条 E8 rel32 扫描得到 0x526d90 调用者 3 个（0x5cf479、0x5d766b、0x76caab），0x528c00 调用者 67 个且含 0x5d76a9。
P6. 0x7b5440 是 5 条指令的薄壳：读 [ecx] 作为返回指针，空则用全局 0x889f64；0x526d90 内 0x526da0 call 0x7b5440、0x528c00 内至少 0x528c13 与 0x528c23 call 0x7b5440；shared esi 作为 ecx 对象指针传入。
P7. 静态证据不足以确定 0x7b5440 所读对象的具体类型名，不得把 INIClass 或 section/key 语义晋升为 FACT_INDEX。

## 输出

一次脚本完成 P1..P7 的独立数值复核，逐条标记 PASS、REFUTED 或 UNDETERMINED；若 REFUTED，给出实测数字与主张数字的差值。含正反控与脚本自测。脚本存 _r295/round7/audit/audit.py，输出 _r295/round7/audit/audit.txt，摘要 _r295/round7/audit/AUDIT.md。
本卡面禁止反引号；数字先实测再填；不碰门禁脚本；不追查 harness/server.py/re_guardian.py/re-tool 源码；不做动态取证。
