# R269-C 跨家族只读审计卡（deepseek）

## 0. 你的身份
你是跨家族只读审计员。家族 deepseek，被审计方是 hy4 执行员与主会话 deepseek。
只读、只核验，不修台账、不写 _r269 之外的任何文件、不派子代理、不运行 gamemd.exe。
产物只写 _r269/work_C/AUDIT_REPORT.md。

## 1. 输入（全部只读）
- 样本：ra2bench/gamemd.exe，sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- 反汇编文本：/tmp/r268_text.dis（objdump -d --no-show-raw-insn，1,392,516 条）
- 被执行员报告：_r269/work_B/REPORT.md 与其附属 _r269/work_B/e8a8_census.tsv、pair_check.txt
- 主会话复算脚本与输出：_r269/m5_cluster_map.txt、m6_cluster_map.txt、m7_cluster_exact.txt、m8_authoritative.txt、m9_units.txt、m10_trig.txt、m11_arcsin.txt、m13_asintbl.txt、m17_final.txt、m18_tan.txt、m19_tan2.txt、m20_quant.txt、m21_cos.txt、m22_ruleD_B.txt、m23_N1check.txt
- 静态构造表：_r268/m3_ctor_table.txt（3945 行）

## 2. 必须逐条判定（每条给 TRUE / FALSE / 部分，并给出你自己数出来的数字）
A1. 卡 B 报告称「0x87e8a8 在静态文本中只以 mov $0x87e8a8,%ecx 形式出现 80 次，0 次直接写，0 次位移访问」。请独立用你自己的一条命令复算这三个数。
A2. 卡 B 报告称「call 0x7c978a = 336 站点，其中前一条是 push 立即数的只有 68，且 68 个立即数全部落 .text 且是函数入口」。请独立复算 336 与 68，并抽查其中 3 个被 push 的地址，判断它们是否真的都是函数入口（判据：该地址前一条指令是 ret 或 nop 填充，或该地址是一个已知构造表项）。
A3. 卡 B 报告称「0x87e8b8 的前 32 字节为 09040000c8110000... 且其中没有任何 0x7exxxx 形态的 vptr」。请独立读字节复算。
A4. 卡 B 报告称「0x42a6d0 在 0x42aa17 写 movl $0x7e37ec,(%esi)，因此 0x87e8b8 是真实对象」。请独立核验 0x42aa17 这条指令是否真的存在、目标是否 0x7e37ec、且 %esi 是否确实来自 %ecx。
A5. 主会话 m8 结论：索引 27..46 这 20 个构造表函数共写入 26 个不同全局槽（87e8b0, 87f538, 87f53c, 87f540, 87f544, 87f548, 87f54a, 87f550, 87f558, 87f560, 87f568, 87f56c, 87f570, 87f578, 87f580, 87f588, 87f590, 87f594, 87f598, 87f59c, 87f5a0, 87f5a8, 87f5c0, 87f628, 87f630, 87f648）。请独立复算这个集合的大小，并指出是否有遗漏或多余。
A6. 主会话称「0x85d0a4 处是一张 1025 项的 f32 表，T[k] = tan(k*2*pi/4096)，k=0..1023，其中 1024/1024 项的相对误差都小于 1e-6」。请独立复算：表长、以及至少 5 个 k 值的相对误差。特别核验 T[256]（应为 tan(pi/8)=0.41421356）与 T[512]（应为 tan(pi/4)=1.0）。
A7. 主会话称「0x87e8a8 一侧的 16 个壳函数（0x40ad60 与 0x40afa0 等）构成 atexit 注册/注销对，且其中只有 0x40ad60/0x40ad80 与 0x40afa0/0x40afc0 两处成对」。请独立复算「mov $imm,%ecx 后紧跟 call 0x420120 或 jmp 0x420130」这类形态在全 .text 中到底有几处。
A8. 主会话自报错误称「早先把 0x87f538 这类地址用 va-0x812000+0x412000 线性映射读到了 .rsrc 数据，实际 0x87e000 以上是 BSS 无文件字节」。请独立核验段表，确认 .data 的 RawSize 边界 VA，并确认 0x87f550 是否真的没有文件字节。

## 3. 负控要求
N1. 对 A6 的表，另取一个随机的 .data 区 offset 做同样的 tan 拟合，报出其误差，证明你不是只在 0x85d0a4 上凑数。
N2. 对 A5 的槽集合，取「不在这 20 个函数体内」的 5 个邻近地址，统计其写入次数，证明槽集合不是「随便挑都成立」。

## 4. 输出格式
_r269/work_C/AUDIT_REPORT.md：每条 A1..A8 给判定与你自己复算出的数字；凡与我或卡 B 数字不一致处，必须原文引用其主张 + 你的数字 + 你的判定理由。
最后写一节「审计自身局限」：说明哪些条你用纯静态证据无法判定。

## 5. 纪律
一次取证：每条 Bash 命令一次输出该组全部证据。禁止对整段 .text 开 capstone detail=True。禁止逐条命令试探。
轮次预算 50 轮。禁止修改 R14_COMMON/LEAD_LOCK/LEDGER/STATUS_BOARD/BOARD_ARCHIVE。
卡面禁止反引号字符。
