工作目录 /home/t628/projects/ra2-campaign-forge。你是跨家族只读审计员，禁止修改任何文件，禁止启动 gamemd.exe，禁止逐条命令磨预算，请一次性读全部证据后给出结论。所有文本无反引号。

待审证据：
- 卡 A summary：_r293/r293z/cardA/summary.json 与 report.txt，结论为四个 0x58bdc0 调用点前置分配为 0x7c8e17，尺寸表达式 0x50 乘 dword[0x89c2dc] 平方，缺口 +0x04..0x07 与 +0x4c..0x4f 覆盖写 0。
- 卡 B summary：_r293/r293z/cardB/summary.json 与 EVIDENCE_R293Z_B.md，结论为 C20 非 realpath/inode 双校验、仅 normpath 字符串比较，升版顺序绕过为脚本自登记盲区，R128/R129 可自然触发，现态 exit 1 仅 C16b。
- 主会话复算：_r293/r293z/lead_recalc.py 与 lead_recalc.txt（19 PASS 0 FAIL）。
- 权威数据：ra2bench/gamemd.exe sha 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，_r281_lead/insn.tsv 1392706 行，lead/next_re_20261117_r14/check_disc.py sha 2aa53930f5d1ca9dec8838ec29de6a232bdc5e65f544000cb40ae90db5276019 共 1542 行。

审计任务（逐条给 CONFIRMED / REFUTED / PARTIAL，附你独立复算的数字或地址）：
A1 分配器 TSV 直接 call 数是否 2832，另 1 条子串命中是否为 0x7c8e17 入口行 6a01 push 1。
A2 四个 ctor 调用点是否为 0x578ea7 0x57a109 0x5856ff 0x585d4e，rel32 解码是否均为 0x58bdc0。
A3 四处分配点尺寸计算链是否确实为 dim 乘 dim 乘 5 乘 16 即 0x50 乘 dim 平方，dim 全局地址是否 0x89c2dc。
A4 分配返回到 ctor 调用之间是否真无覆盖 +0x04..0x07 或 +0x4c..0x4f 的写。
B1 check_disc.py 是否确实零 realpath、零 st_ino、零 os.stat，C20 只用 os.path.normpath 字符串比较。
B2 C20 升版顺序绕过是否脚本自登记盲区（行 1409 到 1415），符号链接或硬链接 inode 变化是否 C20 无感。
B3 R128 行 423 到 428 与 R129 行 433 到 440 的分支语义是否与卡 B 描述一致，能否只改副本内容自然触发 FAIL。
B4 现态门禁是否 exit 1 且唯一 FAIL C16b，unpinned 数是否 9 大于 2，ids 是否 391 到 398。

输出写入 _r293/r293z/audit/audit_report.md（纯文本无反引号）与 verdict.json（每条含 id 与 verdict 与 evidence）。禁止给预估数字，所有结论必须可复算。
