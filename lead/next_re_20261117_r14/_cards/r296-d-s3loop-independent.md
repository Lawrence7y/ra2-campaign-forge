# R296 静态本体 · 独立证据检验 S3 回路语义与跨点对称性

## 身份
你是执行员。工作目录 /home/t628/projects/ra2-campaign-forge。只读语料 _r281_lead/insn.tsv 与 ra2bench/gamemd.exe。禁止启动 gamemd.exe，禁止整段 detail 反汇编，禁止动态取证，禁止碰门禁或 re-tool 源码。一次 python3 脚本输出全部证据，禁止逐条命令试探。申请 80 轮。

## 问题
Card A 对 S1/S3 做 CFG 到达定义。本卡用独立口径检验 S3 的核心争议：0x7d33e9 jmp 0x7d3394 回路是否可能改写 ebx（比较寄存器）？R296c 的 S2 反例中，回路目标 0x7d0f75 在 def 0x7d0f60 之后、cmp 0x7d0f9a 之前，而回路里 0x7d0f8e mov [ebp+0xc],eax 和 0x7d0fee/0x7d1040 and esi,0xfffffff0 都参与改写 esi。S3 的回路目标 0x7d3394 在 def 0x7d3383 之后、cmp 0x7d339b 之前，若回路里存在 ebx 写，则 S3 与 S2 对称（H2）；若无 ebx 写，则 S3 对回路不敏感（H1）。

## 一次脚本输出要求（全部写进 _r296/cardB/result.txt）
1. 语料 sha256/行数、PE sha256；区间 [0x7d33e9,0x7d3394] 内每一行的地址、助记符、操作数、原始字节，逐行标注是否对 ebx 写入（mov/add/sub/and/or/xor/inc/dec/imul/shl/shr/sar/pop/xchg 且目的为 ebx，或 call 通过栈改变但需特殊说明）。
2. 全函数窗口 [0x7d3374,0x7d33fb] 内所有对 ebx 写入的指令清单（含 def 0x7d3383），并标注哪些在 0x7d3383 之后。
3. 回路体 [0x7d3394,0x7d33e9] 的所有跳转与所有 esi 写（esi 在此回路被 0x7d338e add esi,0xf 与 0x7d3391 and esi,0xfffffff0 改写过吗？这两条在回路目标之前，不在回路体内），给出 esi 与 ebx 在回路内写入集合的对比。
4. S3 比较值语义：0x7d337b imul esi,[esp+0x14]，0x7d3383 mov ebx,esi，然后 0x7d338e/0x7d3391 可能改写 esi 但 0x7d339b 比较的是 ebx；给出从入口到 cmp 的 ebx 值传播链，并指出 0x7d3394 回路是否能改变 ebx 的值。
5. 对 S1 函数 [0x7c946e,0x7c94bb] 做跨点对称性检查：是否有任何 jmp/jcc 目标 <= 来源且目标落在 [0x7c946f,0x7c9473] 之间？若无，报告对称于 S3 而非 S2。给出全窗口跳转清单与后向边计数。
6. PE 原始字节核验：0x7d33e9 起 5 字节（回路 jmp）、0x7d3383 起 2 字节（mov ebx,esi）、0x7d339b 起 12 字节（cmp），各 +1 负控。
7. 正控：同法检查 S2 窗口 [0x7d0f60,0x7d0f9a] 应发现 0x7d106b 回路目标 0x7d0f75 落在 def 与 cmp 之间，且回路含 0x7d0fee and esi,0xfffffff0，证明方法对 S2 敏感；输出 PASS/FAIL。
8. 摘要行：S3_LOOP_WRITES_EBX=0/1；S3_H1/H2；S1_BACKEDGE_INTO_GAP=0/1；SELFTEST_S2 PASS/FAIL。

## 纪律
产物 LF-only、零 CR、零反引号。脚本 _r296/cardB/evidence.py，结果 _r296/cardB/result.txt，摘要 _r296/cardB/SUMMARY_B.md。脚本维护 sha256 链，末尾输出 CHAIN_SHA256。数字先实测再填。一次答复给路径与摘要行。
