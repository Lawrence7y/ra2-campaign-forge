# R296 跨家族只读审计 S1 S2 S3 CFG 结论

## 身份
你是只读审计员。不写任何文件，不运行 harness/server.py/re_guardian.py/re-tool 源码，不碰门禁，不做动态取证，不逐条命令磨预算。一次 python3 脚本输出全部证据并一次答复。工作目录 /home/t628/projects/ra2-campaign-forge。语料 _r281_lead/insn.tsv（sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行），PE ra2bench/gamemd.exe（sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，ImageBase 0x400000，.text RVA 0x1000 文件偏移 0x1000）。上限 50 轮。

## 待审命题
P1. Card A 声称 S1 函数 [0x7c946e,0x7c94bb] 无后向边，0x7c9473 比较的 esi 单一到达定义 0x7c946f mov esi,[esp+8]。请独立复算函数内所有跳转与后向边数量、esi 写集合、0x7c946f 到 0x7c9473 间是否存在遮蔽写。
P2. Card B 声称 S3 回路 [0x7d3394,0x7d33e9] 中 ebx 写数为 0、esi 写数为 0，0x7d3383 mov ebx,esi 是 0x7d339b cmp ebx 的唯一到达定义；后向边 0x7d33e9 jmp 0x7d3394 落在 def 与 cmp 之间但不改变 ebx。请逐条列出 [0x7d3394,0x7d33e9] 的所有指令，独立数 ebx/esi 写，并给出全函数所有 ebx 写及地址。
P3. 主会话独立复算发现 0x7d338e add esi,0xf 与 0x7d3391 and esi,0xfffffff0 在回路目标 0x7d3394 之前，不在回路体内，因此回路重入不会重做对齐；但 0x7d3385 ja 0x7d3394 与 0x7d3389 jne 0x7d338e 也指向 def 与 cmp 之间的地址。请裁决这些前向跳转是否构成 S3 比较寄存器的额外到达定义（若只写 esi 不写 ebx，则对 ebx 无影响）。
P4. 正控：S2 [0x7d0f45,0x7d1078] 应复现 0x7d106b jne 0x7d0f75 后向边、0x7d0fee and esi,0xfffffff0 在回路体内且写比较寄存器 esi，R296c 的 3 到达定义 {0x7d0f60,0x7d0fee,0x7d1040} 成立。请独立复算并给出回路体 [0x7d0f75,0x7d106b] 的 esi 写清单。
P5. PE 原始字节：0x7c9473=3b3584c587005777216a09e8，0x7d339b=3b1d84c58700771d6a09e84b，0x7d33e9 起 5 字节=eba9536a00，0x7d3383=8bde，0x7d106b=0f8504ffffff，0x7d0fee=83e6f0；各 +1 或 -1 负控必须不同。请独立按 PE 段表换算文件偏移读取核验。
P6. Card A result.txt CHAIN_SHA256=20dc94b05f238df79b1d93a516fd007150aa951e175f73ec713f80722083b344；Card B FINAL_CHAIN_SHA256=87611ce4ec3b90d8bad88442f41b108ddd4d2d858bdee8400117bfcb410d97ea。请独立按各自脚本定义的链算法重算链值，报告 PASS/FAIL。
P7. check_disc.py 当前重跑两次均 rc=1、输出 3047 字节、失败集合恰为 {C16,C16b}，C11 twelve claims-none ids=[3,4,11,12,13,14,15,17,22,26,27,28] 且 frozen 12 ids、claims-none=19 结构性为零。请在只读前提下的复现此现状并裁决 R137 的 5 FAIL 描述已过期。

## 输出格式
P1..P7 逐条 PASS/FAIL/DISPUTED + 实测数字 + 依据地址/字节/文件。末尾总裁裁：S1_H1、S3_H1、S2_R296c_3defs 是否成立，check_disc 当前 FAIL 集合。不要修改任何文件。
