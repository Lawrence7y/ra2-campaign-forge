# R295E 证据与裁决（2026-12-03）

## 基准与来源
轮次 R295，工作目录 /home/t628/projects/ra2-campaign-forge。MAX_SUBAGENTS 实测 4（harness-mem-budget，MemAvailable 1785.5MB）；本轮并发 2 张 free 执行卡 + 1 张 deepseek 审计卡，未超过配额。
insn.tsv sha256=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e；gamemd.exe sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476。未启动 gamemd.exe，无动态取证，无孤儿进程。

## 待回答游戏代码问题与判据
Q1：三初始化体的静态调用者传入的 (arg1,arg2) 是什么组合，哪一项观察能区分 (0,0) 与 (n,0)/(0,n)？判据：call 前两次 push 的寄存器若由 xor reg,reg 或 mov reg,0 在窗口内支配，则证明零；若窗口内仅有非零立即数写则证明非零；无定义写则 UNKNOWN。
Q2：四个全局槽 0xabfda0/0xabfda4/0xabfdb0/0xabfdb4 是否属于同一容器头？判据：H1 为重复 vt 立即数写 0xabfda0、0xa 写 0xabfdb4、A4/B0 读比较在 20 条内成簇；H2 为无结构偶发引用。

## 执行卡 A（free #1400，29 轮/481 秒，0.02 分钟 OVERTIME 标记）
脚本 _r295e/a/cardA.py sha256=d0b38ca63068bd3a74c62602bde44e96c06ef49df49a8a9d89bd45e1422a9e0d；报告 _r295e/a/cardA.txt sha256=aa1adc7f2850e75ab683230b2e444678f653a823655c572ea1159f5e140de42a。
A1：全 TSV 直接调用恰 3 处：0x5c14a0 -> 0x5c5a30、0x5c152b -> 0x5c5a80、0x69bd77 -> 0x5c5a30。
A2：0x5c14a0 在 0x5c147e 执行 xor ebx,ebx，随后 0x5c149c/0x5c149d 两次 push ebx，判 (0,0)。0x69bd77 在 0x69bd65 执行 xor esi,esi，随后 0x69bd69/0x69bd6a 两次 push esi，判 (0,0)。0x5c152b 的两次 push ebx 在 30 条静态窗内无定义写，判 UNKNOWN，不冒充零。无站点支持 (n,0)/(0,n)。
A3：三调用窗 42 条 PE 字节一致与两函数入口 1 条一致，合计 5/5；正反控 3/3 PASS。

## 执行卡 B（free #1401，30 轮/441 秒，无 OVERTIME）
脚本 _r295e/b/cardB.py 原 sha256=c21d0f88342975ca2305c45ae39d91c7a6fd3ff4b49882f159ceef4a26c4bfe0，主会话清除两处反引号字面后 sha256=2b016cab9d8fb20c64846e8b6a0c671b69a2ecde81b317bc8e911bad80f96a7e；报告 _r295e/b/cardB.txt sha256=3208383865583dbab9216139e2405cd204dbcb4383774084906dd08936425546。
B1：98 条引用覆盖四址：A0 29（写17/读2/lea10）、A4 22（写11/读11）、B0 29（写17/读5/比较7）、B4 18（写16/读2）。
B2：A0 vt 立即数写 0x7eed20/0x7eed40 共 9 次，B4 写 0xa 共 8 次，20 条内配对 14 次；8 个多全局簇，H1 单一容器头（vptr/count/capacity/reserve）受支持，H2 被拒。
B3：四址 VA 0xabfda0..0xabfdb4 对应 RVA 0x6bfda0..0x6bfdb4，在 .data 虚拟尺寸内、原始尺寸外，属 BSS 无文件字节；不推断运行期值。0x5d7ce0 直调 1（0x52caf6），0x5d82b0 直调 0；两函数窗对四槽零写。

## DeepSeek 审计（#1402，18 轮/375 秒，无 OVERTIME）与主会话复算
审计 _r295e/audit/audit.txt sha256=e56e2cf9c77f4bd0ca8d122c90fbda4557871ffec6b2c3229d142feb659bdfac，裁决 7 PASS / 3 REFUTED / 0 UNSUPPORTED。
主会话独立复算 11 项：调用数 3、两个零 idiom 存在、四槽计数 29/22/29/18、vt 写 9、0xa 写 8、BSS 映射、反向控制 0xabfd9c 无引用、文件 LF 且无反引号。清洗前 10/11，唯一失败为 cardB.py 两处反引号；清洗后 11/11。
审计 P4/P8 REFUTED 是审计陈述失准而卡片正确（0x5c152b 确实 UNKNOWN；四址确实 BSS 无运行期值）；P10 是交付件真实瑕疵，已由主会话清除两个反引号字节并复算通过。

## 门禁与四件套
check_disc exit 1，2 FAIL：C16 348/350 缺 12/12 字节，C16b 27 unpinned（首 8 id 416..423）；C11 12 claims-none；C19/C20 绿，V657 未回退。
四件套 R14 2.443、台账 §1493、LEAD_LOCK ZZ、看板 R295E 写回；归档最早两段 R293AA/R293AB 至 BOARD_ARCHIVE；wx 独占备份 + 旧 sha/CR 断言 + 回读校验完成；五项 CR 1081/337/137/0/2952 全绿，看板 243 行。
未取得：0x5c152b 的 ebx 跨函数定义与四槽运行期值；后者留 win-main 动态节点。
