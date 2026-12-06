# R305 静态本体证据 — setter 间接进入普查与描述符游标 gate 数据流

## 0 开局问题与判据

承接 R304 未取得项（LEAD_LOCK ZZZZZ）。

问题 A：0x7cf768（0x3f8 受限 setter）零直接 E8 调用、fall-through 已被 0x7cf767 的 c3 证伪；它是否经寄存器间接 call/jmp 从 0xb78b94/98/9c 描述符表进入，还是仅作为函数体引用存在而无静态可发现的入口。H1：至少一个间接 call/jmp 站点在同函数体内把立即数 0x7cf768 装入目标寄存器，或把该常量作为回调存入描述符表。H2：不存在此类间接路径，setter 仅能以无法表示为精确立即数 0x7cf768 的计算地址到达。判据：全 TSV 一次性普查含 0x7cf768 立即数的行、该立即数装入寄存器所在函数体内的间接 call/jmp、描述符全局 0xb78b94/98/9c 相关回调常量存储，以及 PE 字节锚点。

问题 B：0x7cfbdb 的 cmp ebx,eax gate 中 ebx 的静态来源，以及 0x7cfbb4/0x7cfbd0 两处 cmp dword [ebx+8],0 所测对象。H1：ebx 来自描述符表字段或已知全局，且两处 [ebx+8] 比较测试同一描述符状态。H2：ebx 为调用方传入指针或更早的局部计算值，两处比较针对不同对象。判据：0x7cfbdb 之前最后一次 ebx 写入及回溯链、两处比较的 PE 字节与后续 jcc 目标、gate 所在函数边界。

语料：_r281_lead/insn.tsv（1,392,706 行，sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e）与 ra2bench/gamemd.exe（sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，ImageBase 0x400000）。全轮仅流式 TSV 与小窗 PE 读；未启动 gamemd.exe，未对整段 .text 开 detail 反汇编。

## 1 执行卡与交付

| 卡 | 任务号 | 模型 | 实际轮次 | 产物 | 判词 |
|---|---|---|---|---|---|
| A | 1533 | work/cn:hy4flash-free | 10 轮 / 363 秒（申请 80，无 OVERTIME） | _r305/cardA/{evidence.py,result.txt,SUMMARY_A.md} | H2 |
| B | 1534 | work/cn:hy4flash-free | 25 轮 / 229 秒（申请 80，无 OVERTIME） | _r305/cardB/{evidence.py,result.txt,SUMMARY_B.md} | H1 |
| Audit | 1535 | work/cn:deepseek-v4.1-flash | 运行中未回收最终状态（申请 50） | _r305/audit/{audit_r305.py,audit_out.txt} | 最终 10 PASS + 1 INF(A4)，B4 PASS/H1 |

result.txt 整文件 sha256：A=956547fd59193e3eee3a4005f3b4f0197368ed3024ca5afcf7d31884ffd43372（111022 B），B=953dca5831804d4dac07cf1ee7cca49ee6390945dede2e567c964d4380cc9106（26256 B）。审计输出 audit_out.txt 最终整文件 sha256 b151878aa0a8c50a14f442ebfcecf4581d38ac9a6f6f69c1342c05eb99ab7eaa（21857 B）。A 的 result.txt 末行自哈希为 body-prefix 值 b8a20bdc…，本轮钉卡使用整文件值。三张卡面与两份执行卡摘要均全 LF、零 CR、零反引号。

## 2 问题 A：零间接路径，H2 成立

全 TSV 一次性普查结果：

- 含精确操作数 token 0x7cf768（含十进制等值形式 20956904）的行：**0**。
- 把立即数 0x7cf768 装入任何寄存器的行：**0**。因此"立即数装入寄存器后由同体间接 call/jmp 分派"的 H1 路径在语料中不存在，立即数站点表为空。
- 间接寄存器 call/jmp 行：A 卡按严格口径报 3800 条。即使这些间接站点存在，也没有任何一条能与 0x7cf768 立即数建立同函数体关联，因为该立即数全语料零出现。
- 描述符全局 0xb78b94/0xb78b98/0xb78b9c 相关、立即数为 0x7cf768 或已知回调常量 0x7c8d20 的存储：0x7cf768 **0** 处；0x7c8d20 的历史命中与本次 setter 无关。回调表注入假设对 setter 被排除。

PE 字节锚点：0x7cf767 = c3；0x7cf768 起 4 字节 = 8b442404；0x7cfbdf 起 5 字节 = e838020000，均与 TSV 解码一致。伪目标 0x7cf769 的立即数装入行 0、间接关联 0。H2 成立，H1 被反驳。

严格表述：静态字节证据只排除了"0x7cf768 作为精确立即数出现在装入或存储指令中"这一整类路径。不能排除通过算术计算得到该地址、或运行期由 win-main 动态落点决定的进入方式；后者不在本轮静态口径内。

## 3 问题 B：ebx 是 0xb78b98 表基派生的描述符游标，H1 成立

0x7cfb13 函数入口起的完整 ebx 数据流（TSV 解码 + PE 字节双重核验）：

- 0x7cfb1e `8b15988bb700` mov edx, dword ptr [0xb78b98] —— 表基地址装入 edx。
- 0x7cfb63 `a18c8bb700` mov eax, dword ptr [0xb78b8c] —— 另一路游标起点装入 eax。
- 0x7cfb68 `8bd8` mov ebx, eax —— 第一路游标初始化。
- 0x7cfb8f `8bda` mov ebx, edx —— 第二路游标从表基初始化。
- 0x7cfba6 / 0x7cfbba / 0x7cfbd6 `83c314` add ebx, 0x14 —— 以 0x14 字节步长推进描述符。
- 0x7cfbc7 `8bda` mov ebx, edx —— gate 前最后一次从表基重置 ebx。
- 0x7cfbdb `3bd8` cmp ebx, eax；0x7cfbdd `750e` jne 0x7cfbed；0x7cfbdf `e838020000` call 0x7cfe1c。

两处 [ebx+8] 比较与分支：

- 0x7cfbb4 `837b0800` cmp dword ptr [ebx+8], 0；0x7cfbb8 `7508` jne 0x7cfbc2；不跳则 0x7cfbba add ebx,0x14 跳过该描述符。
- 0x7cfbd0 `837b0800` cmp dword ptr [ebx+8], 0；0x7cfbd4 `7505` jne 0x7cfbdb；不跳则 0x7cfbd6 add ebx,0x14，使 ebx 与 eax 不等而在 0x7cfbdd 跳走。

因此两处比较均测试同一描述符表的 +8 字段：非零才保留游标并进入后续 gate；为零则游标前进 0x14 并被 gate 排除。两个比较与 gate 同处 0x7cfb13 函数内，0x7cfbb4 到 0x7cfbdf 之间无 ret。ebx 在 0x7cfb24 push ebx 保存、0x7cfb19 pop ebx 恢复（恢复点 0x7cfe19），函数边界完整。H1 成立。

严格表述：静态字节证明的是"ebx 的每条赋值路径都源自 0xb78b98 表基或 0xb78b8c 游标，按 0x14 步长推进，gate 前最后一次写入为 0x7cfbc7 mov ebx,edx"，不推断运行期描述符数量、字段值或对象身份。

## 4 主会话独立复算与规则 D

- _r305/lead/lead_recompute.py 单次流式复算 **20/20 PASS**：含两语料 sha256、行计数 1392706、PE 五处字节锚点（0x7cf767 c3 / 0x7cf768 8b442404 / 0x7cfbdb 3bd8 / 0x7cfbdd 750e / 0x7cfbdf e838020000）、直接 call census（0x7cf768=0、0x7d0f45=3 且地址为 0x7c9745/0x7daaba/0x7daae2、0x7cfe1c=1 位于 0x7cfbdf）、三处伪目标零命中、立即数 0x7cf768 零出现、两处 cmp [ebx+8] 字节、gate 前 ebx 写入存在。
- 主会话额外独立验证：从 PE 直接读 0x7cfb1e=8b15988bb700、0x7cfb8f/0x7cfbc7=8bda、0x7cfbd6=83c314、0x7cfbb8=7508、0x7cfbd4=7505、0x7cfbdd=750e；按 rel8 计算三个分支目标分别为 0x7cfbc2、0x7cfbdb、0x7cfbed，与 executor 完全一致。
- 审计员 #1535 输出 11 个标签：A1/A2/A3/A5/A6/B1/B2/B3/B5 共 9 项 PASS，A4 为 INF（0 立即数装入，无真值可判，主会话独立确认为 0），B4 为 FAIL。审计初版 B4 判 H2 是因其回溯脚本在 `add ebx,0x14` 处停止；审计最终自订正为 PASS/H1（global_terminators 0x7cfb1e:edx,[0xb78b98]），与主会话规则 D 一致。card A 另指出调度卡中十进制 20956904 与 0x7cf768 不等价（正确值 8189800），脚本同时检索了两值，零命中结论不受影响。
- 主会话按规则 D 写 _r305/lead/ruleD_recompute.py 独立复算全部标签：**13/13 PASS**。B4 订正依据：gate 前 ebx 写序列为 0x7cfba6/0x7cfbba/0x7cfbd6 add ebx,0x14 与 0x7cfb8f/0x7cfbc7 mov ebx,edx；edx 源自 0x7cfb1e mov edx,[0xb78b98]，另一路 0x7cfb63 mov eax,[0xb78b8c] 与 0x7cfb68 mov ebx,eax。完整切片同时覆盖表基和游标，H1 成立，审计 B4 FAIL 被反驳且不改变执行卡判词。

## 5 未取得与边界

- setter 0x7cf768 的实际进入机制仍未定位：直接 E8 调用为 0、fall-through 已排除、精确立即数装入/存储为 0。剩余可能（算术计算地址、运行期动态落点）静态字节无法区分，需 win-main 动态取证或新的静态线索。
- 描述符 +8 字段的语义（是否为占用标志、容量或状态）仅能确认其作为 gate 过滤条件，具体对象身份留 win-main。
- 审计员 #1535 在 50 轮上限内未由 wait 回收最终状态；已产出的 audit_r305.py 与 audit_out.txt 最终自订正 B4 PASS/H1，主会话规则 D 13/13 PASS 独立复算一致。executor #1533/#1534 均无 OVERTIME；审计是否存在 OVERTIME 无法从现有产物确认，如实记为未回收。
