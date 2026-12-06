# R300K 静态本体证据 — 回调槽安装器与分发调用协议

## 0 开局问题与判据

承接 R300J 未取得项。

问题 A：0x7d06be 是否把回调指针安装到全局 0xb782c8，其中 0x7cd9f5 与 0x7cda56 是否为固定索引 9 的临界区加锁或解锁，旧值是否返回。H1：这是标志或报告辅助路径，临界区调用与全局写入无关。H2：函数先加锁、保存旧全局、写入参数、解锁并返回旧值，因此 0xb782c8 是回调槽而不是普通标志。判据：全局与槽数组 token 单遍普查、严格 ret 界体、IAT 导入解析、PE 与 TSV 字节互证及伪目标负控。

问题 B：三个 0x7d06e8 分发调用点是否共享同一注册协议，0x7c8e17 转发桩是否形成第二个返回指针消费者。H1：三调用点参数形状相同，转发桩保存返回指针。H2：三调用点参数形状不同且转发桩只把字面量 1 与转发 dword 交给 0x7c9442，自身不消费返回指针。判据：原始 E8 rel32 入边普查、严格 ret 界体、调用点参数形状比较、2832 个直接调用者的逐体窗口统计及字节锚点。

语料：_r281_lead/insn.tsv（1,392,706 行，sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e）；ra2bench/gamemd.exe（sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，ImageBase 0x400000）。全程仅流式 TSV 与有界 PE 读；未启动 gamemd.exe，未对整段 .text 开 detail 反汇编，无孤儿取证脚本。

## 1 执行卡与交付

| 卡 | 任务号 | 模型 | 实际轮次 | 产物 | 判词 |
|---|---|---|---|---|---|
| A | 1794 | work/cn:hy4flash-free | 10 轮 / 447 秒（申请 80，无 OVERTIME；卡面实际自报 6 轮） | _r300k/cardA/{result.txt,SUMMARY_A.md} | VERDICT A H2 |
| B | 1795 | work/cn:hy4flash-free | 36 轮 / 466 秒（申请 80，无 OVERTIME；卡面实际自报 16 轮） | _r300k/cardB/{result.txt,SUMMARY_B.md} | VERDICT B H2 |
| AUD | 1796 | work/cn:hy4flash-free | 10 轮（卡面 ACTUAL_TURNS=10，wait 命令超过 600 秒转入后台） | _r300k/audit/audit_out.txt | B0/A1/A2/A3/B2/B3 PASS；A4/B1/B4 FAIL 经主会复算为审计脚本自身缺陷 |

result.txt 整文件 sha256：A=a627a26efcd12bd131eb56170c51b6835091ca328d67046fddce9529865c392d（10224 B），B=9fca0f8ccfe0935c61e68606952cda56b269ad61007ccff5d96c48809dbba71e（13311334 B）。audit_out.txt sha256=91383727d03e39120904d3951ca8b535ef0ee56e4e9300516c6a926fab5dbd90（1913 B）。四份执行与审计文本均 LF、CR=0、反引号=0。

## 2 问题 A：槽安装器判 H2

全语料单遍精确 token 普查得到：0xb782c8 四命中，地址为 0x7d06ca、0x7d06d2、0x7d06e2、0x7d06e8；唯一写入是 0x7d06d2 的 a3c882b700 mov dword ptr [0xb782c8],eax。伪 token 0xb782c9 零命中。槽数组 0x87c2a8 四命中，地址为 0x7cd991、0x7cd9fc、0x7cda04、0x7cda5c；伪 token 0x87c2a9 零命中。故 0xb782c8 的写入者仍唯一，且写入点位于 0x7d06be 安装器严格体。

0x7d06be 严格 ret 界体为 13 行，止于 0x7d06e1 的 c3。关键序列为 push esi；push 9；call 0x7cd9f5；mov eax,[esp+0xc]；mov esi,[0xb782c8]；push 9；mov [0xb782c8],eax；call 0x7cda56；pop ecx；mov eax,esi；pop ecx；pop esi；ret。因两次 push 与两次 pop 相互抵消，mov eax,[esp+0xc] 取到的是进入函数时的 [esp+4] 原参数；esi 保存旧全局，最后 mov eax,esi 返回旧值。0x7cd9f5 严格体 37 行，0x7cda56 严格体 7 行；后者含 ff3485a8c28700 push dword ptr [eax*4+0x87c2a8]，其 eax 来自 [ebp+8]，即被压入的索引 9。

PE 导入表把 0x7e11f4、0x7e11e8、0x7e11ec 解析为 KERNEL32.dll 的 InitializeCriticalSection、EnterCriticalSection、LeaveCriticalSection；对应 PE 字节分别为 ff15f4117e00、ff15e8117e00、ff15ec117e00。0x7cd9f5 中索引 9 的槽为空时调用 0x7c9430 分配 0x18 字节并在失败路径调用 0x7cd917 报告；非空时调用 0x7cda4b 的 EnterCriticalSection 路径。0x7cda56 则是 LeaveCriticalSection 包装。结论：安装器在固定索引 9 的临界区保护下替换 0xb782c8 并返回旧值，H2 成立；不声称运行期回调身份、指针值或锁成功。

## 3 问题 B：调用协议与转发桩判 H2

原始 E8 rel32 单遍入边普查：到 0x7d06e8 恰三条，来自 0x7c9461 的 e882720000、0x7d1063 的 e880f6ffff、0x7d33df 的 e804d3ffff；到 0x7c9442 恰两条，来自 0x7c8e1d 与 0x7c943a；到 0x7c8e17 为 2832 条。伪目标 0x7d06e9、0x7c9443、0x7c8e18 均零入边；安装器 0x7d06be 零直接 E8 入边，0x7cd9f5 55 条，0x7cda56 71 条。

三个分发调用点的最近两条寄存器压栈形状为：0x7c9461 处两条 dword ptr [esp+4]，0x7d1063 处一条 esi，0x7d33df 处一条 esi。主会话规则 D 进一步从各调用点所在 ret 界体复算，得到同样的两元或一元形状，故十四个字符串总线不是单一共享注册协议。调用后三处均为 test eax,eax，但分支去向不同。0x7c8e17 严格体为 6 行 14 字节，push 1、push [esp+8]、call 0x7c9442、pop ecx、pop ecx、ret，体内零 eax 使用与零内存存储，故 H1 的转发桩保存返回指针被否。

需要注意卡面 B 报告中一处措辞：2832 个调用者窗口中有 1 个调用点之后的 eax 存储，但该存储属于调用者自身的 0x7d2eb2 与 0x7d2efa 两条调用链，并不在 0x7c8e17 严格体内；转发桩自身仍未消费返回指针。该事实不改变 H2 判词。动态分配结果与回调身份仍归 win-main。

## 4 复算与审计处理

主会话规则 D 脚本 _r300k/lead/lead_recompute.py 单遍复算 65 项全部 PASS，涵盖 TSV/PE 哈希与行数、ImageBase、两个全局的 token 计数与地址、写者唯一性、E8 入边、三个 IAT 名、严格体行数、PE 字节锚点、+1 负控及三调用点压栈形状。审计输出 _r300k/audit/audit_out.txt 中 B0、A1、A2、A3、B2、B3 PASS；A4、B1、B4 FAIL 经主会话脚本审计复算 5/5 PASS 判定为审计脚本自身缺陷：目标字典用小写十六进制字符串而查找键加 0x 前缀导致所有 E8 计数为零，+1 负控字典键与实际控制不一致，调用点 push 窗口放宽到 0x100 引入 0x7c941f 跨函数记录。审计员随后把 A1 从 FAIL 自订正为 PASS，但其 E8 与负控自检仍未闭合；这些标签一律不作为证据采信。所有审计员结论均由主会话复算后才采信。

轮次说明以 re-tool wait_subagents 返回为准：#1794 10 轮、#1795 36 轮、#1796 卡面 ACTUAL_TURNS=10 且 wait 命令超时转入后台。无 OVERTIME 注记出现在 #1794 与 #1795；#1796 的 wait 超时代价为 600 秒工具超时，不等同于子代理 OVERTIME 文本。收口前 check_disc.py 复测 rc=1，仍仅 C16 与 C16b 两处 FAIL，C16b unpinned 实测 128。
