# R323 静态本体证据：调用者归属与虚表消费链

## 待回答问题与区分判据

Q1（卡 A）：12 字节记录表的两个键查找助手 0x7d4b92 与 0x7d5a2e，其三个调用点是否共享同一拥有者，能否静态确认偏移 0 和 4 是两个键字段。判据 H1 要求三调用体都出现同一表基址 0x87cba0 和计数 0x87cba4，并在记录布局中使用 +0/+4；任一缺失即 H2。

Q2（卡 B）：0x7ed94c 虚表数组在哪里被消费，三个 0x140 分配承载的是 WIN32_FIND_DATAA 记录还是指针数组。判据 H1 要求调用链内出现虚表派生间接调用，并且 0x140 缓冲区与 WIN32_FIND_DATAA 写入链有具体绑定；仅初始化而无消费或无绑定即 H2。

## 语料完整性

- gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476。
- _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1,392,706 行。
- out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688。
- 所有 PE 读取均按节区边界有界读取，未启动 gamemd.exe，未对整段 .text 开 detail 反汇编。

## Q1：判词 H2

- 0x7d4b92 的 E8 入边来自 0x7d48bd 和 0x7d4a7b；0x7d5a2e 的 E8 入边来自 0x7d5903。伪地址 0x7d4b93 与 0x7d5a2f 的精确 token 命中与直接入边均为 0。
- 三个 strict body 起点分别为 0x7d482c、0x7d4975、0x7d58f0。0x7d482c 体含 0x87cba0 两次和 0x87cba4 一次；0x7d4975 与 0x7d58f0 体均不含 0x87cba0 或 0x87cba4，而分别含 0x87cb98/0x87cb9c 各两次。
- 精确 operand-token 全表计数：0x87cb98=4，0x87cb9c=4，0x87cba0=2，0x87cba4=3；伪邻位 0x87cb99、0x87cb9d、0x87cba1、0x87cba5 均为 0。
- 0x7d4975 体无 [eax+4] 或 [edx+4] 的 +4 键访问；唯一 [eax] 形态是 0x7d49f2 的 and dword ptr [eax], 0，不满足键字段判据。因此不能把偏移 0 和 4 确认为跨调用者共享的两个键字段。
- 结论范围：R322 对 12 字节步长和助手内部键偏移的判定保持不变；本轮新增结论是“单一拥有者”和“跨调用者键字段命名”不能由现有静态证据推出。

## Q2：判词 H1（限静态窄判词）

- 0x7ed94c 精确 token 命中 1 条：0x595cf4 mov dword ptr [esp+0x18], 0x7ed94c。0x7ed92c 命中 4 条：0x595f89、0x5ad436、0x5ad486、0x5ada08。伪地址 0x7ed94d 命中 0。0x595ce0 的唯一直接 E8 入边来自 0x596274。
- 虚表消费位于 0x595ce0 体自身，且由唯一调用者 0x596274 可达：0x595d5f call dword ptr [eax+8]，eax 来自 [esp+0x20]；0x595dc2 call dword ptr [edx+8]，edx 来自 [esp+0x18]，该槽在 0x595cf4 被写入 0x7ed94c；0x595f5f call dword ptr [eax+8] 位于基类 vptr 0x7ed92c 的清理路径。
- PE 有界读取的虚表原始槽位：0x7ed94c 的 +8 槽为 0x5aca60，0x7ed92c 的 +8 槽也为 0x5aca60；symbols.json 的类映射同样给出该 vfunc。
- 三个 push 0x140 点为 0x595d04、0x595d78、0x595ddb，后接 0x7c8e17。0x595d1c push 0x82bb0c（rmcache\\*.mmp）与 0x595d21 call [0x7e1208] 表明首个缓冲区传给 FindFirstFileA；0x595d82 加载 0x7e120c，后续缓冲区传给 FindNextFileA。
- 返回指针在 0x595d75 和 0x595dd8 写入 [ecx+eax*4]，随后从该数组取回并读取 +4、+8、+0xc、+0x10、+0x14、+0x18 等字段，另有 0x595f26/0x595f73 的 [ecx+eax*4-4] 搬移。因此 0x140 缓冲区是 WIN32_FIND_DATAA 记录缓冲区，指针数组为另一路分配。
- 调用者 0x596274 所在体的五个间接调用为两个 IAT/全局对象派生调用和三个 IAT 调用，均非从 0x7ed94c 数组取 vptr，故虚表消费不能归给 caller 的间接 call。

## 子代理与主会复算

- 免费执行卡 1926（R323A_KEYOWNER，magpie-anthropic/work/cn:hy4flash-free，申请 80 轮）：实际 20 轮，3.98 分钟，wait 按 2 分钟预算标记 OVERTIME，交付 _r323/cardA/result.txt、SUMMARY_A.md；执行脚本已被子代理重命名，最终文件未保留，判词 H2。
- 免费执行卡 1927（R323B_VPTRCALL，同模型，申请 80 轮）：实际 38 轮，6.97 分钟，wait 按 2 分钟预算标记 OVERTIME，交付 _r323/cardB/evidence.py、result.txt、SUMMARY_B.md，判词 H1。
- 免费审计卡 1928（R323_AUDIT，同模型，申请 80 轮）：实际 29 轮，6.32 分钟，wait 按 2 分钟预算标记 OVERTIME，交付 _r323/audit/audit.py、audit_out.txt；C1 至 C8 全 PASS。
- 主会规则 D：_r323/lead/final_recompute.py 单遍读取 1,392,706 行，并有界读取 PE 与 symbols.json，输出 ruleD_final.json；36 项检查 PASS、0 FAIL。主会依据原始行订正两处展示口径：0x7d4a7b 实际调用 0x7d4b92 而非 0x7d5a2e；vtable call 的 +8 偏移对应 vfunc 数组下标 1，且已用 PE 原始槽位复核。
- 全程未启动 gamemd.exe，未做动态取证，未改门禁或 FACT_INDEX，收口时无孤儿取证进程。

## 复算命令

python3 /home/t628/projects/ra2-campaign-forge/_r323/lead/final_recompute.py
