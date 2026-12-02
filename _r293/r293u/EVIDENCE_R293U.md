# R293U 证据：ConvertClass 56 清理槽全表 + 索引式 +0x38 语义

本轮代号 R293U，静态本体主攻。所有数字先实测再填。EXE sha256 = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476；insn.tsv 1392706 行严格升序；symbols.json 988 类 / 954 distinct vtable_va（含 0x7e5358 -> ConvertClass）。

## 两个游戏代码问题与判据
问一：0x490490 清理窗口内 56 个 ff10/ff12 间接调用各自来自哪些 this 字段，能否落到具体类？
判据：逐调用回溯 ecx 字段加载、eax/edx vptr 加载、写回清零；若构造/调用链存在 vtable 立即数写入这些字段则可定名，否则只能定对象族。
问二：0x59d510 的 8b4c1138 [ecx+edx+0x38] 与 8b4838 [eax+0x38] 是否同义？
判据：索引式的 base/index 来源、scale、后随比较寄存器零源；若同字段同判空链则同义，若比较对象/零源不同或索引跨元素则不同。

## 实测结论
### 问一：56 槽属 ConvertClass 成员对象家族，pointee 类静态不可判
- 0x490490 入口 0x490490（push esi），首 ret 0x490b8a，630 条；窗口 0x4904a6..0x4908c8 有 56 个 ff10/ff12 调用，ff10 28 / ff12 28，全部 disp0。
- 56 处统一链：mov ecx,[esi+disp] -> cmp ecx,edi -> je -> mov eax|edx,[ecx] -> push 1 -> call [reg] -> mov [esi+disp],edi。
- 56 个 disp 互异，范围 0x0c..0xe8 步长 4，含 0x38、不含 0x178。构造 0x48e740 在扫描窗口内写 95 个不同 esi 字段位移（102 次存储，范围 0x0c..0x184；若把 [esi] vptr 计为字段，Card A 报 96 属混合口径），56 个清理槽全部由 ebx 零初始化。
- 0x48e93b mov [esi],0x7e5358（ConvertClass）；0x48e955 push 0x100，0x48e95f mov [esi+0x178],eax。该 push 缓冲区字段不属于 56 调用字段源。
- 结论：56 槽归 ConvertClass 对象布局的成员指针槽；无 vtable 立即数或构造链接写入这些槽，pointee 具体类静态不可判。运行期类型/间接落点须 win-main。

### 问二：索引式与标量式同读偏移 0x38 但语义不同
- 0x59d510 入口 0x59d510，首 ret 0x59e533，1008 条；原始字节 0x59e2ea = 8b4c1138，0x59e2f2 = 8b4838。
- 索引式 ModRM/SIB：base=ecx，index=edx，scale=1，disp=0x38；ecx 来自 0x59e2e5 shl ecx,4 的算术链，edx 来自 0x59e2c2 mov edx,[0xabed10] 全局运行值，区间无 edx 写。
- 0x59e2ee cmp ecx,esi；esi 来自 0x59e29e mov esi,[ebx+0x308]，不是零证明。因此索引式后随比较不是 vptr 判空。
- 标量式 0x59e2f2 mov ecx,[eax+0x38]，0x59e2f5 cmp ecx,edi，edi 由 0x59e2e8 xor edi,edi 清零，是严格 vptr 判空；0x59e2f7 je 0x59e301。
- 两条链无 ff /2 间接调用；0x59e2c0..0x59e330 唯一直接 call 为 0x59e30f -> 0x578290。scale=1 且 index 为全局运行值，数组元素步长语义静态不可判；只确认同偏移 0x38 读取与不同有效地址来源。

## 统计口径与审计订正
- Card A：42 PASS / 0 FAIL；Card B：55 PASS / 0 FAIL。
- task 1198 Card A，hy4flash-free/exec，申请 80 轮，实跑 31 轮，无 OVERTIME，交付 cardA.py/cardA.txt。
- task 1199 Card B，hy4flash-free/exec，申请 80 轮，实跑 33 轮，标记 OVERTIME（9.77 min vs 8 min budget），交付 cardB.py/cardB.txt。
- task 1200 Audit，deepseek-v4.1-flash/audit，申请 50 轮，实跑 27 轮，标记 OVERTIME（9.48 min vs 8 min budget），交付 audit/audit.txt，总体 FAIL。
- 审计核心：Card B strict_sib=13 与自身严格定义不符；4 条明显违例（5a1ae4/5a1b95/5a1c2a 加载 edx 却 test ecx，5a1efc cmp eax,[esp+0x1c]），按同寄存器+零源严格定义应为 9（49e56c/58e070/58ec8c/58f1c0/59bdad/59caae/59cc17/59db53/5a1013）。
- 主会话 lead_recalc.py 57 PASS / 0 FAIL：复现 Card B 口径 strict_sib=13 与审计修正口径 9；sib 候选 30、标量 8b4e38 总数 77、严格标量 16 均实测成立。Card A 的 constructor 96 属把 [esi] vptr 计入字段的混合口径，主会话实测独立 member 位移 95。
- 门禁 check_disc.py exit 0；无孤儿进程；所有本轮脚本/证据卡面零反引号、CR=0。

## 产物
- _r293/r293u/cardA/cardA.py + cardA.txt
- _r293/r293u/cardB/cardB.py + cardB.txt
- _r293/r293u/audit/audit.txt
- _r293/r293u/lead_recalc.py + lead_recalc.txt + lead_recalc_stdout.txt
- lead/next_re_20261117_r14/_cards/r293u_cardA.md + r293u_cardB.md + r293u_audit.md
