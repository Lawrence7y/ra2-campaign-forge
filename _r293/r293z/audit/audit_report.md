# R293Z 跨家族只读审计报告（家族 deepseek，角色 audit）

审计对象：卡 A（_r293/r293z/cardA）、卡 B（_r293/r293z/cardB）、主会话复算（_r293/r293z/lead_recalc.py）
审计者：R17 子代理，deepseek 家族，只读复核（未写入任何托管文件，未启动 gamemd.exe）
产物：本文件 + verdict.json（同目录）

## 0. 证据基线与文件指纹（独立复算）

| 对象 | 实测 sha256 | 与卡一致 |
| --- | --- | --- |
| ra2bench/gamemd.exe | 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 | 是 |
| _r281_lead/insn.tsv | 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e | 与卡 A summary 一致 |
| lead/next_re_20261117_r14/check_disc.py | 2aa53930f5d1ca9dec8838ec29de6a232bdc5e65f544000cb40ae90db5276019 | 是（与调度卡给值一致） |
| _r293/r293z/cardA/summary.json | c23f48810561a628f6bf5f279d737801b6723d3be1f8c5c095830fc153af7737 | — |
| _r293/r293z/cardA/report.txt | 672267d430fff1135c7b6e132e263e05800f7734b50426e4738fe527f06cebf0 | （603 行） |
| _r293/r293z/cardB/summary.json | 3c1ab6870e3bfef098dcb2fc5759cb238afd1ded0b736e8acd5e30bd502e09d6 | — |
| _r293/r293z/cardB/EVIDENCE_R293Z_B.md | 6575a537cd4060b526c5ea68364d0095282a27395fa93b6f190f609d96468531 | （213 行） |
| _r293/r293z/lead_recalc.py | 7cfb2d873db087e594d0860580ad333e7cf3c27eaced7aeeb2032880d451ef63 | （52 行） |
| _r293/r293z/lead_recalc.txt | 8dd2ebe0ee261d7bf237f5e50369e1d65ad6e4081ea7df5ffe7edc60c8c950d8 | （20 行） |

insn.tsv 行数实测 1392706，短行（字段不足 4）0 条，与调度卡权威值一致。
lead_recalc.py 直接重跑：SUMMARY PASS=19 FAIL=0，退出码 0（与 lead_recalc.txt 逐行一致，我逐条比对无差异）。
check_disc.py 独立重跑：exit=1，FAIL 行数 1，全文仅 C16b 一条 FAIL。

## 1. 卡 A 审计（A1..A4）

### A1 分配器 0x7c8e17 直接 call 数 2832 + 1 条子串命中为 0x7c8e17 入口行 push 1 —— CONFIRMED

独立复算（流式单遍扫描 insn.tsv，不常驻全文）：

- 字段 3 == call 且字段 4 == 0x7c8e17：2832 条。
- 含子串 7c8e17 的 TSV 行：2833 条。
- 唯一非 call 命中的原文（第 1357842 行）：7c8e17 TAB 6a01 TAB push TAB 1，即 0x7c8e17 函数入口第一条指令 push 1。
- 差额 2833 - 2832 = 1，与卡 A 的 text_hits=2833 / direct_calls=2832 / body_hits=1 三项自洽。
- 补强：全 TSV 含子串 58bdc0 的行仅 5 行，其中 call 4 行，另 1 行即 ctor 入口本身，说明该 TSV 的表示法不会产生额外的伪命中，上述 1 条差额解释成立。

复算最小命令：
awk -F'\t' '$3=="call" && $4=="0x7c8e17"{c++} END{print c}' _r281_lead/insn.tsv ; grep -c 7c8e17 _r281_lead/insn.tsv ; grep -n 7c8e17 _r281_lead/insn.tsv | grep -v call

### A2 四个 ctor 调用点与 rel32 解码 —— CONFIRMED

实测（字段 3==call 且字段 4==0x58bdc0）恰好 4 条，地址与原始字节：

| 调用点 VA | 原始字节 | rel32 解码 = VA+5+signed32 |
| --- | --- | --- |
| 0x578ea7 | e8142f0100 | 0x58bdc0 |
| 0x57a109 | e8b21c0100 | 0x58bdc0 |
| 0x5856ff | e8bc660000 | 0x58bdc0 |
| 0x585d4e | e86d600000 | 0x58bdc0 |

四组独立手算：
0x578ea7 + 5 + 0x00012f14 = 0x578eac + 0x12f14 = 0x58bdc0；
0x57a109 + 5 + 0x00011cb2 = 0x57a10e + 0x11cb2 = 0x58bdc0；
0x5856ff + 5 + 0x000066bc = 0x585704 + 0x66bc = 0x58bdc0；
0x585d4e + 5 + 0x0000606d = 0x585d53 + 0x606d = 0x58bdc0。
集合等于 {0x578ea7, 0x57a109, 0x5856ff, 0x585d4e}，无第五个直达调用者。

### A3 尺寸链 = 0x50 * dim^2，dim 全局 0x89c2dc —— CONFIRMED（含一处表述精度修正）

四处分配点前 12 条指令窗口逐一实读，形态完全一致（以 0x578e8b 为例原文）：

    578e7b  8b35dcc28900  mov  esi, dword ptr [0x89c2dc]
    578e81  0faff6        imul esi, esi
    578e84  8d04b6        lea  eax, [esi + esi*4]
    578e87  c1e004        shl  eax, 4
    578e8a  50            push eax
    578e8b  e887ff2400    call 0x7c8e17

另三处同构：
0x57a0e1/0x57a0e7/0x57a0ea/0x57a0ed/0x57a0f0 -> call 0x57a0f1；
0x5856d3/0x5856d9/0x5856dc/0x5856df/0x5856e2 -> call 0x5856e3；
0x585d0c 起 mov edi,[0x89c2dc] / imul edi,edi，到 0x585d2b lea eax,[edi+edi*4] / 0x585d2e shl eax,4 / 0x585d31 push eax -> call 0x585d32。
（第四处把 dim 先装入 edi，其余三处装入 esi，代数链相同。）

代数：dim * dim = dim^2；lea eax,[x + x*4] = 5x；shl eax,4 = 16 倍；故 size = dim^2 * 5 * 16 = dim^2 * 80 = 0x50 * dim^2。dim 全局地址实测均为 0x89c2dc（四处窗口内 mov 的绝对地址字节 dcc28900 = 0x0089c2dc）。
分配器自身把该值作为 HeapAlloc 的 dwBytes 透传（0x7c8e17 push 1；0x7c8e19 push [esp+8]；0x7c8e1d call 0x7c9442；0x7c9442 -> 0x7c946e 小对象路径，0x7c94a4 add esi,0xf / and esi,0xfffffff0 对齐后 push esi / 0x7c94ab push 0 / 0x7c94ad push [0xb78b9c] / 0x7c94b3 call [0x7e1278]）。0x7e1278 经 PE 导入表解析为 KERNEL32.dll!HeapAlloc（同表 0x7e127c = HeapFree、0x7e1298 = HeapCreate、0x7e12a0 = HeapSize）。

表述精度修正（不改变卡 A 结论，但必须记录）：卡 A 说分配尺寸不是固定 0x50，正确；但四处的实际分配总字节是运行时值 dim^2 * 0x50，单个槽位步长 0x50（0x578eac/0x57a10e/0x585704/0x585d53 均为 add edi/ebx/esi, 0x50）。因此"每元素 0x50 槽位"是静态可证的，"总尺寸等于 0x50"确实不被证。

### A4 分配到 ctor 之间无覆盖 +0x04..+0x07 或 +0x4c..+0x4f 的写 —— CONFIRMED

逐指令枚举四处"分配 call 之后、ctor call 之前"的完整指令序列，每处 10 条，全部为寄存器搬运/比较/分支：

0x578e8b -> 0x578ea7：mov ebp,eax / add esp,4 / test ebp,ebp / je 0x578eba / lea eax,[esi-1] / mov edi,ebp / test eax,eax / jl 0x578eb2 / lea esi,[eax+1] / mov ecx,edi
0x57a0f1 -> 0x57a109：mov ebx,eax / add esp,4 / test ebx,ebx / je 0x57a11c / dec esi / mov edi,ebx / test esi,esi / jl 0x57a114 / inc esi / mov ecx,edi
0x5856e3 -> 0x5856ff：mov ebp,eax / add esp,4 / test ebp,ebp / je 0x585712 / lea eax,[esi-1] / mov ebx,ebp / test eax,eax / jl 0x58570a / lea esi,[eax+1] / mov ecx,ebx
0x585d32 -> 0x585d4e：mov ebx,eax / add esp,4 / cmp ebx,esi / je 0x585d6a / lea eax,[edi-1] / mov esi,ebx / test eax,eax / jl 0x585d5d / lea ebp,[eax+1] / mov ecx,esi

四处缓冲写指令计数均为 0（无 mov dword/byte/word ptr [reg+off] 形式的目标为对象的写，无 stos/memset 调用）。

灵敏度校验（防止"零命中是因为模式写错"，这是本项的关键）：
- 全 TSV 中以内存为目的操作数的写（mov/c7/or/and/add/sub/inc/dec 且形如 ptr [reg + disp], ...）共 88897 条；
- 其中偏移恰为 +4 的写有 6790 条（样本 0x40132f mov dword ptr [ebp + 4], edx；0x401676 mov dword ptr [eax + 4], 1）；
- 其中偏移恰为 +0x4c 的写有 925 条（样本 0x40385e mov dword ptr [ecx + 0x4c], eax；0x406640 mov dword ptr [ecx + 0x4c], edx）；
- 在这 6790 与 925 条里，落在四个"分配 call 到 ctor call"窗口内的分别是 0 条与 0 条。
即：模式本身确实能命中 +4 与 +0x4c 的写（有数千条正例），窗口内命中为 0 是真实结果，不是模式失灵。
补充：0x578000..0x586000 区间内确有一批 +4/+0x4c 写，但全部落在四个窗口之外（例如 0x57808d 写 [esp+4] 属其它函数，0x581632 写 [esi+4] 在 0x581632，远在窗口之后）。
- ctor 0x58bdc0..0x58be15 自身写入偏移集合实测为 {0x0, 0x2, 0x8, 0xc, 0x10, 0x14, 0x18, 0x1c, 0x20, 0x24, 0x28, 0x2c, 0x30, 0x34, 0x38, 0x3c, 0x40, 0x44..0x4b}，其中 0x04 与 0x4c 不在集合内 —— 即 ctor 不清这两个缺口，与卡 A 的"缺口由静态证据保持未初始化"一致。

额外独立发现（支持卡 A 结论、卡 A 未写）：分配走的是 HeapAlloc 且 dwFlags = 0（0x7c94ab push 0），不带 HEAP_ZERO_MEMORY(0x8)。因此分配返回的缓冲在运行时确实不保证清零，缺口 +0x04..+0x07 与 +0x4c..+0x4f 为未初始化堆内容。这条把卡 A 的"静态未初始化"升级为"运行时语义上也不清零"，是对结论的加强，非反驳。

## 2. 卡 B 审计（B1..B4）

### B1 零 realpath、零 st_ino、零 os.stat，C20 只用 os.path.normpath 字符串比较 —— CONFIRMED（附一处口径澄清）

check_disc.py（sha 2aa5393...6019，1542 行）全文计数实测：

- realpath 出现 0 次；os.path.realpath 0 次；
- st_ino 0 次；st_dev 0 次；os.path.samefile 0 次；
- os.stat 0 次；.stat() 0 次；lstat 0 次；islink 0 次；
- normpath 出现 6 次（词元计数），实际出现在 3 行：1361（C19 指针 vs facts_floors）、1496（C20 gate_runner vs facts_floors）、1504（C20 gate_runner vs 指针）。卡 B 写的"normpath 6"是词元次数，"3 行"是行数，两者不矛盾，但报告用"6"时要说明是词元数，否则会被误读为 6 个比较点。
- abspath 2 次，仅用于定位 ROOT / SELF（第 26、32 行区），不参与 C20 判定。

C20 判定实际是三组相互独立的一致性门：
(a) AST 解析 gate_runner.py 顶层 LEDGER 的 os.path.join 常量对（_c20_ast_ledger，1421..1437）；
(b) 版本目录字面量集合大小必须 == 1（_c20_vdir_literals，1440..1450，判在 1487）；
(c) 1487 之后的 normpath 字符串相等（1496、1504）。
没有任何一道读 inode 或解析符号链接。

卡 B "非 realpath/inode 双校验"的表述成立，但更准确的措辞是"C20 完全没有 realpath/inode 校验"，而不是"双校验不成立/降级"——后者会让人以为原本有、现在弱了。这是措辞层 PARTIAL，实质结论 CONFIRMED。我按实质判 CONFIRMED，措辞问题记入本报告。

C20 三方源文件现态实测（顺带核对卡 B 第 2 节）：
- _r161/gate_runner.py 第 51 行：LEDGER = os.path.join(TIER, 'R17_R131_FACTINDEX_V654', 'FACT_INDEX.tsv')
- _r160/facts_floors.py 第 46 行：EXPECT_CUR = os.path.join(TIER, 'R17_R131_FACTINDEX_V654', 'FACT_INDEX.tsv')
- lead/next_re_20261117_r14/FACT_INDEX_CURRENT.md 第 10 行：相对路径 lead/next_re_20261117_r14/R17_R131_FACTINDEX_V654/FACT_INDEX.tsv
三处均为同一 V654 字符串，故现态 C20 = ok(R17_R131_FACTINDEX_V654)，与门禁输出一致。
实数说明：调度卡给的是 facts_floors 在 _r160，卡 B 未写全路径；check_disc.py 的 C19_FACTS 实为 os.path.join(ROOT, '_r160', 'facts_floors.py')，我已核实文件存在。

### B2 C20 升版顺序绕过是脚本自登记盲区（1409..1415），链接 inode 变化 C20 无感 —— CONFIRMED

原文实读（1409..1415 逐行）：
1409 边界（R182 改诚实，替代 v1 那句"由 D0 与 C19 负责"）：C20 只证三处指向同一绝对路径。
1410 至于"那份是否当前版"，本系统无人覆盖 —— C19 的 (a)(b)(c)、facts_floors 的
1411 D0/D10 都以"指针已声明的那份"为输入做自洽校验；要回答"是不是最新"必须反向枚举
1412 版本目录族，而三份源码对 os.listdir 版本目录的调用次数实测均为 0。故
1413 "建了新版本目录却忘记改指针"是本体系的已知盲区（_r182/r182g D1–D3 沙箱实测：
1414 建一个更高版本号的目录（复制现版台账）但不改任何指针 ⇒ check_disc exit 0、C19 与 C20 均报 ok、零告警），
1415 登记为未取得项，不以 C20 的绿色代表已覆盖。

三个说法逐条实测：
- "os.listdir 对版本目录的调用次数为 0"：check_disc.py 全文 listdir 仅出现 1 次，且在第 1412 行这条注释文本里，无任何可执行 listdir 调用 —— 成立。
  （说明：_r161/gate_runner.py 里有 5 处 listdir，但都在 gate_runner 自己的沙箱镜像逻辑里，check_disc.py 的 C20 从不调用 gate_runner，故不影响本条。）
- "建更高版本目录、不改三处指针 ⇒ 全绿"：静态可推成立。C20 只比较三处已声明路径是否同一字符串（1496、1504）与字面量集合大小（1487），不枚举目录；C19 的期望值来自 facts_floors.EXPECT_CUR（同一 V654），故新建 V655 不被任何判定引用。
- 卡 B 的符号链接/硬链接绕过硬链接实验（反控 C2）记录：symlink inode 2761854 vs 目标 inode 2132489，exit 1，C20 仍 ok，FAIL 仅 C16b。该结论与静态事实严格一致：脚本不读 inode，故 inode 层变化对 C20 完全不可见。
- 我的独立核验口径：这条实验依赖卡 B 的 tmp 沙箱产物（_r293/r293z/cardB/tmp/ 下有 mirror_hardlink 目录与 live_gate*.log），我确认这些产物存在且时间戳与实验序列吻合；但因调度卡要求只读、不重跑沙箱，我对 inode 数值本身不作独立复算，只对"脚本无 inode 读取路径"这一静态前提作独立复算（计数为 0，且 C20 分支的判定变量全部来自字符串与 AST 常量）。故该条判 CONFIRMED，证据分级为"静态前提独立复算 + 沙箱数值采信卡 B"。

风险提示（非 REFUTED，但值得 Lead 知道）：卡 B 的 run_experiments.py 里有一处与 EVIDENCE 文本不一致的实验动作 —— run_experiments.py 中 R129 实验改的是 p15 与 p22 两个产物内容（grepcount 与 rows 两种破坏），而 EVIDENCE 第 6 节文字描述的是"副本内 id31 产物字面串替换"。两种都不是篡改脚本，都能自然触发 R129，结论方向不变；但 EVIDENCE 与脚本对不上的地方，建议 Lead 以 run_experiments.py 的实际动作为准，或要求卡 B 重写该段（本条为流程瑕疵，非结论错误）。

### B3 R128（423..428）与 R129（433..440）分支语义，能否只改副本内容自然触发 FAIL —— CONFIRMED

原文实读：
423 if _hits_none > 0:
424     c11_fail += 1
425     fails.append('C11 id %s claims-none but its product carries %d '
426                  'self-description line(s) for this discipline (R128)'
427                  % (r[0], _hits_none))
428     continue
433 _e_none = r[5].strip()
434 if _e_none not in ('', 'none') and not _e_none.startswith('none'):
435     _ok_none, _det_none = run_expr(r[4].strip(), _e_none)
436     if _ok_none is not True:
437         c11_fail += 1
438         fails.append('C11 id %s claims-none but its check expression no longer holds '
439                      '(%s) :: %s (R129)' % (r[0], _det_none, _e_none[:40]))
440         continue

语义核对（与卡 B 描述一致）：
- 两道口子都在 if not later.startswith('有') 的 claims-none 分支内（第 405 行判定）；
- R128 触发条件：产物文件存在、且其中某行以 DISC_RECHECK 开头、且该行能被正则 \bdiscipline=(\d+)\b 解析出与行号相同的纪律号；命中即 FAIL；
- R129 触发条件：校验式非空、非 none、不以 none 开头，且 run_expr(产物路径, 校验式) 的返回值不是 True；命中即 FAIL；
- 两者都在 FAIL 后 continue，因此该行不会落到第 441 行 c11_unver += 1（不污染"claims-none 计数"），这点卡 B 未强调，但它是 R128/R129 不会破坏 C18 计数口径的前提。

我只读自然触发复算（不写任何文件，全部内存态）：
1) R128 内存探针：取 claims-none 第 1 行（纪律 3，产物 lead/next_re_20261117_r14/R17_R61_FACTINDEX_V58/anchor_check.txt，实测 sha 48e8c66b9e870ac1331920d92c695631812e1d364bb9a57ebf9441e9233b5f89，911 字节）。真产物中 discipline=3 的 DISC_RECHECK 自述行命中 0；在内存中追加一行 DISC_RECHECK discipline=3 ... 后命中 1 ⇒ 第 423 行条件成立 ⇒ 必 FAIL。可自然触发，成立。
2) R129 内存探针：同一行校验式 grep=... 在真产物上命中（True），在空内容上命中 0（False）⇒ 若产物内容被改为不含该正则，第 436 行 _ok_none is not True 成立 ⇒ 必 FAIL。可自然触发，成立。
3) 19 条 claims-none 行的判别力普查（我用 run_expr 的同构实现，真产物 vs 空内容两种输入）：
   真产物上 19/19 为 True，空内容上 0/19 为 True —— 与卡 B 引用的 R129 探测数字一致（卡 B 写"14 条"，是 R129 立条时的历史数字，现态行数已变为 19；卡 B 蒙版应更新，不是结论错误）。
   逐条明细：id 3,4,11,12,13,14,19,21,23,31,32,33 为 grep= 形态；id 15,16,17 为 grepcount=；id 22,26,27,28 为 rows=。

### B4 现态门禁 exit 1 且唯一 FAIL C16b，unpinned 9 > 2，ids 391..398 —— PARTIAL（8 个 id 的表述需要更正）

实测三点，两点成立、一点需更正：

1) exit 1 且唯一 FAIL 为 C16b —— 成立。我独立重跑 python3 lead/next_re_20261117_r14/check_disc.py：exit=1，以两个空格加 FAIL 开头的行恰好 1 条，原文即 C16b。全文无其它 FAIL，C19 与 C20 均为 ok。
2) unpinned 数 9 大于阈值 2 —— 成立，且我按 AST 取 C16_FLOORS（378 键，范围 7..390）、按 ^## 2.(\d+) 实测 R14_COMMON 节数 387，差集 9 个。C16_UNPINNED_MAX 实测 = 2。
3) "ids 是否 391 到 398" —— 不成立/不完整。差集实测为 [391, 392, 393, 394, 395, 396, 397, 398, 399]，共 9 个，含 399。门禁 FAIL 文本只列 8 个，是因为代码第 1111 行用了 repr(_unp16[:8]) 做了 8 元素截断，不是差集只有 8 个。卡 B 第 4 节已正确指出"NOTE 行 unpinned 9 为准、FAIL 文本列 8 个是截断"；调度卡的 B4 表述"ids 是否 391 到 398"沿用了被截断的文本，故判 PARTIAL。
   复算最小命令（一次给全部数字）：
   python3 -c "import ast,re;src=open('lead/next_re_20261117_r14/check_disc.py',encoding='utf-8').read();t=ast.parse(src);f=[ast.literal_eval(n.value) for n in t.body if isinstance(n,ast.Assign) and isinstance(n.targets[0],ast.Name) and n.targets[0].id=='C16_FLOORS'][0];rc=open('lead/next_re_20261117_r14/R14_COMMON.md',encoding='utf-8').read();ids=[int(m.group(1)) for m in re.finditer(r'^##\s+2\.(\d+)\b',rc,re.M)];print(len(ids),len(f),sorted(set(ids)-set(f)))"

另附两项卡 B 未记录但影响解读的事实：
- 现态 unpinned 9 个节里无空壳节（每节正文均为非空非标题行，实测字节 2257/2286/683/627/715/667/774/1006/922），故 C16c 不触发；只有 C16b 触发。
- C16 节号序列实测存在 194、195、274..277 六个空缺（387 个节、最大 399），C15 的"7..106 连续"约束说的是表内前 106，不覆盖这一段；如果 Lead 打算重钉 C16_FLOORS 把 391..399 纳表，顺带应对这 6 个空缺作一次口径确认，避免"重钉后 C16b 永久绿"演变成新的免检票。

## 3. 主会话复算（lead_recalc）审计

直接运行 _r293/r293z/lead_recalc.py：19 PASS / 0 FAIL，exit 0，输出与 lead_recalc.txt 完全一致。
其 19 条断言的覆盖面与卡 A 的 52 条自检不同层级：lead_recalc 只覆盖 exe/tsv 指纹、insn 总数、2832 分配调用、4 个 ctor 调用者与集合、4 个 rel32、4 条尺寸链的"四要素存在性"（dim/imul/lea5/shl4）、6 个 PE 字节锚。它不覆盖：
- 分配到 ctor 之间的缺口写扫描（卡 A 的 gap_writes_zero 是卡 A 自己的断言）；
- 尺寸链的代数正确性（只查了"有 imul/lea/shl"，没查 shl 立即数是 4、没查 lea 是 [x+x*4]、没查 dim 是否是 0x89c2dc）；
- ctor 自身写入偏移集合。
所以"lead_recalc 19 PASS"不能当作 A3/A4 已复算的凭证，我本轮补上了这三项（见 A3/A4 正文）。这点应记入流程：复算脚本的断言强度应与其声称覆盖的结论对齐。

## 4. 结论汇总

| 项 | 判定 | 关键数字/地址 |
| --- | --- | --- |
| A1 | CONFIRMED | 2832 direct call；2833 子串行；1 条为 0x7c8e17 入口 push 1（TSV 第 1357842 行） |
| A2 | CONFIRMED | 0x578ea7/0x57a109/0x5856ff/0x585d4e -> 均解码 0x58bdc0 |
| A3 | CONFIRMED | 0x50 * (dim^2)，dim = 0x89c2dc，链为 imul/lea x+x*4/shl 4；总尺寸运行时值，槽步长 0x50 |
| A4 | CONFIRMED | 四处缺口窗口各 10 条指令、缓冲写 0；ctor 不写 0x04/0x4c；HeapAlloc dwFlags=0 不清零 |
| B1 | CONFIRMED | realpath 0，st_ino 0，os.stat 0；normpath 3 行（6 词元） |
| B2 | CONFIRMED | 盲区原文 1409..1415；check_disc.py 可执行 listdir 0 处；C20 无 inode 读取 |
| B3 | CONFIRMED | R128 423..428、R129 433..440 语义与卡 B 一致；19/19 真产物通过、0/19 空内容通过 |
| B4 | PARTIAL | exit 1、唯一 FAIL C16b、9 > 2 均成立；差集实为 391..399 共 9 个（FAIL 文本 8 个为 [:8] 截断） |

## 5. 给 Lead 的三条行动项

1. C16b 重钉：把 391..399 纳入 C16_FLOORS（现在 378 键 -> 387 键），同时确认 194/195/274..277 六个节号空缺的口径，否则重钉后 C16b 可能变成永久免检票。
2. 卡 B 文本修订：把"unpinned 8 个 / ids 391..398"统一改为"9 个 / 391..399，FAIL 文本 8 个源于 repr 截断"；把 R129 的"14 条 claims-none"更新为现态 19 条；把 run_experiments.py 与 EVIDENCE 第 6 节的实验动作对齐。
3. 复算脚本强度：lead_recalc.py 增加 A3 代数断言（shl 立即数=4、lea 形如 [reg+reg*4]、dim 地址=0x89c2dc）与 A4 缺口写扫描断言，才能支撑"卡 A 结论已独立复算"的说法。

## 6. 复算命令清单（全部只读，逐条可重跑）

1) 指纹与行数：
   sha256sum ra2bench/gamemd.exe _r281_lead/insn.tsv lead/next_re_20261117_r14/check_disc.py _r293/r293z/cardA/summary.json _r293/r293z/cardB/summary.json
2) A1：
   awk -F'\t' '$3=="call" && $4=="0x7c8e17"{c++} END{print c}' _r281_lead/insn.tsv ; grep -c 7c8e17 _r281_lead/insn.tsv ; grep -n 7c8e17 _r281_lead/insn.tsv | grep -v call
3) A2：
   awk -F'\t' '$3=="call" && $4=="0x58bdc0"{print $1, $2}' _r281_lead/insn.tsv
4) A3：
   awk -F'\t' '$1>="578e7b" && $1<="578e90"' _r281_lead/insn.tsv
5) A4：
   awk -F'\t' '$1>="578e8b" && $1<="578ea7"' _r281_lead/insn.tsv
6) B1：
   grep -c realpath lead/next_re_20261117_r14/check_disc.py ; grep -c st_ino lead/next_re_20261117_r14/check_disc.py ; grep -n normpath lead/next_re_20261117_r14/check_disc.py
7) B2：
   sed -n 1409,1415p lead/next_re_20261117_r14/check_disc.py ; grep -c listdir lead/next_re_20261117_r14/check_disc.py
8) B3：
   sed -n 405,441p lead/next_re_20261117_r14/check_disc.py
9) B4：
   python3 lead/next_re_20261117_r14/check_disc.py ; echo exit=$?（现态 exit=1，1 条 FAIL）
   差集复算见 B4 正文的单行 python3 -c。

本报告不含反引号与任何写入型操作；除创建本目录下 audit_report.md 与 verdict.json 外未修改任何文件。
