## R291P（2026-12-02）· CCINIClass +0x38 两路径 + +8 VectorClass 字段实证
- 两问：+0x38 两安装是否同路径、+8 子对象 slot3 落点能否静态固定；判据为函数边界/入口引用/调用目标/字段写序列与 vtable 构造安装/调用重装先后。
- 两路径：0x5d5c23 属 0x5d5b60..0x5d5d1d 构造路径（7 入口/17 调用），0x5d6826 属 0x5d67b0..0x5d688d 条件惰性路径（2 入口/8 调用）；0x7c8e17 有 2832 条 call。
- +8：构造装 0x7eee34 slot3=0x5d80b0，0x5d5d56 间接 slot3 调用早于 0x5d5d89 重装 0x7eee54 slot3=0x5d83e0，落点动态不可固定；0x7eee54 store 4 处，0x5c0e50/0x5d7f20 直接分支 0。
- 订正：审计 D1 动态落点断言与 L1 最近 ret 0x5d67a2 经主会话复算成立并订正；task 1169/1170 hy4flash-free 实跑 51/31 轮、task 1171 deepseek 实跑 43 轮均 OVERTIME；主会话 37/37 PASS。证据 _r291/r291p/EVIDENCE_R291P.md。
- 未取得：运行期分配点、new size、对象实例、动态落点须 win-main；次优先门禁与台账业务项。


## R292P（2026-12-02）· +0x38 写站点订正 + 0x7c8e17 分配器包装与 cdecl 实参清理
- 两问：+0x38 两 vptr 安装之外写站点与惰性判空上游、0x7c8e17 边界与实参约定能否静态分 cdecl/stdcall。判据为区间内 [reg+0x38] 存储、call/jmp 双证、最近 ret、callee ret 形态与调用点栈调整。
- 订正：0x5d5c23/0x5d6826 是 mov [reg],0x7e1af4 vptr slot0 安装非 +0x38 存储；真 +0x38 写四站点 0x5d5bde/0x5d5c32/0x5d681d/0x5d6839。构造 7 调用方、惰性 2 调用方双证；惰性门控 0x5d67b7 xor ebx,ebx → 0x5d67bd cmp [edi+0x38],ebx → 0x5d67c0 jne 0x5d6885。
- 0x7c8e17 六指令 6a01ff742408e8200600005959c3 转调 0x7c9442（堆分配包装含 0x7c946e/0x7d06e8）；两调用点 callee 裸 ret + caller add esp,4 ⇒ 单次实参 cdecl caller-clean；完整栈平衡静态不可闭合。push 0x58 后 6 内 call 共 11 对含 0x5d67c9；0x7c8e18/0x7e1af5 错址 0。
- 子代理：task 1173/1174 hy4flash-free 实跑 15/11 轮无 OVERTIME，task 1175 deepseek 实跑 23 轮 OVERTIME 8 CONFIRMED/2 PARTIAL/0 REFUTED。审计两条 PARTIAL 与 cardB E5 imm32 误报 0 经主会话复算成立并订正（cardB 重跑 32/32 PASS）。主会话 72 项全 PASS。开局看板 262 行先归档 R289/R290 两段至 BOARD_ARCHIVE，降至 228 行，CR 0/2952 保持。证据 _r292/r292p/EVIDENCE_R292P.md。
- 未取得：0x58 运行期值/分配地址/源码类名须 win-main；次优先门禁 C16b unpinned 10 节重钉（check_disc exit 1 历史欠账）、C11/C7；台账 F24/F29/F23/F35。

## R293P（2026-12-02）· 0x7c8e17 调用点形态全表 + 0x7c9442 分配链边界
- 两问：2832 调用点静态实参形态与分配链边界；判据为 TSV/PE 双证、8 指令窗口与最近 ret。
- 精确 call 双证 2832；imm8=1062/imm32=544/register=1143/none=83；11 push 0x58 全恢复但紧邻仅 10，0x48be97 隔 mov；0x5d5bd9 距 call 9 条指令，全表 6a58=12。
- 四边界 0x7c8e24/0x7c946d/0x7c94bb/0x7d06ff；0x7c946a 非边界；0x7c9442 拒绝 0xffffffe1..0xffffffff，eax 零且 flag 非零才回退 0x7d06e8。
- 子代理 1177/1178 实跑 20/14 轮无 OVERTIME，1179 审计失败 OVERTIME，1180 重派 38 轮成功标 OVERTIME；审计 14 CONFIRMED/3 PARTIAL/0 REFUTED；主会话 44+13 PASS/0 FAIL。
- 未取得：其余 2821 调用点语义、运行期 size/分配地址/间接落点须 win-main；门禁 C16b unpinned 11 节、C11/C7；台账 F24/F29/F23/F35。
## R293Q（2026-12-02）· CCINIClass +0x38 字段身份与 0x7eed20 RTTI 链
- 两问：+0x38 是否第二 vptr、0x7eed20 属何 RTTI 类；判据为逐指令 field census、store 源、析构虚调用、COL/TD/name 与 symbols 精确匹配。
- +0x38 四处 store 全为寄存器源（0x5d5bde/0x5d681d 存 0，0x5d5c32/0x5d6839 存指针），slot0 安装 0x7eed60 与 0x7e1af4；析构 0x5d5d59/0x5d5d60/0x5d5d64 经 pointee 首 dword 虚调用，排除第二 vptr install。
- 0x7eed20 七槽逐项匹配 ?$DynamicVectorClass@PAVMultiplayerGameMode@@；COL 0x806f28、TD 0x8307f0；第 8 dword 0x806f58 属相邻 0x7eed40 基类 vtable；0x5d8713 是唯一 0x7eed20→[esi] 安装，0x5d6839=897738 否定调度卡原假设。
- 子代理 1182/1183 hy4flash-free 28/50 轮（1183 OVERTIME）40/46 PASS；1184 deepseek 28 轮 OVERTIME，14 CONFIRMED/2 PARTIAL/0 REFUTED，两 PARTIAL 为提问侧错前提；主会话 56 PASS/0 FAIL。
- 未取得：运行期值/动态类型/全局 +0x38 调用归属须 win-main；门禁 C16b 未钉 12 节仍 exit 1；台账 F24/F29/F23/F35。证据 _r293/r293q/EVIDENCE_R293Q.md。


## R293R（2026-12-02）· 0x7eed20 构造链 + +0x38 pointee 虚调用
- 两问：0x5d8713 构造链边界/调用方/分配族；+0x38 pointee 虚调用能否静态锁定 RTTI。判据为最近 ret、TSV+E8 双证、call 窗口、逐字节数据流与 slot0 对比。
- 入口 0x5d86d0、首 ret 0x5d872a、27 指令；0x5d86eb/0x5d8713 同函数。唯一调用方 0x5d7d08；分配 shl eax,2/push eax/call 0x7c8e17。symbols 007EED20/007EED40 两类七槽。
- 析构 8b4e38/3bcb/7406/8b11/6a01/ff12→0x5d5d66；元素循环同形态。RTTI 两候选 slot0 不同，静态不可择一；TSV +0x38 操作数 1242，严格 vptr 形态四处。
- 子代理 1186 16 轮无 OVERTIME 35 PASS，1187 25 轮 OVERTIME 42 PASS；审计 1188 13 CONFIRMED/3 PARTIAL/0 REFUTED（提问侧措辞），主会话 48+12 PASS/0 FAIL。
- 未取得：运行期地址/动态类型须 win-main；门禁 C16b 重钉 376..389，台账 F24/F29/F23/F35。证据 _r293/r293r/EVIDENCE_R293R.md。

## R293S（2026-12-02）· 三处 +0x38 vptr 站点与类归属
- 两问：0x490556/0x5d7f56/0x5f1966 的函数边界/seed/调用方；pointee 能否静态锁 RTTI。判据为 ret+nop、TSV+E8 双证、vtable_va 立即数存储。
- 四处严格形态含参考 0x5d5d59 均为 8b4e38 开头；入口 0x490490/0x5d7f20/0x5f1960/0x5d5d20，指令数 630/60/37/55。seed 均为入口 this。
- 仅 0x5d7f20/0x5d5d20 安装 007EED60 MultiplayerGameMode 与 007EEE54 VectorClass<MultiplayerTeam>；后者写 this+8 子对象，不绑定 +0x38 宿主。调用方双证 3/0/6/7。
- 子代理 1190/1191 实跑 45/41 轮无 OVERTIME 23/30 PASS；审计 1192 实跑 33 轮 OVERTIME 120 PASS C1..C7 CONFIRMED；主会话 66 PASS/0 FAIL，AF2 计数修正 158/57/4。
- 未取得：运行期实例/动态类型须 win-main；门禁 C16b 重钉 376..390，台账 F24/F29/F23/F35。证据 _r293/r293s/EVIDENCE_R293S.md。

## R293T（2026-12-02）· 0x490490 清理序列全展开 + 调用方回溯定名 ConvertClass + 四处 +0x38 判空同义
- 两问：0x4904a6..0x4908c8 是否循环；四处 vptr 形态比较 opcode 差异是否同义。判据为向后跳转/字段步进/间接调用位移与比较寄存器溯源。
- 0x490490 入口 0x490490/首 ret 0x490b8a/630；窗口 0 向后跳转、字段 4 字节步进、56 个 ff10/ff12 disp0 间接调用、0x490563 写回清零 ⇒ 编译期全展开清理。
- 调用方回溯补出类身份：0x49040a/0x4911df/0x49121a 双证，两薄壳装 0x7e5358=ConvertClass（虚函 0x491210）；全语料 3 处 vptr 安装。四处 +0x38 形态均为成员判空（零寄存器 xor edi/ebx 溯源）。
- 统计口径：Card B 口径 3bcf×3/85c9×16/3bcb×4；主会话含 SIB 口径 85c9×25（口径差异）。task 1194/1195 hy4flash-free 14/40 轮 33/58 PASS 无 OVERTIME；审计 1196 未交付产物（如实记录）；主会话 39 PASS/0 FAIL。
- 未取得：运行期实例/动态类型/间接落点须 win-main；门禁 check_disc exit 0，台账 F24/F29/F23/F35。证据 _r293/r293t/EVIDENCE_R293T.md。


## R293U（2026-12-02）· ConvertClass 56 清理槽全表 + 索引式 +0x38 语义 + strict_sib 审计订正

- 本轮追问：0x490490 的 56 个 ff10/ff12 调用各自来自哪些 this 字段、能否落到具体类；0x59e2ea 的 [ecx+edx+0x38] 与 0x59e2f2 的 [eax+0x38] 是否同义。
- Card A：56 调用 ff10 28 / ff12 28，严格同构 mov ecx,[esi+disp] -> cmp ecx,edi -> je -> mov eax|edx,[ecx] -> push 1 -> call [reg] -> mov [esi+disp],edi；56 disp 互异，0x0c..0xe8 步长 4，含 0x38、不含 0x178。0x48e740 构造零写这些槽，0x48e93b 装 0x7e5358=ConvertClass，0x48e955 push 0x100 -> 0x48e95f +0x178；56 槽归 ConvertClass 成员对象家族，pointee 类静态不可判。
- Card B：0x59e2ea 8b4c1138 base=ecx（0x59e2e5 shl ecx,4）、index=edx（0x59e2c2 [0xabed10]）、scale1/disp0x38，cmp ecx,esi 中 esi=[ebx+0x308] 非零源；0x59e2f2 为独立标量 [eax+0x38]，cmp ecx,edi 且 edi=xor edi,edi，才是严格判空。两链无 ff /2，窗口唯一直接 call 0x59e30f -> 0x578290。索引式数组语义静态不可判。
- 子代理：1198/1199 hy4flash-free/exec 31/33 轮，42/55 PASS，1199 OVERTIME；1200 deepseek/audit 27 轮 OVERTIME，总体 FAIL：strict_sib=13 不符其自身严格定义，正确同寄存器+零源口径为 9；另测得构造字段 95 个不同位移（含 [esi] vptr 则 96），Card A 的 96 属混合口径。
- 主会话 lead_recalc 57 PASS/0 FAIL：复现 Card B 口径 strict_sib=13、审计修正口径 9、sib 候选 30、标量 8b4e38 77、严格标量 16；check_disc exit 0；无孤儿进程。证据 _r293/r293u/EVIDENCE_R293U.md。
## R294A (2026-12-02 22:35)

- 静态本体主攻：0x48e740 清零 88 槽，0x490490 清理 56 槽为前缀；三调用方两类；task 1202 hy4flash-free/exec 申请80实跑35轮 403 PASS/0 FAIL；task 1203 deepseek/audit 产物 audit.txt 在声明2 NameError 中断，主会话 final_recalc.py 14 PASS/0 FAIL 全量复算；88槽修正来自审计声明1并已复算。证据 _r294/r294a/EVIDENCE_R294A.md。
## R295 (2026-12-02)

- 静态本体主攻：0x556520 证伪构造器说（ret 4/零调用者/标量删除析构器），真构造器 0x555da0 三调用者，构造顺序与析构镜像；0x5f1960 +0x38 拥有指针 6 调用者无本地播种、14 处立即数写其中 6 处 vtable；0x59e2ea 步长 0x50、0x59e2f2 哨兵槽，否认同布局族。task 1205/1206 hy4flash-free/exec，task 1207 deepseek/audit 实跑44轮 OVERTIME；lead_recalc 34 PASS/0 FAIL，audit_recalc 21 PASS/0 FAIL。证据 _r295/EVIDENCE_R295.md。
## R293F (2026-12-02)

- 静态本体主攻：0x5f1960 [esi+0x38] 虚拟清理与 6 处 VectorClass RTTI 宿主排除，pointee 静态未决；构造/析构非字节镜像仅共享 vptr；真构造器调用点订正。task 1209/1210 hy4flash-free/exec，1211 deepseek/audit；lead_recalc 38 PASS/0 FAIL。证据 _r293/r293f/EVIDENCE_R293F.md。
## R293V (2026-12-02)

- 静态本体主攻：全局 [0xabed10] 拥有指针与 dim^2*0x50 分配链定案；0x5f1960 调用者宿主类属 NullModemClass/ConnManClass 排除 ConvertClass 路径，pointee 静态未决。free 卡 1213/1214（16/35 轮），审计 1215（37 轮 OVERTIME，78 PASS，6 CONFIRMED/1 PARTIAL），主会话复算 37 PASS/0 FAIL；入口订正 0x5f0180。证据 _r293/r293v/EVIDENCE_R293V.md。
## R293W (2026-12-03)

- 静态本体主攻：0x58bdc0 定为无 vptr 的 0x50 槽部分初始化器（28 条、ret c3、+0x38 清零、+0x4a=1、偏移并集 65），0x59d510 真边界订正为 0x59e62f（1077 条，+0x38 对象访存 14 处），+0x38 哨兵替换与网格槽读分离。free 卡 1217/1218 实跑 66/26 轮（1217 OVERTIME），审计 1219/1220 实跑 38/26 轮（1219 OVERTIME），主会话复算 57 PASS/0 FAIL；证据 _r293/r293w/EVIDENCE_R293W.md。

## R293X（2026-12-03）· 0x58bdc0 口径订正（72字节/25写指令）+ 0x59e533 后段 +0x38 四网格槽二弹出对象分离

- 静态本体主攻：0x58bdc0 最终 25 写指令/72 字节覆盖/缺口 8 字节（0x04..0x07、0x4c..0x4f），前一 ret 订正 0x58bda3（0x58bdbf 为 nop），4 E8 调用者无 jmp/指针落点；0x585d4e 函数缺口写 0，0x585d83 +0x4a 经 0x58c2c0 写网格槽非构造对象。0x59e533..0x59e62f 70 条，6 处 +0x38 中 4 处 ECX 基 [0xabed10]+idx*0x50、2 处 EAX 基 0x578290 环形头弹出；0x59e2f2 订正为 8b4838。
- 子代理：free 卡 1222/1223 申请80实跑16/36轮无 OVERTIME；deepseek 审计 1224 申请50实跑29轮 OVERTIME，36 PASS/1 FAIL，4 CONFIRMED/3 PARTIAL/0 REFUTED；主会话 lead_recalc 37 PASS/0 FAIL、audit_recalc 21 PASS/0 FAIL，独立确认三处订正。
- 四件套：R14_COMMON 2.398、台账 §1451、LEAD_LOCK XX、看板 R293X；CR 1081/337/137/0，看板 '+str(lines(files['BOARD'])+board.count('
'))+' 行，归档 CR 2952（开轮已归档最老 2 段）。
- 未取得：动态类型/运行期值须 win-main；门禁 C20/C7/C11、F23/F35 次优先。证据 _r293/r293x/EVIDENCE_R293X.md。

## R293Y（2026-12-03）· 0x58bdc0 缺口四簇全未补齐·门禁 C11 现态

- 静态本体主攻：0x58bdc0 缺口 +0x04..0x07 与 +0x4c..0x4f 在余下三个 E8 调用簇 0x578ea7/0x57a109/0x5856ff 写计数均为 0，对象来自 0x7c8e17 堆分配，0x58c2c0 网格槽返回值在调用点后与构造对象分离；全 TSV disp4 6858/disp4c 923 归因网格槽写 0，缺口类型静态不可判。窗口 0x59e533..0x59e62f 网格槽仅 +0x38/+0x4b、弹出对象 +0x24/+0x38/+0x11a/+0x11b，无别名。
- 子代理：1226/1227/1228 hy4flash-free/exec 申请80实跑28/25/13轮无 OVERTIME；1229 deepseek/audit 申请50实跑23轮 OVERTIME，6 CONFIRMED/0 REFUTED，报 D1-D5 非阻断精度缺陷；主会话 lead_recalc 28 PASS/0 FAIL、audit_recalc 27 PASS/0 FAIL。
- 门禁现态：check_disc exit 1，唯一 FAIL C16b（unpinned 8>2），C11 12 id claims-none/R128-R129 可失败；R137『5 FAIL』与 COMPACT_STATE 旧 exit 0 均过期。
- 四件套：R14_COMMON 2.399、台账 §1452、LEAD_LOCK SS、看板 R293Y；CR 1081/337/137/0，看板 244 行，归档 CR 2952；wx 备份加 sha/CR 断言加回读全过，get_goal all_ok，无孤儿进程。
- 未取得：缺口运行期值、0x578290 返回对象动态类型、[0xabed10] 别名须 win-main；F23/F35/F24/F29 次优先，禁止预估回填。证据 _r293/r293y/EVIDENCE_R293Y.md。


## R293Z（2026-12-03）· 0x58bdc0 前置分配 dim²×0x50 不清零·C20 非 realpath/inode

- 静态本体主攻：四个 0x7c8e17 分配点尺寸 = 0x50×dim²（dim 全局 0x89c2dc 运行期值），网格数组整体分配、每槽 0x50；分配至构造间缺口 +0x04..0x07/0x4c..0x4f 覆盖写 0；HeapAlloc dwFlags=0 运行时不清零。0x7c8e17 子串 2833 = call 2832 + 入口行 1。
- 门禁：C20 零 realpath/inode/os.stat，仅 normpath 三方字面量比对，升版顺序绕过为脚本自登记盲区（1409..1415），链接 inode 变化不可见；R128/R129 为 claims-none 两道可失败口子，可自然触发。现态 exit 1 唯一 FAIL C16b，真差集 391..399 共 9 个（FAIL 文本 8 个为 repr 截断）。
- 子代理：1231 hy4free 实跑 59 轮 OVERTIME 自检 52/0；1232 失败 61 轮 error_max_turns，退避重试 1233 实跑 27 轮无 OVERTIME 16/0；1234 deepseek 审计实跑 35 轮 OVERTIME，8 CONFIRMED/1 PARTIAL/0 REFUTED；主会话 lead_recalc 30 PASS/0 FAIL、audit_recalc 20 PASS/0 FAIL。
- 四件套：R14_COMMON 2.400、台账 §1453、LEAD_LOCK TT、看板 R293Z；CR 1081/337/137/0，看板 <=300 行，归档 CR 2952；wx 备份加 sha/CR 断言加回读全过，get_goal all_ok，无孤儿进程。
- 未取得：dim 运行期值、缺口实际堆内容、[0xabed10] 别名须 win-main；C16b 重钉与六节号空缺口径、F23/F35/F24/F29 次优先，禁止预估回填。证据 _r293/r293z/EVIDENCE_R293Z.md。
## R293AA (2026-12-03) · dim 全局 0x89c2dc 写入来源闭合 + insn.tsv 失步订正

- 静态本体主攻：写指令全表唯一 0x42ac60 a3dcc28900 mov [0x89c2dc],eax；函数入口 0x42ac00，eax 取 [esp+0xc]，dim=[obj+0xc]+[obj+8]+1；排除 H1 硬编码与 H3 多处写、支持 H2 运行期对象字段（字段名须 win-main）。同函数 0x7c8e17 四处调用 0x42ac70/79/82/8b（0x42ac75 是 push edi 非 call），返回存 esi+0x1c/0x18/0x24/0x20，四个 4×dim² 独立数组、无写循环；与 R293Z 80×dim² 槽数组两套体系。
- 引用地面真值：写 1、mov 64（1 写+63 读）、imul 163、add 幻影 0；裸字节 dc c2 89 00 出现 227 次=227 条指令各 1 次、全在 .text、数据段 0。审计发现 insn.tsv 在 VA 0x5a0fff 解码失步（一条 imul eax,[0x89c2dc] 错分为 0f/af scasd/05dcc28900 add 三行伪指令，TSV 共 138 行点开头伪指令），主会话逐命中归属解码 audit_recalc.py 12 PASS/0 FAIL 确认，取代 lead_recalc.py 依赖 TSV 的 162/226 口径。
- 门禁现态复测：exit 1 唯一 FAIL C16b，unpinned 10 个 ids 391..398（上轮记 9 个已过期）。
- 子代理：free 卡 1236 实跑 27 轮、1237 实跑 21 轮均无 OVERTIME；deepseek 审计 1238 申请 50 实跑 24 轮 OVERTIME 13.33' vs 8.0'，6 CONFIRMED/2 PARTIAL；主会话 lead_recalc 19 PASS/0 FAIL、audit_recalc 12 PASS/0 FAIL。
- 四件套：R14_COMMON 2.401、台账 §1454、LEAD_LOCK UU、看板 R293AA；CR 1081/337/137/0，看板 <=300 行，归档 CR 2952；wx 备份加 sha/CR 断言加回读全过，get_goal all_ok，无孤儿进程。
- 未取得：dim 运行期数值、[obj+8]/[obj+0xc] 字段名、四个 4×dim² 数组运行期内容须 win-main；C16b 重钉与六节号空缺口径、F23/F35/F24/F29 次优先，禁止预估回填。证据 _r293/r293aa/EVIDENCE_R293AA.md。


## R293AB（2026-12-03）· 静态本体：0x58xxxx TSV 失步局部化与 0x42ac00 两直接调用者闭环
- 问题一：0x58xxxx dim 网格簇是否有大面积 TSV 解码失步影响 dim 引用计数。判据为分块 Capstone 地面真值与 TSV 同区间逐地址比对。结果：点开头伪指令 3 条，0x89c2dc 引用 66/66 无差；地面真指令总数因边界口径不稳不固化。
- 问题二：0x42ac00 调用者如何传参、+8/+0xc 写入来源。两 E8 rel32 调用者 0x5671a5/0x6851a7 确认；参数对象源链一处静态未决一处含全局指针，字段名须 win-main。
- 主会话 lead_recalc 14 PASS/0 FAIL；卡 1240/1241 产物已落盘，深审 1242 无产物按取消处理，实际轮次未回收。门禁 exit 1 唯一 FAIL C16b，unpinned ids 391..398。
- 四件套 2.402/§1455/VV/R293AB；证据 _r293/r293ab/EVIDENCE_R293AB.md。
## R293AC（2026-12-03）· 静态本体：0x42ac00 双调用者源链闭合与 dim 引用 66 口径订正
- 问题一：0x42ac00 两个直接调用者的 this 与栈参数静态源链。结果：this 均为 .data 常量 0x87e8b8；栈参数分别 0x56719f push ecx（来自 0x567196 lea ecx,[esi+0xec]）与 0x685197 push 0x87f8d4；call 前 esp 偏移 -20/-8。
- 问题二：0x58xxxx dim 引用 64 与 66 的差异成因。结果：0x58bda3 ret 后 0x58bda4 跳转表首字节 8c 使普通线性扫描中止，skipdata=True 与 TSV 均 66，差集地址 0x58be20/0x58bead 单点解码均为真实 mov eax,[0x89c2dc]。
- 主会话 lead_recalc 19 PASS/0 FAIL、两卡一致性 14 PASS/0 FAIL、审计纠正复算 13 PASS/0 FAIL；卡 1244 实跑 10 轮、1245 实跑 28 轮 OVERTIME、审计 1246 实跑 16 轮 OVERTIME。门禁 exit 1 唯一 FAIL C16b（391..398）。
- 四件套 2.403/§1456/WW/R293AC；证据 _r293/r293ac/EVIDENCE_R293AC.md。

## R293AD（2026-12-03）· 静态本体：0x87e8b8 仅 this 装载无初始化写；0x87f8d4 同函数清零；上层对象源链静态未决；C16b 重钉门禁 exit 0
- 问题一：0x87e8b8/0x87f8d4 静态初始化链。结果：87e8b8 引用 28 全为 mov ecx,imm、无写；87f8d4 引用 2（push 与 0x68554f 同函数清零），均在 .data 零填充区。
- 问题二：0x567110 上层对象源链。结果：ecx ← ebx ← caller-provided 入口 ecx，[esi+0xec] 身份静态未决；上层 +0xec 写 2、+8 写 0、+0xc 写 4；13×90 nop 订正 prologue 0x565c10。
- 主会话 lead_recalc 29 PASS/1 期望值笔误、audit_recalc 26 PASS/0 FAIL；卡 1248 实跑 2 轮、1249 实跑 11 轮、审计 1250 实跑 16 轮均无 OVERTIME；卡面 0x567196 字节期望笔误订正为 8d8eec000000。
- C16_FLOORS 378→391 项重钉（ids 391..403），norm sha db5ea861，check_disc.py exit 0；四件套 2.404/§1457/XX/R293AD。证据 _r293/r293ad/EVIDENCE_R293AD.md。

## R293AE（2026-12-03）
- 静态本体：0x87e8b8 28 处 this 装载聚类订正为 0x42d170 18/0x42c1c0 4/0x42ac00 2/0x42c900 2/0x42a6d0 1/jmp 0x42a900 1；0x42d170 两处 ff /2，0x685120 唯一调用者 0x67e685 且 eax 静态为 0。free 卡 1252/1253 实跑 4/10 轮、审计 1254 实跑 18 轮无 OVERTIME，主会话 20 PASS。证据 _r293/r293ae/EVIDENCE_R293AE.md。
## R293AF · 静态本体 + 跨家族审计

- 主攻：0x42d170 两处 ff /2 前置对象：0x42d18e 的 esi=this+0x74 3 元素步长 0x18 数组，0x42d204 的 edx=[edi]，edi 来自 caller 栈出参 [esp+0x24]（0x583180 两次调用）。审计订正：0x42d1d2/0x42d1e9 读 caller 栈出参首 dword，非返回对象；0x42c1c0/0x42a624 [ecx+0x4c] 三数组步长为 4，0x18 属 0x42d182 另一循环。0x87f810 引用 2 处、0x87e8b8 的 28 条 mov ecx,imm 无写链。
- 子代理：free 1256/1257 实跑 6/5 轮无 OVERTIME，审计 1258 实跑 36 轮 OVERTIME（14.93' vs 8'）；C2/C5 CONFIRMED，C3/C4 两处实质订正由主会话复算采纳。lead_recalc 84 PASS/0 FAIL。四件套 CR 1081/337/137/0，看板 255 行，归档 CR=2952。证据 _r293/r293af/EVIDENCE_R293AF.md。

## R293AG · 静态本体 + 跨家族审计

- 主攻：0x42d170 循环 3×0x18 数组 [this+0x74] 元素仅首 dword 作虚调用分派；审计 M1 订正 18 caller 最近 ecx 写者全为 mov ecx,0x87e8b8（imm=18，非 14/4），this 恒 0x87e8b8，元素首址 0x87e92c/944/95c 字面引用 0。0x87f7e8 写链 1 处 0x40d1b2→0x7e1964（与 0x87e8b8 不同对象）。0x87f810 两读无写、0x42a624 无 E8/E9 入口仅 0x42a611 js，三数组步长 4 宽 4。
- 子代理：free 1260/1261 实跑 16/9 轮（1260 OVERTIME 12.83'），审计 1262 实跑 44 轮 OVERTIME 15.63'，C3/C9 PARTIAL 的 M1-M4 由主会话复算采纳。lead_recalc 83+12+10 PASS/0 FAIL。四件套 2.407/§1460/AAA/R293AG，看板行数 <=300，归档 CR=2952。证据 _r293/r293ag/EVIDENCE_R293AG.md。

## R293AH · 静态本体：0x7e1964 虚表 16 项闭合 + 0x42d204 的 0x84 不可直接归因

- 主攻：0x7e1964 16 项目标全落 .text，raw/TSV 双路闭合；imm32 64197e00 共 4 处，0x40d1b2 写全局 0x87f7e8，另 3 处为构造写 this 首字段并同写 0x7e195c，证明可复用类 vptr。E8 到目标共 163、E9 0；6 处 ff51 候选最近 ecx 写者全为 mov ecx,[reg]，严格 vptr 分派 0。0x583180 出参写静态不可闭合；0x84 超出 16 项表 disp 0..0x3c。
- 子代理：free 1264/1265 申请80实跑10/14轮（1264 OVERTIME 8.37' vs 8.0'）；审计 1266 申请50轮本轮预算内未交付，结论一律以主会话复算为准。主会话 lead_recalc 116 PASS/0 FAIL，订正 E8 rel32 小端回算误报全 0 为实测 163。
- 写入：四件套 2.408/§1461/ABB/R293AH，看板归档最早两段；wx 备份+sha/CR 断言+回读全过，CR 1081/337/137/0/2952。证据 _r293/r293ah/EVIDENCE_R293AH.md。

## R293AI · 静态本体：0x7e195c 32 项表与 0x7e1964 共享前 16 虚函数

- 主攻：raw 0x3e195c 起 128 字节解 32 dword，31 项落 .text、slot1 0x7fab38 落 .rdata；slot2..17 与 0x7e1964 16 项全等，slot18..31 扩 14 槽。imm32 5c197e00 共 4 处写、64197e00 共 4 处写，[0x884d00] 引用仅 1 无装载、第二 vptr 分派链 0。初始踏勘首 dword 0x7fa9b8 与算术 0x5518/0x84 错均被两卡独立订正。
- 子代理：free 1268/1269 申请80实跑14/5轮无 OVERTIME；审计 1270 申请50实跑28轮 OVERTIME 8.03 vs 8.0，C2/C3/C4/C5/C6/C7/C8 CONFIRMED，C1/C9/C10 PARTIAL 为子代理报告文字瑕疵经主会话复算。主会话 lead_recalc 100 PASS/0 FAIL + 审计清单 12/13 PASS（自算窗口错重算订正）。
- 写入：四件套 2.409/§1462/ABC/R293AI，wx 备份+sha/CR 断言，CR 1081/337/137/0/2952。证据 _r293/r293ai/EVIDENCE_R293AI.md。



## R293AJ · 静态本体：0x7e195c 扩展槽调用者与三处双 vptr 写

- 主攻：14 扩展槽中 8 目标 41 条 E8 直接引用（0x5bda80=12/0x5bdc80=11/0x654490=8/0x565b00=3/0x5bdaa0=2/0x577920=2/0x653f50=2/0x56bbe0=1），E9=0，全部 ecx=0x87f7e8；6 目标零直接引用。三处 [this]=0x7e1964 与 [this+0x5518]=0x7e195c 写为同一 this 连续双 vptr 写，三入口 E8 caller 0/1/1，0x42d170 的 18 caller 全为 ecx=0x87e8b8。
- 子代理：free 1272/1273 申请80实跑16/23轮（1273 OVERTIME 8.6'），审计 1274 申请50实跑26轮 OVERTIME 14.18'；C2/C3/C4/C5/C6/C7/C9/C10 CONFIRMED、C1/C8/C11 PARTIAL 文字瑕疵经主会话复算订正。lead_recalc 43 PASS/0 FAIL。
- 写入：四件套 2.410/§1463/ABD/R293AJ；wx 备份+sha/CR 断言+回读全过，CR 1081/337/137/0，看板 257 行，归档 CR=2952。证据 _r293/r293aj/EVIDENCE_R293AJ.md。


## R293AK · 静态本体：六目标零静态引用与两族 imm 引用画像

- 主攻：六个零 E8/E9 扩展目标在 TSV 裸字节/操作数文本 0 命中、槽地址 imm 装载 0 处、EXE .text 内 0 处，.rdata 对齐虚表指针命中 3/9/1/8/8/2；0x87f7e8/0x87e8b8 的 mov ecx 为 3691/28、ff /2 伴随 182/0、全局写 1/0、.data 初值 0x310030/0x409，函数边界重合 10 处。cardB 把无全局写误标 FAIL 并写 CANNOT_TYPE，主会话复算订正为引用画像可区分但非函数级互斥。
- 子代理：free 1276/1277 申请80实跑13/14轮（1277 OVERTIME 10.2'），审计 1278 申请50轮；主会话 lead_recalc 50 PASS/0 FAIL、audit_recalc 33 PASS/0 FAIL。
- 写入：四件套 2.411/§1464/ABE/R293AK；wx 备份+sha/CR 断言+回读全过，CR 1081/337/137/0，看板 255 行，归档 CR=2952。证据 _r293/r293ak/EVIDENCE_R293AK.md。


## R293AL · .rdata 虚表数组归属与 ret 边界核验

- 主攻：六目标 31 处 4 字节对齐出现全落 .rdata，0x7e195c 基表槽号 18/19/23/24/26/28，0x7edff4/0x7f10d4 等窗口仅部分槽重合且无写点/操作数引用；静态只固化虚表数据用途。10 处 ret 近似边界全为真 ret 类指令边界，E8/E9 落点 0，不能声称符号级函数入口；0x87f7e8/0x87e8b8 画像 3691/28、写点 1/0 可区分但不完全互斥。
- 子代理：free 1280/1282 申请80实跑7/23轮（1282 OVERTIME 8.25 分），审计 1283 无产物；主会话 lead_recalc 14 PASS/0 FAIL。
- 写入：四件套 2.412/§1465/ABF/R293AL；wx 备份+sha/CR 断言+回读全过，CR 1081/337/137/0，看板 266 行，归档 CR=2952。证据 _r293/r293al/EVIDENCE_R293AL.md。

## R293AM · 家族虚表窗口零写点与两族 E8 目标集合

- 主攻：12 个家族窗口 imm32 零写点零装载，DATA ONLY；基表 0x7e195c 四条写点保留。mov ecx 3691/28 装载，S7=212/S8=5 交集 0，0x42d170 18 caller；cardB 循环失效产出无效；审计 1287 REFUTED 主会话 ff 口径标注，复算 k=9 为 543/4、k=5 为 182/0。
- 子代理：free 1285 成功8轮、1286 OVERTIME 14.65分失败(-9)，审计 1287 申请50轮；cardB 无效由主会话 lead_recalc 9 POS/3 NEG 全 PASS 订正。
- 写入：四件套 2.413/§1466/TR/R293AM；归档 2 段，wx 备份+sha/CR 断言+回读全过。证据 _r293/r293am/EVIDENCE_R293AM.md。

## R293AN · 静态本体 + 跨家族审计

- 0x40d1b2/0x40d1bc 双 vptr 写链闭合；S8 27/27 ecx=0x87e8b8。free 1289/1290 (7/10 轮)、audit 1291 (10 轮)，无 OVERTIME，主会话完整复算通过。证据 _r293/r293an/EVIDENCE_R293AN.md。


## R293AO · 0x40d1b0 回调登记链与 0x7e1964 十六槽画像

- 主攻：0x40d19a push 0x40d1b0 唯一，经 0x7c978a/0x7c970c 写 [0xb78bc0,0xb78bbc) 数组且游标 +4；0x7e1964 16 槽 16/16 .text、7 槽 E8 直调合计 163、9 槽零直调。
- 子代理：free 1293/1294 申请80实跑6/13轮，audit 1295 申请50实跑33轮，均无 OVERTIME；主会话规则 D 复算数值 CONFIRMED、cardA “无法定位间接调用点”措辞 REFUTED 并订正。
- 写入：四件套 2.415/§1468/TR/R293AO；FACT_INDEX V654→V655（568459 B / fa278da9），C16 新钉 406..415、MASTERSHA/C16SHA 重钉；三闸 exit 0。证据 _r293/r293ao/EVIDENCE_R293AO.md。

## R293AP · 数组端点引用与零直调槽独立复核

- 主攻：0xb78bc0/0xb78bbc 16 条操作数引用全为内存形式，call/jmp 0；.text LE32 disp32 10/6 与 TSV 逐条对齐，登记去向可见、消费点未定位。0x7e1964 16 槽 16/16 .text，E8 163、E9 0，九槽零仅称数据槽。
- 子代理：free 1297 实跑 12 轮、1298 实跑 10 轮（OVERTIME 11.2 分 vs 8 分）、audit 1299 实跑 18 轮；主会话规则 D 全数值 CONFIRMED、REFUTED 一项、UNDETERMINED 一项。
- 写入：四件套 2.416/§1469/TR/R293AP；wx 备份+sha/CR 断言+回读全过。证据 _r293/r293ap/EVIDENCE_R293AP.md。
- 边界：0x7e1964=0x7e195c+8（基表槽 [2]），九张同族表十项全同六项覆写；“首 vptr/16 槽”命名维持 UNDETERMINED。

## R293AQ · 同族表严格口径与数组消费点订正

- 主攻：九张同族 16 槽表槽位矩阵复算一致（十项全同 0/1/2/6/9/11/12/13/14/15、六项覆写 3/4/5/7/8/10）；严格口径 call [reg+disp<=0x3c] 对表槽零命中，bracket 间接 call 23547、disp 限定 6032，维持静态数据槽。
- 订正：数组消费点 0x7cbe73 call eax（0x7cbe1c 尾向头遍历 [0xb78bc0,0xb78bbc)），bracket 口径 0 成立但“不可定位”REFUTED；0x87f7e8 两处间接调用 0x42933e/0x6933b1。
- 子代理：free 1301/1302 申请80轮、audit 1303 申请50轮，产物 DONE，实际轮次未回收（wait 轮询超时）；规则 D 主会话复算全 CONFIRMED；无 OVERTIME 归因、无孤儿。
- 写入：四件套 2.417/§1470/TR/R293AQ；wx 备份+sha/CR 断言+回读全过；CR 1081/337/137/0 保持，BOARD 行数 < 300。证据 _r293/r293aq/EVIDENCE_R293AQ.md。

## R293AR · 覆写槽消费扩展与上层调用链复算

- 主攻：六项覆写槽非 bracket 消费 CAT1 54/CAT2 0/CAT3 24/CAT4 27347（call+jmp 合并口径，精确四分 22734/813/3797/3）；同值直接 call 27 条不证明槽读取，维持静态数据槽、字段名 UNDETERMINED。11 个上层调用点经 0x7cbddc（8）/0x7cbded（3）两跳到 0x7cbe1c，字面直连四调用者 REFUTED 0/11；数组循环与九表无静态关联。
- 子代理：free 1305/1306 申请80轮、audit 1307 申请50轮；wait 600s 超时未回收实际轮次（无本体 OVERTIME 归因）；规则 D 主会话复算全 CONFIRMED、两处措辞/标签按审计收紧；无孤儿进程。
- 写入：四件套 2.418/§1471/TR/R293AR；wx 备份+sha/CR 断言+回读全过。证据 _r293/r293ar/EVIDENCE_R293AR.md。


## R293AS · 九表槽入口判据与槽外边界
- 主攻：144 槽 P=46/Q=134/R>0=78（边和 1476），随机基线 55/47/10/1000；仅支持代码指针数据槽有入口样值与直接入边，虚表读取/对象命名 UNDETERMINED。
- 边界：B+0x40/B+0x44/B+0x48 均 9/9 .text、入边 3/0/1；0x7e19ac 值 0x5bda80 有 12 入边但字面地址写/读/引用 0，同族扩展 REFUTED。
- 子代理：free 1309 实跑8轮、1310 实跑9轮（申请80轮）DONE；audit 1311 申请50轮产物未回收；规则 D 主会话复算全数值 CONFIRMED，无孤儿进程。
- 写入：四件套 2.419/§1472/TR/R293AS；wx 备份+sha/CR 断言+回读全过。证据 _r293/r293as/EVIDENCE_R293AS.md。

## R293AT · 槽外同值调用与基址写链闭环
- 取证：0x7e19ac 值 0x5bda80，12 条直接 call 入边全 E8；宿主块及 ±0x200 对九表基址字面引用 0，字面 dword .text 0，维持同值巧合不证运行期槽读取，偏移 0x48 超 16 槽窗口。
- 取证：家族 imm32 写 28（九表24+辅助4），0x7e1964 四写点分四函数语境，三条 this+0 伴 this+0x5518 双 vptr，一条写全局 0x87f7e8；0x87f7e8 两处间接调用所在函数对九表字面引用 0，维持旁证无静态关联。
- 子代理：free 1313实跑21轮、1314实跑44轮带 OVERTIME、audit 1315实跑34轮带 OVERTIME，10/10 PASS，规则 D 主会话复算 CONFIRMED，无孤儿。
- 写入：四件套 2.420/§1473/TR/R293AT，wx 备份+sha/CR 断言+回读全过。证据 _r293/r293at/EVIDENCE_R293AT.md、_r293/r293au/EVIDENCE_R293AU.md、_r293/r293av/AUDIT_R293AV.md。
## R293AW · 0x5bda80 宿主溯源与 0x5be0ad 写后槽读取链
- 取证：12 条 E8 rel32 call 0x5bda80 宿主窗口（ret/int3 边界）对九表族与负控引用均 0/12（三套窗口+半径加固）；全段正控 11/负控 4；同值巧合维持。
- 取证：0x5be0ad 写 [ebp]=0x7e1964（this+0 双 vptr，非全局），函数 0x5bdf70..0x5be6bf（ret 4，0x74f 字节）写后 0x83 字节处 mov edx,[ebp] → call [edx+0x60]（8b55008bcdff5260）等三条槽读取候选链；0x7e1964 起 55 项 .text 指针表（非16项），静态链成立但运行期值不可证，UNDETERMINED。
- 子代理：free 1317实跑18轮、1318实跑20轮（申请80轮，无OVERTIME）；audit 1319产物落盘但wait 660s超时exit143，主会话规则D复算含审计D1/D2/D5/D6/D10订正全 CONFIRMED，无孤儿。开局看板264行先归档最早2段至BOARD_ARCHIVE。
- 写入：四件套 2.421/§1474/TR/R293AW，wx 备份+sha/CR 断言+回读全过。证据 _r293/r293aw/EVIDENCE_R293AW.md、_r293/r293ax/EVIDENCE_R293AX.md、_r293/r293av2/AUDIT_R293AY.md。
## R293AZ · 0x7e1964 RTTI 命名与构造写链
- 取证：1216 COL 唯一命中 COL 0x7fab38（pVFTable=0x7e1964）→ TD 0x816c90 → .?AVMouseClass@@；symbols.json 同名同 55 vfunc，col_va=0x7fa9b8 为同类另一 vftable。
- 取证：imm32 0x7e1964 四写点 0x40d1b2/0x40d295/0x5bda4a/0x5be0ad；0x5bda62 [esi+0x5568] 与 0x5bda68 [esi+0x5518]=0x7e195c 证对象下界 >=0x556c；55 槽表及 1342 条 call [reg+0x48/0x58/0x60/0x70] 实测。
- 子代理：free 1321实跑4轮、1322实跑15轮（申请80轮无OVERTIME）；规则D主会话独立复算11/11 PASS（TD 名→COL→pVFTable 反向链），无孤儿。
- 写入：四件套 2.422/§1475/TR/R293AZ，wx 备份+sha/CR 断言+回读全过。证据 _r293/r293az/cardA/EVIDENCE_R293AZ.md、_r293/r293ba/cardB/EVIDENCE_R293BA.md、_r293/r293bb/lead_recalc.txt。

- R293BD/BE/BF 静态本体：0x40d195 唯一 E8 call 0x5bda40，this=静态全局 0x87f7e8（0x40d190 b9e8f78700），0x40d1b2/0x40d1bc 与 0x5bda4a/0x5bda68 双 vptr 写同构；55 槽 36 有 E8 入边合计 250、19 零、E9 0，0x5bda80 12、0x4f42f0 113。审计 C4 控制口径标签由 E8-only 订正为 E8∪E9 8514/stride154，computed-vs-operands 两口径并列。free 1325/1326、audit 1327（19轮），主会话复算 26/27 PASS。四件套 2.423/§1476/YY/看板260行，CR 1081/337/137/0/2952 全绿。运行期值/类型/触发须 win-main。

## R293BI/BJ · 间接分配器 edx 绑定与 +0x28 写二次检索（R294-R297 遗留收口）
- 本轮把 R294-R297 四轮未收口证据首次写入四件套；R295 析构器 0x556520（ret 4、零直接调用者）、R296 2385=2018 栈+367 非栈、R297 容器头 98 引用与七槽零直接入边。
- 追问 0x5d79d0 call [edx+4]：函数 0x5d7589..0x5d7cc8 内 edx 十次 dest 定义，末次 0x5d79be mov edx,[ecx]，REGISTER_DERIVED；四候选 vtable slot1 实测匹配但不能证明运行期绑定。
- 新 +0x28 写三处 0x431bb2 / 0x52570c / 0x528d9a，均无容器来源；元素可追溯写仍零，H2 维持。规则 D D1..D6 PASS，审计 C1..C5 主会话复算 PASS；订正 R297 0x5d8719 字节串为 c746140a000000。
- 子代理 #1329 hy4flash-free 申请80轮实跑8轮、#1330 deepseek 审计50轮上限实跑34轮交付304行5/0，订正 R295 构造器调用者为 0x544f74/0x54508f/0x68c4e2。四件套 2.424/§1477/ZZ/本条；开局看板 260 行先归档最早两段降到 245 行，CR 1081/337/137/0/2952 全绿，无孤儿。

## R293BK/BL/BN · 0x5d7590 栈槽定义源与 RTTI 归属
- 主攻静态问：0x5d79b5 的 [esp+0x78] 是否来自 0x52ace0 局部对象？含 callee ret-N 的 ESP 追踪显示唯一同槽写 0x5d759a 8954246c mov [esp+0x6c],edx（入口 EDX），判 H2 PARAMETER；三候选 0x5d75d2/0x5d761d/0x5d75ca 均不同槽。
- 独立检验：0x5d7582 写 0x7eee74 归属 InitializerBase@MultiplayerGameMode；0x52ace0 装 GenericNode/GenericList vptr（0x7e1b0c/0x7e1b04），0x5d7590 零虚表槽但有 6 个直接 E8 调用者均传 caller 栈对象，EXCLUDED 其为构造类型虚方法。
- 规则 D 主会话 10/10 PASS；free 1332 H1_PARTIAL（matching_writes 空且未建模 ret-N，主会话订正）、free 1333 EXCLUDED 41 PASS/0 FAIL；审计 1334 状态待回收。运行期对象类/间接调用目标留 win-main，F23/F35 禁止预估回填。
## R293CC/CE · 0x5d7590 入参 EDX 构造物 vptr 链
- 问题一 H1：六个 0x5d7590 调用点均在 0x5d7d3c..0x5d7e4a；六对 vptr 写 0x7eeebc/0x7eeeb0/0x7eeea4/0x7eee98/0x7eee8c/0x7eee80 与 EDX lea 槽位完全相等，分属六种 Initializer；0x7b4630 为 ret 4 使栈规一化成立。
- 问题二 H2：0x7eee74 九处 vptr 存储、两 vfunc 零直接入边、.rdata 零命中，相关函数三处间接槽调用无静态绑定，运行期目标留 win-main。
- 子代理：free 1336（卡 A，ECX 槽口径 H2 由主会话按 EDX 槽订正为 H1）、free 1337（卡 B，H2 与九处存储经复算确认）；规则 D 全通过。
- 控制：正控 0x5d7d45/0x5d7582 命中，负控 0x5d7d4d/0x7eee78 零；CR 1081/337/137/0/2952 全绿，未启动游戏。
- 证据：_r293/r293ce/EVIDENCE_R293CE.md。
- 审计订正：deepseek 1338 审计 C3 FAIL 系 capstone 线性扫描失步；主会话原始 E8 rel32 扫描独立复算得 6 处落点 0x5d7d5a/86/db2/de/e0a/e36，与其 C3span/C4/C5/C6/C7/C8/C9/C10 PASS 一致。
- 子代理轮次补记（后台 wait 回收）：free 1336 实跑 31 轮/5.88 分、free 1337 实跑 11 轮/3.08 分（各申请80轮，均无 OVERTIME）；audit 1338 实跑 25 轮/11.12 分（申请50轮，budget_min 8 触发 OVERTIME 标记），最终 audit.txt 10/10 PASS。
## R293CF/CG/CH · 六 Initializer 虚表槽布局 + saved EDX 链
- 问题一 H1：0x7eeebc/0x7eeeb0/0x7eeea4/0x7eee98/0x7eee8c/0x7eee80 六表各 2 槽，PE 槽值与 symbols.json vfuncs 全等，TD 名一一对应，12 槽 .text 合法；0x7eee8c 为 FreeForAll，负控 0x7eee7c/0x7eee78 零。
- 问题二 H2：0x5d759a 8954246c saved EDX 槽 -176 全窗唯一写；0x5d7655 字面同 disp 读不同槽；0x5d79d0/0x5d7b16/0x5d7bcc 三间接调用无链到 saved EDX。
- 审计 1342：C1/C2/C3/C5/C6/C7/C8 PASS，C4 FAIL 经主会话按 lea 实参非写订正，结论维持。free 1340 实跑9轮、1341 实跑11轮，audit 1342 超13分钟 OVERTIME。
- 控制：正控 0x7eee74 六表符号/TD 全匹配、三间接调用字节命中；负控 0x7eee7c/0x7eee78、r16、0x7fffffff 零。CR 1081/337/137/0/2952 全绿，未启动游戏，无孤儿。
- 证据：_r293/r293cf/EVIDENCE_R293CF.md。
