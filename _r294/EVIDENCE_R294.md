# R294 静态本体证据 — 基类初始化器参数与全局容器构造顺序

## 0 开局问题与判据

承接 R293CK/CL：0x5d89f0 是安装 vtable 0x7eed40 的基类 Vector 初始化器，含 shl eax,2 → push eax → call 0x7c8e17 分配分支；0x5d86d0 是安装 vtable 0x7eed20 的派生 DynamicVector 初始化器，唯一直接调用点为 0x5d7d08。本轮两问：

Q1：0x5d89f0 的六个静态调用者是否传入具体常量容量和初始 count，从而静态决定分配分支是否可达？判据 H1：每一调用者两个参数均为已知常量；H2：至少一个参数只能来自运行期输入。
Q2：全局容器 0xabfda0 的派生站点 0x5d7d08 是否在调用 0x5d86d0 前写入 vptr 和 Capacity/Count/IsAllocated 字段，构成 constructor-like reset？判据 H1：vptr 与全部字段在调用前由该函数写入；H2：函数仅装载 ecx，字段由初始化器或别处写入，站点为 rebinding-only。

## 1 子代理交付

- #1357 hy4flash-free/exec，卡 r294a_capacity_args，申请 80 轮，实跑 21 轮/5.55 分钟，无 OVERTIME。产物 _r294/r294a/cardA.py、cardA.txt。结论 H1。
- #1358 hy4flash-free/exec，卡 r294b_container_init，申请 80 轮，实跑 29 轮/6.83 分钟，无 OVERTIME。产物 _r294/r294b/cardB.py、cardB.txt。结论 H2。

## 2 主会话独立复算

脚本 _r294/lead_recalc.py，30/30 PASS，0 FAIL。基线 insn.tsv sha256 前缀 3677ef4c1fca8792，gamemd.exe 前缀 73201cc021497c95，行数 1392706。

Q1 结果：
- 原始 E8 rel32 扫描得到 0x5d89f0 的六个直接调用站点：0x5d5f62、0x5d6048、0x5d609b、0x5d617c、0x5d61cf、0x5d79f0。正控 0x5d609b/0x5d61cf 存在；负控 0x5d8a25 直接 E8 调用数 0；0x5d86d0 唯一调用者 0x5d7d08。
- 六站点均连续 push 同一零寄存器两次作为 cdecl arg2 与 arg1：前五站点分别由 0x5d5f35 xor ebx,ebx、0x5d6025 xor edi,edi、0x5d613d xor edi,edi 定义；第六站点 0x5d79f0 在 0x5d7590 函数入口 0x5d75b3 xor ebx,ebx 后无再写 ebx。故 arg1 capacity=0，arg2 initial count=0 全部已知。
- 0x5d89f0 关键字节：0x5d89f9 3bc2 cmp eax,edx；0x5d8a0e 7424 je 0x5d8a34；0x5d8a16 7409 je 0x5d8a21；0x5d8a21 c1e002 shl eax,2；0x5d8a24 50 push eax；0x5d8a25 e8ed031f00 call 0x7c8e17。零容量路径在 0x5d8a0e 跳过分配；非零容量且 count=0 才进入分配分支。六个静态调用者全部零容量，故没有具体静态调用能到达 0x5d8a25；不声称运行期不可达。Q1 裁 H1。

Q2 结果：
- 0x5d7ce0..0x5d7e49 函数体 89 条、单 ret 0x5d7e49。对 0xabfda0/0xabfda4/0xabfdb0/0xabfdb4 的引用只有两条：0x5d7d03 b9a0fdab00 把地址装入 ecx，0x5d7d1a 3b35b0fdab00 读取 0xabfdb0 比较；全程没有对四字段的写入。vptr store 缺失。
- 初始化器 0x5d86d0 关键字节：0x5d86eb c70640ed7e00 安装 base 0x7eed40；0x5d8700 c1e002、0x5d8703 50、0x5d8704 e80e071f00 call 0x7c8e17；0x5d8713 c70620ed7e00 在分配之后安装 derived 0x7eed20。顺序复算 base_before_alloc=True、derived_after_alloc=True。
- 基类对照站点 0x5d5b28 c705a0fdab0040ed7e00 在 0x5d5b3f e8f92f1f00 call 0x7c8b3d 之前写 base vptr，并在 0x5d5b47 写 Capacity=0；派生站点不具备这些字段写入。Q2 裁 H2，站点是 rebinding/call context，不是 constructor-like reset。

## 3 门禁与台账现态

- check_disc.py 本次实跑 exit 1，2 FAIL：C16 两节 2.348/2.350 低于 floor，C16b unpinned sections 16 > 2。C11b 12 个 claims-none 永不 FAIL id 为 3,4,11,12,13,14,15,17,22,26,27,28；C11 col7 ok=0/fail=0/frozen-unverifiable=12/claims-none=19。旧「五 FAIL」描述仍过期，未回填。
- FACT_INDEX 最新目录 R17_R131_FACTINDEX_V655 中 F23 行仍声明 coverage.tsv 已失、五数与分母不可重数；本轮不裁定 grade、不预估回填，86.19% 原值维持。

## 4 边界与纪律

未启动游戏；全语料扫描只读取 TSV 文本，PE 只在小窗口做字节核验，未对整段 .text 开 detail=True，无后台孤儿进程。所有数字均实测，正反控见 _r294/lead_recalc.txt。本轮不作运行期断言；运行期容器内容、实际分配地址、间接调用落点仍留 win-main。


## R294DE 独立补强（调用图与标签串）

### 0 问题与区分判据

承接 R293DD：六处派生 vptr 立即数均写在同一 ret 括号的栈槽上，每处后面是 push 标签串 + call 0x7b4630。

Q1：这个注册函数是否有外部直接调用者？H1 = 至少一处字节核验的直接 call/jmp 指向真实函数入口；H2 = 全语料零直接入边。区分观察 = insn.tsv 全表 exact-immediate 目标扫描 + PE 字节核验；必须先用连续指令和 ret 边界确定真实入口，不能把 ret 地址 0x5d7cd6 当入口。

Q2：五个 push 串是否分别对应五个不同的派生 vtable RTTI 名？H1 = 五个串各自唯一关联一个派生 vtable 名且派生 vt 两两不同；H2 = 存在错配或重复。区分观察 = pefile 读 .data C 串 + vt-4/COL+12/td+8 三段 RTTI 链 + insn.tsv 分支内 push 计数。

### 1 子代理交付

- task 1372，hy4flash-free/exec，卡 r294_a_callgraph.md，申请 80 轮，实跑 11 轮 / 4.92 分，无 OVERTIME。输出 _r294/r294_cardA/cardA.py（sha d800e5b5）与 cardA.txt（sha e26bc00f）。T1 六 call 0x7b4630 + 五 push 各 1；T2 真实入口 0x5d7ce0；T3/T4 外部直接 call 0x52caf6 -> 0x5d7ce0，字节 e8e5b10a00；T5 正控目标 0x5d7d08 取错（内部地址，预期 0），负控 0x7ffffff0 为 0；最终 H1（脚本自表因正控字面 FAIL 保留）。
- task 1373，hy4flash-free/exec，卡 r294_b_rtti_strings.md，申请 80 轮，实跑 15 轮 / 2.0 分，无 OVERTIME。输出 _r294/r294_cardB/cardB.py（sha bc227a5a）与 cardB.txt（sha 082e3ec0）。五个串 Cooperative/FreeForAll/Unholy/Siege/ManBattle 分别关联 0x7eee80/8c/98/a4/b0；0x7eeebc 无对应 push。td 首 dword 实测 0x7f9594，0x56413f2e 位于 td+8 名字开头；脚本如实保留该字面 FAIL。结论 H1。
- task 1374，deepseek/audit，卡 r294_c_audit.md，50 轮上限，实跑 5 轮 / 2.13 分，无 OVERTIME。A1/A2/A4/A6 PASS，A3 按字面签名位置 FAIL 但 td+8 修正后 7/7 通过，A5 指出 card A 目标取错导致假阴性并给出 0x52caf6 直接调用。

### 2 主会话独立复算

语料：_r281_lead/insn.tsv sha256 前缀 3677ef4c1fca8792，1392706 行；gamemd.exe sha256 前缀 73201cc021497c95。全部复算脚本/输出落在 _r294/r294_lead/。

Q1：0x5d7cd6 自身是 ret（字节 c3）；0x5d7cd7..0x5d7cdf 是九条 nop；真实函数入口为 0x5d7ce0，字节 83ec1c535633f6bb01000000a070fdab（sub esp,1c / push ebx / push esi / xor esi,esi / mov ebx,1 / mov al,[0xabfd70]），到 0x5d7e49 ret 之间无其他 ret。全表 exact-immediate 扫描：直接 call/jmp 到 0x5d7ce0 恰 1 处，0x52caf6 e8e5b10a00 call 0x5d7ce0；PE 原始字节相同。正控 0x5d7ce0=1、负控 0x7ffffff0=0，检索方法有效；card A 原用 0x5d7d08 作正控但它是函数内部地址，零命中属预期，已按审计意见订正。结论：注册函数有外部静态调用者；call 0x7b4630 的实参语义与运行期对象身份不作断言。

Q2：五个 .data C 串：0x830bcc Cooperative、0x830bd8 FreeForAll、0x830be4 Unholy、0x830bec Siege、0x830bf4 ManBattle；均在 .data raw [0x412000,0x47e000) 内，互异。七条 RTTI 链（vt-4=COL，COL+12=td，td+8 内联名）：0x7eee74 .?AVInitializerBase@MultiplayerGameMode@@；0x7eee80 .?AV?$Initializer@VMPCooperative@@@MultiplayerGameMode@@；0x7eee8c ...FreeForAll...；0x7eee98 ...UnholyAlliance...；0x7eeea4 ...MultiplayerSiege...；0x7eeeb0 ...MultiplayerManBattle...；0x7eeebc ...MultiplayerBattle...；七名互异。td+0 = 0x7f9594（7/7），td+8 首个 dword = 0x56413f2e（.?AV 签名，7/7）：调度卡把签名写在 td+0 是口径误植，实际链读全通。映射：Cooperative->0x7eee80、FreeForAll->0x7eee8c、Unholy->0x7eee98、Siege->0x7eeea4、ManBattle->0x7eeeb0；0x7eeebc 无对应 push 串。五 push 在分支内各 1 次，call 0x7b4630 六次，计数一致。语义边界：这些是可读模式标签与 RTTI 类名 token 的关联，不是字符串同一性，不证明运行期对象类型或分配行为。

复算汇总：主会话 lead_recalc 9 项主链 + followup 4 项 + caller 1 项；审计复算 10/11 PASS，唯一 A6a FAIL 为复算脚本正则把 \d+ 用于两位十六进制 0x10..0x20 的自身缺陷，已从原始 TSV 逐行重印六条 mov dword ptr [esp+off],imm 确认，不是执行卡缺陷。门禁复测（落盘前）：facts_floors exit 0，D0-D10 全绿，items=581 uniq=471；check_disc exit 1、2 FAIL（C16 节 348/350 与 C16b unpinned 21（新增 2.436 段后由 20 递增，结构性）），C19/C20 绿；gate_runner G1 FAIL、G2/G3f 绿。V657 当前指针不动；升 V658 尝试因 D7 逐 fid 证据清单底数需同时重钉且本轮未完成，已回退到 V657，事实门禁 G2/G3f 恢复全绿，业务增量保留在本证据文件与四件套，不进 FACT_INDEX。
