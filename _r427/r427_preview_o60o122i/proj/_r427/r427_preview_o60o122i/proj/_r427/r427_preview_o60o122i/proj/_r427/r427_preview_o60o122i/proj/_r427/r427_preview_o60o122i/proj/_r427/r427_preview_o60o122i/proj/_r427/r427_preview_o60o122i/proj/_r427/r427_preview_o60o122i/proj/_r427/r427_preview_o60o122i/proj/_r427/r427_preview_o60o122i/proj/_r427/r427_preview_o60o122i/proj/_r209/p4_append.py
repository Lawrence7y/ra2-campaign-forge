# -*- coding: utf-8 -*-
"""R209 四件套追加：wx 独占备份 -> 断言旧 CR/字节 -> 一次性写入 -> 回读校验（CR 不变）。"""
import os,hashlib
ROOT='/home/t628/projects/ra2-campaign-forge'
BASE=ROOT+'/R17_LEAD_BASELINE'
R14=ROOT+'/lead/next_re_20261117_r14/R14_COMMON.md'
GOAL=ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md'
LOCK=ROOT+'/lead/LEAD_LOCK'
BRD=ROOT+'/lead/next_re_20261117_r14/STATUS_BOARD.md'
EXP={R14:(1081,2080254),GOAL:(337,5558960),LOCK:(137,1617407),BRD:(0,78990)}
R14_TXT=open(ROOT+'/_r209/r14_2242.txt',encoding='utf-8').read()
GOAL_TXT=u"""
## §1292 · R209（2026-11-29）· 第一优先静态本体第二段 · TeamTypeClass vtable 0x7f47d0 RTTI 与双向 33 键表

- **vtable RTTI 链闭合**：`[-4]=0x80bf10` COL → `td=0x842d28`（name `.?AVTeamTypeClass@@`）/ `chd=0x80bf00`（numBase **10**，基类依次 `TeamTypeClass`9→`AbstractTypeClass`8→`AbstractClass`7→`IPersistStream`2→`IPersist`1→`IUnknown`0→`IRTTITypeInfo`1→`IUnknown`0→`INoticeSink`0→`INoticeSource`0）。连续 `.text` 槽**恰 27 个**，slot[27]=`0x80bf40` 是 `TD 0x842e90`（`VectorClass<DistributionObject<AITriggerTypeClass*>>`）的 RTTI 区、非 vtable 槽（两 COL `0x80bf4c`/`0x80bf58` 均指向该 TD）。
- **双向对称表（核心新取得）**：`slot[26]=0x6f1550` 写回器体 **247 条** `[0x6f1550,0x6f1861)`、2 个 `ret 4`；**对 `[esi+off]` 零写**、读 33 条。33 键与 `slot[25]=0x6f1090` 装载器的**对象偏移 33/33 完全一致、0 例不一致**（`Aggressive+0xad` … `Whiner+0xac`，逐键见 R14 §2.242 B）。
- **类别计数订正**：bool **21** / int **6** / sid **5** / house **1** = 33（推翻 §2.241 B 的 int 8 / id 3）——`Waypoint`/`TransportWaypoint` 走字符串读入器 `0x528a10`(`ret 0x14`) + 解码 helper `0x763690`，不是 int 读入器。
- **装载器写站全表 38 条**：reg 来源 36 条（不同 off 34 个，`+0xe0`/`+0xe4` 各 2 次回填）+ imm 2 条（`0x6f10f4 +0xc4←0` `c786c400000000000000`；`0x6f1112 +0xc8←-1` `c786c8000000ffffffff`）；**`+0xc4` 唯一无键认领**（House 对象指针缓存）。
- **0x510f60 = House 索引合法性检查**：体 20 条、2 个 `c3` ret（0/1），八条连续 `cmp ecx` = `0x117b..0x1182`；`0x475540`（62 条、4 个 `ret 0xc`）与 `0x475610`（76 条、1 个 `ret 0xc`）各调一次。
- **0x6dd300 = Waypoint 行格式化宿主**：体 **249 条** `[0x6dd300,0x6dd5a5)`、5 个 ret、11 条 `cmp eax` 分派（`0xb/0xc/0x1a/0x22/0x26/0x27/0x28/0x2b/0x2d/0x2e/0x2f`）、5 条 `%d,…` 格式串；`0xa` 分支 `0x6dd3b3 mov ecx,[esi+0x44]` + `0x6dd4b6 call 0x763610` ⇒ R208 QZJ4 的到达点①②③宿主闭合。
- **方法学三条**：① 键↔偏移配对禁用邻接法（会产出 10 例假不一致），须按 reader 返回值寄存器会后置绑定；② `ret` 立即数须与调用点压栈数交叉校验（`0x5276d0` 全 5 个 ret 均 `c20c00`，`0x5275c0` 为 `c21000`）；③ `call [reg+disp]` 站点统计须「字节臂 + ModRM/SIB 臂 + 边界裁决臂」三臂并集（`disp=0x64` 49 站全 REAL、`disp=0x68` 180 站 REAL 135 / FAKE 45）。
- **判据**：`_r209/m42_suite.py` **62 断言 0 FAIL**（含 9 条反控），无整段 `detail=True`，无孤儿进程；`gamemd.exe` sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`。
- **跨家族**：exec `#626`（hy4，27 回合/4.43 分钟，无 OVERTIME）28 断言 0 FAIL；审计 `#627`（deepseek，14 回合/4.08 分钟，无 OVERTIME）TRUE 11 / FALSE 4（A9 重复计一次），三条不重合 FALSE（A5/A9/A11）全部成立并采纳为订正。
- **门禁**：新增节 `2.242` 使未钉节 2→3，**先重钉 `C16_FLOORS`**（钉入 2.240/2.241/2.242）再跑三件门禁，重钉后未钉节 0。
- **下轮优先（业务）**：① `0x6f1550` 的 `0x410b90` 前置读取（`"Name"`/`"UIName"`）与 `0x6f1090` 的 `0x410a60` 前置判定差异为何双侧不对称（装载器有、写回器无）；② `0x6dd300` 11 条分派键与 TeamType 行类型的语义映射（`0xa`=Waypoint 已定，其余 10 键待定）；③ `0x475610` 的 `[0xa83c9c]`/`[0xa83ca8]` 全局 House 数组容量语义；④ `0x6f1090` 的 `0x528a10` 读缓冲 `0x889f64`（0x80 长度）与 `Script`/`TaskForce` helper 的失败路径。
"""
LOCK_TXT=u"""
**QZK. 🔴 R209（第一优先静态本体第二段）· TeamTypeClass vtable 0x7f47d0 的 RTTI 链与 33 键双向表.**

**QZK1. vtable RTTI 链闭合（取代 R208「主视图 vtable」弱表述）.** `0x7f47d0` 的 `[-4]@0x7f47cc = 0x80bf10`（`.rdata` CompleteObjectLocator）；`COL{td=0x842d28, chd=0x80bf00}`；`TypeDescriptor 0x842d28` 前 8 字节 = `vftable 0x7f9594 + spare 0`，名字 `.?AVTeamTypeClass@@`。`ClassHierarchyDescriptor 0x80bf00{numBase=10, pBaseArray=0x80bed0}`：`TeamTypeClass`(cont 9) / `AbstractTypeClass`(8) / `AbstractClass`(7) / `IPersistStream`(2) / `IPersist`(1) / `IUnknown`(0) / `IRTTITypeInfo`(1) / `IUnknown`(0) / `INoticeSink`(0) / `INoticeSource`(0)。**连续 `.text` 槽恰 27 个**；slot[25]=`0x6f1090`、slot[26]=`0x6f1550`。

**QZK2. 🟡 slot[27]=`0x80bf40` 不是 vtable 槽（R208 隐含误读的澄清）.** 该处是 `TD 0x842e90`（`.?AV?$VectorClass@V?$DistributionObject@PAVAITriggerTypeClass@@…`）的 RTTI 区：`0x80bf4c` 与 `0x80bf58` 两个 COL 的 `td` 均 = `0x842e90`（正控一致）；`0x80bf40` 自身是 `{sig=0, off=0, cd=0, td=0x842e90, chd=0x80bf30}`。判据：vtable 长度必须按「连续 `.text` 指针」截断，遇首个非 `.text` dword 即终止（27 槽），不得按 dword 连续读。

**QZK3. 🔴 33 键双向对称表（本轮核心新取得）.** `0x6f1550` 写回器体 **247 条** `[0x6f1550,0x6f1861)`、2 个 `ret 4`（`0x6f1857`/`0x6f185e`）；入口 `0x6f1559 call 0x410b90`（体 30 条，读 `"Name"@0x817854` / `"UIName"`）后 `test al,al` / `je 0x6f185a` 早退（`0x6f185b xor al,al`、`0x6f185e ret 4`）。**对 `[esi+off]` 的写恰 0 条**（只读对象、写 INI），读 33 条。33 键偏移与 `0x6f1090` **33/33 完全一致、0 例不一致**：`Aggressive+0xad`、`Annoyance+0xa6`、`AreTeamMembersRecruitable+0xf5`、`Autocreate+0xa9`、`AvoidThreats+0xf2`、`Droppod+0xb0`、`Full+0xa5`、`Group+0x9c`、`GuardSlower+0xa7`、`House+0xc8`、`IonImmune+0xf3`、`IsBaseDefense+0xf6`、`Loadable+0xa4`、`LooseRecruit+0xae`、`Max+0xb8`、`MindControlDecision+0xc0`、`OnTransOnly+0xb3`、`OnlyTargetHouseEnemy+0xf7`、`Prebuild+0xaa`、`Priority+0xb4`、`Recruiter+0xa8`、`Reinforce+0xab`、`Script+0xe0`、`Suicide+0xaf`、`Tag+0xd0`、`TaskForce+0xe4`、`TechLevel+0xcc`、`TransportWaypoint+0xd8`、`TransportsReturnOnUnload+0xf4`、`UseTransportOrigin+0xb1`、`VeteranLevel+0xa0`、`Waypoint+0xd4`、`Whiner+0xac`。写回器取值三形态：直读 `[esi+off]`；id 类 `add reg,0x24` 取名字（`0x6f17d8`/`0x6f1825`/`0x6f1840`）；Waypoint 经 `call 0x763610`（`0x6f17e9 mov ecx,[esi+0xd4]`→`0x6f17ef`；`0x6f1802 mov ecx,[esi+0xd8]`→`0x6f1808`）。每个写出器 call 前 3 条 push 恒为「取值寄存器 / 键立即数 / edi」（`edi` 由 `0x6f159d lea edi,[esi+0x24]` 装载），33/33。

**QZK4. 🔴 类别计数订正（推翻 §2.241 B「int 8 / id 3」）.** bool **21**（`0x5295f0`/`0x529560`）、int **6**（`0x5276d0`/`0x5275c0`，偏移 `+0x9c`/`+0xa0`/`+0xb4`/`+0xb8`/`+0xc0`/`+0xcc`）、sid **5**（`0x528a10`/`0x528660`，`+0xd0`/`+0xd4`/`+0xd8`/`+0xe0`/`+0xe4`）、house **1**（`0x475540`/`0x475610`），合 33，两侧逐类相同。根因：`Waypoint`/`TransportWaypoint` 走**字符串**读入器 `0x528a10`(`ret 0x14`) + 解码 helper `0x763690`，不在 int 组。四个 sid 键 helper 各不相同：`Tag→0x6e6310`、`Waypoint`/`TransportWaypoint→0x763690`、`Script→0x691c00`、`TaskForce→0x6e85f0`。

**QZK5. 🟡 装载器写站全表 38 条.** `0x6f1090` 内 `[esi+off]` 为目的操作数的 mov 共 **38**：reg 来源 **36**（不同 off **34**：`+0xe0`/`+0xe4` 各 2 条，属 `Script`/`TaskForce` 空值回填）+ imm **2**（`0x6f10f4 +0xc4←0` `c786c400000000000000`、`0x6f1112 +0xc8←-1` `c786c8000000ffffffff`）。**`+0xc4` = 唯一无键认领写站**。House 四写站：`0x6f10ee +0xc8←ebp`(`89aec8000000`，来自 `0x6f10dc call 0x475540`)、`0x6f10f4 +0xc4←0`、`0x6f110c +0xc4←eax`(`8986c4000000`，来自 `0x6f1107 call 0x502d30`)、`0x6f1112 +0xc8←-1`；判据 `0x6f10e5 call 0x510f60`。

**QZK6. 🟡 `0x510f60` = House 索引合法性检查（新取得）.** 体 **20 条** `[0x510f60,0x510fa6)`、2 个 `ret`（`0x510fa2 xor al,al` / `0x510fa5 mov al,1`），**无 `ret imm`**；八条连续 `cmp ecx` = **`0x117b..0x1182`**（8 值合法 House 索引），命中 `al=1`。`0x475540`（house 读，体 **62 条**、4 个 `ret 0xc`）在 `0x47557d` 调一次；`0x475610`（house 写，体 **76 条**、1 个 `ret 0xc`）在 `0x47564a` 调一次，`-2`/`-3` 写 `"<random>"@0x81c008`、`-1` 与越界保持 `"<none>"@0x817474`；`0x47569c mov edi,[ecx+esi*4]` + `0x4756a3 add edi,0x24` 取名，与 QZK3 的 `+0x24` 名字偏移口径一致。

**QZK7. 🟡 `0x6dd300` = Waypoint 行格式化宿主（新取得，QZJ4 到达点①②③闭合）.** 体 **249 条** `[0x6dd300,0x6dd5a5)`、5 个 ret；`0x6dd308 mov ecx,[esi+0x2c]` + `0x6dd30b call 0x6e3b60` 取行类型，**11 条 `cmp eax, imm`** 分派 `0xb`/`0xc`/`0x1a`/`0x22`/`0x26`/`0x27`/`0x28`/`0x2b`/`0x2d`/`0x2e`/`0x2f`；5 条 `.data` 格式串 push（`0x842bdc` `"%d,%d,%d,%d,%d,%d,%d,%d"` ×1、`0x842bc4` `"%d,%d,%s,%d,%d,%d,%d,%s"` ×2、另 3 条变体）。`0xa` 分支 `0x6dd3b3 mov ecx,[esi+0x44]` + `0x6dd4b6 call 0x763610` ⇒ **`[esi+0x44]` 是该行 Waypoint 数值源**。

**QZK8. 🟡 方法学三条（自错换得，均写入纪律）.** ① **键↔偏移配对禁用邻接法**：装载器把「下一键旧值预读」插在「当前键落点写」之前（`0x6f1187 push "Annoyance"` → `0x6f118d` 写 `+0xa5` 属 `Full`），邻接法产出 **10 例假不一致**；须按 reader 返回值寄存器（`0x5295f0`→`al`、`0x5276d0`→`eax`、`0x528a10`→`eax`、`0x475540`→`ebp`）会后置绑定。② **`ret` 立即数须与调用点压栈数交叉校验**：`0x5276d0` 全 5 个 ret 均 `c20c00`(0xc)、`0x5275c0` 为 `c21000`(0x10)；卡面曾把 int 读写成 0x10（自错 E1）。③ **`call [reg+disp]` 三臂法**：文本正则对齐臂对 `disp=0x64` 漏 8 处且 SIB 形式 `ff542464`(`0x7bad14`) 必错；字节臂 ∪ ModRM/SIB 臂 ∪ 边界裁决臂后，`disp=0x64` 49 站 **REAL 49 / FAKE 0**，`disp=0x68` 180 站 **REAL 135 / FAKE 45**。

**QZK9. 🟡 跨家族与自错（§2.12 规则 D 全复算）.** exec `#626`（hy4，27 回合 / 4.43 分钟，无 OVERTIME）**28 断言 0 FAIL**，T1–T12 与主会话一致，独立给出 bool 21/int 6/str 5/house 1 与早退分支 `0x6f185b`/`0x6f185e`。审计 `#627`（deepseek，14 回合 / 4.08 分钟，无 OVERTIME）报 TRUE 11 / FALSE 4（A9 重复计一次），**三条不重合 FALSE（A5/A9/A11）全部成立并采纳**（A5 写站 36 条 34 off；A9 store/load 方向；A11 `0x5276d0` ret 0xc）。**自错 5 条 0 进结论**：E1 int 读 ret 立即数（0x10→0xc）；E2 A9 方向错；E3 A5 把键数当写站数（33→38/34）；E4 邻接配对 10 例假不一致；E5 单臂漏 8 处 + SIB 误判。

**QZK10. ⚪ 收口与门禁.** R14_COMMON **§2.242** CR 保持 **1081**；GOAL **§1292** CR 保持 **337**；本段 **QZK** CR 保持 **137**；STATUS_BOARD 第 208 轮第四段 CR 保持 **0**（开局 **245 行 < 260** 未触发归档，ARCH CR 保持 **2952**）。判据 `_r209/m42_suite.py` **62 断言 0 FAIL**（S1 10 / S2 6 / S3 7 / S4 6 / S5 10 / S6 7 / S7 5 / S8 3 / S9 5 / S10 3，含 9 反控）。**门禁**：新增 `2.242` 使未钉节 2→3 越界，故**先重钉 `C16_FLOORS`**（钉入 2.240/2.241/2.242，`C16_FLOORS_SHA256` 同步重算）再跑三件门禁，重钉后未钉节 **0**。

**QZK11. ⚪ 未取得.** ① `0x6f1550` 前置 `0x410b90`（`"Name"`/`"UIName"`）与 `0x6f1090` 前置 `0x410a60` 的双侧不对称成因；② `0x6dd300` 11 条分派键中除 `0xa`(Waypoint) 外 10 键的行类型语义映射；③ `0x475610` 的 `[0xa83c9c]`/`[0xa83ca8]` 全局 House 数组容量语义；④ `0x528a10` 读缓冲 `0x889f64`（长度 `0x80`）与 `Script`/`TaskForce` helper 的失败路径；⑤ `0x407860` 第二形参签名残缺（R208 遗留）；⑥ `+0x6cc` 死存设计意图（R208 遗留）。
"""
BRD_TXT=u"""
## 🟢 R17 第 208 轮 · 第四段（2026-11-29）· TeamTypeClass vtable 0x7f47d0 RTTI 链闭合（10 基类 / 27 槽）+ slot[26]=0x6f1550 写回器与装载器 33 键双向对称（33/33）+ 类别计数订正 int 8→6 / id 3→5 + 0x510f60 House 值域 + 0x6dd300 Waypoint 行格式化宿主 + 间接调用三臂法

- **主攻（第一优先静态本体第二段）**：`0x7f47d0` 的 RTTI 链本轮闭合——`[-4]@0x7f47cc=0x80bf10` COL → `td=0x842d28`（`.?AVTeamTypeClass@@`）/ `chd=0x80bf00`（**numBase=10**：`TeamTypeClass`9→`AbstractTypeClass`8→`AbstractClass`7→`IPersistStream`2→`IPersist`1→`IUnknown`0→`IRTTITypeInfo`1→`IUnknown`0→`INoticeSink`0→`INoticeSource`0）；**连续 `.text` 槽恰 27 个**。
- **澄清**：slot[27]=`0x80bf40` **不是 vtable 槽**，是 `TD 0x842e90`（`VectorClass<DistributionObject<AITriggerTypeClass*>>`）的 RTTI 区（两 COL `0x80bf4c`/`0x80bf58` 均指该 TD）。判据：vtable 长度按「连续 `.text` 指针」截断，遇首个非 `.text` dword 即止。
- **双向对称表（核心新取得）**：`slot[26]=0x6f1550` 写回器体 **247 条** `[0x6f1550,0x6f1861)`、2 个 `ret 4`；**对 `[esi+off]` 零写**、读 33 条；入口 `0x6f1559 call 0x410b90`（`"Name"`/`"UIName"`）→ `je 0x6f185a` 早退。33 键偏移与装载器 **33/33 完全一致、0 例不一致**；取值三形态：直读 / `add reg,0x24` 取名（Tag/Script/TaskForce）/ `call 0x763610` 编码（Waypoint/TransportWaypoint）。
- **类别计数订正**：bool **21** / int **6** / sid **5** / house **1** = 33，两侧逐类相同。**推翻 §2.241 B「int 8 / id 3」**——`Waypoint`/`TransportWaypoint` 走字符串读入器 `0x528a10`(`ret 0x14`)+`0x763690`，不属 int 组；四个 sid 键 helper 各异（`0x6e6310`/`0x763690`×2/`0x691c00`/`0x6e85f0`）。
- **装载器写站全表 38 条**：reg 36（不同 off 34，`+0xe0`/`+0xe4` 各 2 回填）+ imm 2（`0x6f10f4 c786c400000000000000`、`0x6f1112 c786c8000000ffffffff`）；**`+0xc4` 唯一无键认领**（House 指针缓存）。
- **新取得 `0x510f60`** = House 索引合法性检查：体 20 条、2 个 `c3` ret（0/1）、八条连续 `cmp ecx` = `0x117b..0x1182`；`0x475540`（62 条/4 ret）与 `0x475610`（76 条/1 ret）各调一次，后者 `-2`/`-3`→`"<random>"`、`-1`/越界→`"<none>"`。
- **新取得 `0x6dd300`** = Waypoint 行格式化宿主：体 **249 条** `[0x6dd300,0x6dd5a5)`、5 ret、11 条 `cmp eax` 分派、5 条 `%d,…` 格式串；`0xa` 分支 `mov ecx,[esi+0x44]` + `call 0x763610` ⇒ R208 QZJ4 到达点①②③宿主闭合。
- **方法学三条**：① 键↔偏移配对禁用邻接法（10 例假不一致），须按 reader 返回值寄存器会后置绑定；② `ret` 立即数须与压栈数交叉校验（`0x5276d0` 全 5 ret = 0xc、`0x5275c0` = 0x10）；③ `call [reg+disp]` 须三臂并集（`disp=0x64` 49 站 REAL 49/FAKE 0，`0x68` 180 站 REAL 135/FAKE 45）。
- **判据**：`_r209/m42_suite.py` **62 断言 0 FAIL**（S1 10/S2 6/S3 7/S4 6/S5 10/S6 7/S7 5/S8 3/S9 5/S10 3，含 9 反控），全程 `md.disasm(count=1)` 递归可达定体 + `disasm_lite` 64KB 分块，无整段 `detail=True`，无孤儿进程；`gamemd.exe` sha256 `73201cc0…3476`。
- **跨家族**：exec `#626`（hy4，27 回合/4.43 分钟，无 OVERTIME）**28 断言 0 FAIL**，T1–T12 全一致；审计 `#627`（deepseek，14 回合/4.08 分钟，无 OVERTIME）TRUE 11 / FALSE 4（A9 重复计一次），**三条不重合 FALSE（A5/A9/A11）全部成立并采纳**。
- **自错 5 条 0 进结论**：E1 int 读 ret 立即数（0x10→0xc）；E2 A9 store/load 方向错；E3 A5 把键数当写站数（33→38/34）；E4 邻接配对 10 例假不一致（改寄存器绑定后 33/33）；E5 间接调用单臂漏 8 处 + SIB 误判（改三臂）。
- **落盘**：R14_COMMON §2.242 **CR 保持 1081**；GOAL §1292 **CR 保持 337**；LEAD_LOCK **QZJ→QZK CR 保持 137**；STATUS_BOARD 第 208 轮第四段 **CR 保持 0**（开局 **245 行 < 260** 未归档，ARCH CR 保持 **2952**）。备份均在 `R17_LEAD_BASELINE/` 以 `wx` 独占创建。
- **门禁**：新增 `2.242` 使未钉节 2→3 越界 ⇒ **先重钉 `C16_FLOORS`**（钉入 2.240/2.241/2.242）再跑三件门禁，重钉后未钉节 **0**，`C16_FLOORS_SHA256` 同步重算。
- **下轮优先（业务）**：① `0x410b90`（Name/UIName）与 `0x410a60` 的双侧不对称成因（沿用 S1 曲线）；② `0x6dd300` 余下 10 条分派键的行类型语义；③ `0x475610` 的 `[0xa83c9c]`/`[0xa83ca8]` House 数组容量；④ `0x528a10` 缓冲 `0x889f64`(`0x80`) 与 Script/TaskForce helper 失败路径。禁止元审计跑偏；已判死线继续禁投。
"""
def guard(p):
    b=open(p,'rb').read(); cr,sz=EXP[p]
    assert b.count(b'\r')==cr,(p,'CR',b.count(b'\r'),cr)
    assert len(b)==sz,(p,'B',len(b),sz)
    return b
def backup(p,tag,b):
    dst='%s/R209_%s_%s_%s.bak'%(BASE,tag,os.path.basename(p),hashlib.sha256(b).hexdigest()[:12])
    fd=os.open(dst,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644)
    try: os.write(fd,b)
    finally: os.close(fd)
    assert open(dst,'rb').read()==b
    print('BAK %s (%d B)'%(os.path.basename(dst),len(b)))
def append(p,txt,cr,tag):
    b=guard(p); backup(p,tag,b)
    s=b.decode('utf-8')
    if not s.endswith('\n'): s+='\n'
    s=s+txt
    open(p,'wb').write(s.encode('utf-8'))
    a=open(p,'rb').read()
    assert a.count(b'\r')==cr,(p,a.count(b'\r'))
    assert a.decode('utf-8')==s
    print('OK  %-22s %8d B (was %8d) CR=%d'%(os.path.basename(p),len(a),len(b),a.count(b'\r')))
    return a
append(R14,R14_TXT,1081,'r14')
append(GOAL,GOAL_TXT,337,'goal')
append(LOCK,LOCK_TXT,137,'lock')
append(BRD,BRD_TXT,0,'brd')
