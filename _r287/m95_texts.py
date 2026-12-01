# -*- coding: utf-8 -*-
S2 = """
## 2.331

**R287 · 订正 TabClass 主视图虚表基址为 0x7edfb4（否证 R286 的 0x7edfe0）+ 命令槽元素类定案为 ShapeButtonClass（0x7e8088 / COL 0x7fffb8）+ 槽 0x48 与 0x2c 的跨类共享实现律（17⊆20）+ 两处 25 槽运行期遍历循环**

**A · 开局问题与判别观察.** 问：R286 记「`0x6d0680` 全镜像唯一出现在 `.rdata 0x7edfdc` = 虚表 `0x7edfe0` 槽 0」，但 `0x7edfdc` 比 `0x7edfe0` 低 4 字节，槽号会算成 −1；到底哪张虚表的哪个槽装了分发器？判别观察：(i) 类构造器把哪个立即数写进 `[this]`；(ii) 该立即数前一个 dword 是否 MSVC COL 且 offset 与该视图相符；(iii) 该立即数作为 dword 在全镜像的出现次数（构造器站点数与静态指针数之差）。

**B · 订正（否证 R286「0x7edfe0 槽 0」）.** TabClass 主视图虚表基址 = **`0x7edfb4`**，`0x7edfdc` = `0x7edfb4 + 0x28` = **零基槽 10**。三条独立证据：
- 两个类构造器都把 `0x7edfb4` 写入 `[this]`：`0x5be9c7` 与 `0x6cfe86` 均 `c7 06 b4 df 7e 00`（`mov dword [esi],0x7edfb4`）；同函数内 `+0x5518` 次视图写 `0x7edfac`（`0x5be9cd` `c786 18550000 acdf7e00`、`0x6cfe6e` `c707 acdf7e00`，后者 `edi` 由 `0x6cfe30 lea edi,[esi+0x5518]` 得到）。
- `0x7edfb0`（基址前一个 dword）= COL `0x805ea0`：sig 0、**offset 0**、pTD `0x816c58` = `.?AVTabClass@@`、pCHD `0x805e90`（numBase 10，末位 `.?AVINoticeSink@@` mdisp `0x5518`）；`0x7edfa8` = COL `0x805e48`：offset **`0x5518`**、**同一** pTD 与**同一** pCHD ⇒ 0x7edfac 才是 `+0x5518` 视图（R286 此点正确）。
- `0x7edfb4` 起连续 **55** 个 dword 全部落在 `.text`，终止于 `0x7ee090 = 0`；`0x7edfe0` 作为 dword 全镜像 **0** 命中（若它是基址，则 `0x7edfdc` 落在基址之前，槽号 −1，自相矛盾）。反控：三候选基址给出互不相同的槽号 —— `0x7edfb4`→槽 10、`0x7edfb8`→槽 9、`0x7edfe0`→槽 −1。

**C · 主视图槽表与分发器 5 处间接调用折算（新事实）.** 实测槽值：槽 10 `0x6d0680`（分发器）、槽 11 `0x4f43f0`、槽 12 `0x4f4410`、槽 13 `0x4f4450`、槽 14 `0x4f42f0`、槽 16 `0x6d0a20`、槽 18 `0x4c9150`（= `33 c0 c3`，纯 `xor eax,eax; ret` 桩）。据此把分发器内的间接调用折算到具体实现：`0x6d06ba`/`0x6d08e6`/`0x6d095e` 的 `ff 50 38`（`call [reg+0x38]`）→ `0x4f42f0`（`a1 24738800` = `mov eax,[0x887324]`，全局 getter）；`0x6d0883` `ff 52 34` → `0x4f4450`；`0x6d08c8` `ff 52 30` → `0x4f4410`。

**D · 命令槽元素类定案：ShapeButtonClass（新事实）.** 槽数组元素虚表 `0x7e8088` 前一个 dword = COL `0x7fffb8`：offset 0、pTD `0x8202b8` = `.?AVShapeButtonClass@@`、pCHD `0x7fffa8` numBase 5，五基类为 ShapeButtonClass / ToggleClass / ControlClass / GadgetClass / LinkClass（mdisp 全 0）。`0x7e8088` 起 **35** 个 `.text` 槽，第 36 个 `0x7e8114 = 0x800010`（ToggleClass 的 COL）。⇒ 25 个「命令槽」元素是 Gadget 派生的 UI 按钮实例，不是抽象命令状态结构；同类槽 0x38 实现者与 TabClass 主视图不同（`0x488690` vs `0x4f42f0`），两类互非同族。

**E · 槽 0x48 / 0x2c 跨类共享实现律（新事实，17 ⊆ 20）.** `0x4e1960`（= `c6 41 1c 01 c3`，`mov byte [ecx+0x1c],1; ret`）在 `.rdata` 出现 **17** 次，17/17 全部位于「某虚表 + **0x48**」；`0x4e1570`（`0x2c` 槽实现者，循环体 + `ret 4` 尾转 `[eax+0x6c]`）出现 **20** 次，20/20 全部位于「虚表 + **0x2c**」；且 17 个「槽 0x48 = 0x4e1960」的虚表**全部**包含在 20 个「槽 0x2c = 0x4e1570」的集合内。覆盖类名含 ControlClass / GadgetClass / ToggleClass / ShapeButtonClass / EditClass / DropListClass / GaugeClass / SliderClass / TextButtonClass / TextLabelClass 等。

**F · 0x723ea0 / 0x723eb0 的真实转发落点（补强 R286）.** 二者均为 9 字节 thunk：`8b 01 c6 41 2d 01|00 ff 60 48`（`mov eax,[ecx]; mov byte [ecx+0x2d],<1|0>; jmp [eax+0x48]`），仅第 5 字节 imm8 不同。`0x11c7`/`0x11c8` 分支的 `ecx` 是槽地址 ⇒ `[ecx] = 0x7e8088` ⇒ 尾转发必落 `0x4e1960`，即在进入/退出时**同时**置 `[slot+0x1c] = 1`。故 `+0x2d` 与 `+0x1c` 是两个并行状态字节，`+0x2d` 由 thunk 自身读写，`+0x1c` 由被转发到的槽 18 写。

**G · 槽数组 0xb0c1c0 的构造链背书（新事实）.** `0x6cfba0`：`be c0c1b000`（`mov esi,0xb0c1c0`）、`bf 19000000`（`mov edi,0x19` = 25）、`call 0x69dcf0`、`83 c6 60`（`add esi,0x60`）、`4f`（`dec edi`）⇒ 25 次 × 0x60 = **0x960**，`0xb0c1c0 + 0x960 = 0xb0cb20`（恰为 Deploy 命令全局，数组末端贴住映射表区）。元素构造器 `0x69dcf0` 的顺序：先 `call 0x723e60`（基类构造，装 `0x7e8118` = ToggleClass，`ret 0x14`，清 `+0x2c/+0x2d/+0x30`），再显式清零 `+0x34/+0x38/+0x3c/+0x40/+0x44/+0x48/+0x4c/+0x55/+0x5c`，从 `[0x87f6c4]` 拷入 `+0x50`，最后 `0x69dd23` `c7 06 88807e00` 覆写 `[esi] = 0x7e8088`。全镜像 `0x7e8088` 出现 6 次，全部是装表指令，数据段 0 处静态指针 ⇒ 元素只能在运行期由该构造器建立。

**H · 两处 25 槽运行期遍历循环（新事实）.** `0x6d04d1..0x6d04ea`：`call [eax+0x20]` → `add esi,0x60` → `cmp esi,0xb0cb20` → `jl`，另一段 `0x6d04d9..0x6d04ea` `call [eax+0x34]`；`0x6d05cc mov edi,0xb0c1c0` 起 `0x6d05d1..0x6d05e2`：`call [edx+0x34]` + `83 c7 60 add edi,0x60` + `81 ff 20cbb000 cmp edi,0xb0cb20` + `7c ed jl`。两处上界常量与构造区间一致，均为 25 次。

**I · 子代理复算（执行卡 2 张）.** 卡 A（R287-A-HANDLERS）：8 个直连/二选一处理函数全部以 `ret` 终结（0x731af0 体内前向链式跳转后于 `0x731b4d` `ret`；0x730af0 于 `0x730b6c` `e9 c8010000` 前向跳 `0x730d39` 后仍 `ret`）；体内**0 处**「命令槽相对」访问（4 处 `[reg+<0x60]` 分别是 `[esp+0x13]` 栈、`[eax+0x2c]` 间接调用、`[ecx+0x14]`/`[esi+0x14]` 为 TabClass this），写集合与读集合均为空。卡 B（R287-B-TEAM）：`edi = eax − [0xb0cc20] + 1 ∈ 1..3` 是 Team01..03 连续 id 区间上的 1-based 槽号；`0x730990` 为纯谓词（0 处内存写，`al=1` 出自 `0x7309f7 b001`、`al=0` 出自 `0x7309fe 32c0`）；`0x730a10` 非谓词；`0x7310d0` 是单函数体 `0x7310d0..0x73112e`（`0x73112f = 90` 与 `0x731130` 分隔），段 1 清 `[esi+0x214]`。

**J · 否证清单（5 条）.** ① R286「`0x7edfe0` 槽 0 = `0x6d0680`」（本条订正为 `0x7edfb4` 槽 10，`0x7edfe0` 全镜像 0 命中）；② 卡 A 的输入前提「handler 入口 `ecx` = 命令槽基址」（实际上 `ecx` 恒为 TabClass this，槽地址只在 `eax` 中算出）；③ 主会话 `_r287/m50_final.py` 自身首版 6 条错判（判据写成「第 5 字节」却比整串、槽数用 80 作上限越过 COL、函数定界把前向 `jmp` 当作终结、`rd(0x6d07ee,2)` 多读 1 字节、Σ 集合方向写反、把 `0x4c9150` 当 `ret` 桩而实为 `xor eax,eax; ret`）；④ 审计员报的 `0x6d04dc call [eax+0x34]`（实为 `0x6d04de`，`0x6d04dc` 是 `mov ecx,edi`）；⑤ 子代理卡 A 报 `0x730af0` 以 `ret` 收尾（末指令是 `jmp`，但其控制流仍终结于 `ret`，故「以 ret 终结」成立、逐字节形态需按前向链式跳转解释）。

**K · 未取得.** ① `0x80ef` / `0xc0ef` 两个 id 空洞的来历；② Team02（`0xb0cc28`）写而不读的用途；③ 槽 0x18 实现者（`0x4e1960`）所写 `+0x1c` 的语义与读者；④ `[slot+0x2d]` 与 `[slot+0x1c]` 两个状态字节的先后依赖；⑤ 两处 25 槽遍历循环的宿主函数定界与业务名。

**L · 子代理实际用量.** #961 hy4flash-free/exec 卡 R287-A-HANDLERS（80 轮配额）实测 **15 轮 / 5.42 min**，交付 `_r287/cardA.py` + `_r287/cardA.txt`（10/10 PASS）；#962 hy4flash-free/exec 卡 R287-B-TEAM（80 轮配额）实测 **11 轮 / 3.20 min**，交付 `_r287/cardB.py` + `_r287/cardB.txt`（17/17 PASS）；#963 deepseek/recheck 卡 R287-AUDIT（跨家族只读，50 轮配额）实测 **29 轮 / 5.13 min**，交付 `_r287/audit/auditA.py` + `auditA.txt`（23/23 PASS），结论主张 1 / 主张 2 均 CONFIRMED，并补报「R286 槽 0 应为槽 10」。并发峰值 3 ≤ MAX_SUBAGENTS=4。三卡结论均由主会话脚本复算。

**M · 复算入口.** `_r287/m52_final.py`（35 项正反控全 PASS）、`_r287/m80_final2.py`（23 项全 PASS，含槽表折算）、`_r287/m82_auditrecheck.py`（7 项全 PASS，审计员补报复算）、`_r287/m61_slotverify.py`（15 项全 PASS，构造链）、`_r287/m11_shared.py`（0x4e1960 17 处 / 0x4e1570 20 处逐条虚表归属与类名）、`_r287/m22_img.py`（全镜像 dword 站点扫描）。
"""
LED = """
## §1384 · R287 订正 TabClass 主视图虚表基址为 0x7edfb4（否证 R286 的 0x7edfe0 槽 0）+ 命令槽元素类定案为 ShapeButtonClass（COL 0x7fffb8，numBase 5）+ 槽 0x48/0x2c 跨类共享实现律 17⊆20 + 槽数组 25×0x60 构造链与两处运行期遍历循环字节实证

**A · 订正（否证既有项）.** TabClass 主视图虚表基址 = `0x7edfb4`，`0x7edfdc` = 基址 + `0x28` = **零基槽 10**（R286 记为「`0x7edfe0` 槽 0」，不成立）。三条独立证据：(1) 两构造器 `0x5be9c7` / `0x6cfe86` 均 `c7 06 b4 df 7e 00` 写 `[this] = 0x7edfb4`，同函数内 `+0x5518` 写 `0x7edfac`（`0x5be9cd` `c78618550000 acdf7e00`；`0x6cfe6e` `c707 acdf7e00`，edi 来自 `0x6cfe30 lea edi,[esi+0x5518]`）；(2) `0x7edfb0` = COL `0x805ea0`（offset 0、pTD `0x816c58` = `.?AVTabClass@@`、pCHD `0x805e90` numBase 10、末位 `.?AVINoticeSink@@` mdisp `0x5518`），`0x7edfa8` = COL `0x805e48`（offset `0x5518`、同 pTD 同 pCHD）；(3) `0x7edfb4` 起 55 dword 全 `.text`，止于 `0x7ee090 = 0`，`0x7edfe0` 全镜像 0 命中（若为基址则槽号为 −1）。反控：`0x7edfb4`/`0x7edfb8`/`0x7edfe0` 分别给槽 10 / 9 / −1，互不相同。

**B · 主视图槽表与间接调用折算.** 槽 10 `0x6d0680`、11 `0x4f43f0`、12 `0x4f4410`、13 `0x4f4450`、14 `0x4f42f0`、16 `0x6d0a20`、18 `0x4c9150`（`33c0c3` 纯桩）。分发器 `0x6d06ba`/`0x6d08e6`/`0x6d095e` 的 `ff5038` → `0x4f42f0`（`a124738800` = `mov eax,[0x887324]`）；`0x6d0883` `ff5234` → `0x4f4450`；`0x6d08c8` `ff5230` → `0x4f4410`。

**C · 命令槽元素类定案.** `0x7e8088` 前导 COL `0x7fffb8`（offset 0、pTD `0x8202b8` = `.?AVShapeButtonClass@@`、pCHD `0x7fffa8` numBase 5：ShapeButtonClass/ToggleClass/ControlClass/GadgetClass/LinkClass，mdisp 全 0）；`0x7e8088` 起 35 个 `.text` 槽，第 36 个 `0x7e8114 = 0x800010`。⇒ 槽元素是 Gadget 派生 UI 控件实例；同类槽 0x38 实现者 `0x488690` 与 TabClass 主视图 `0x4f42f0` 不同。

**D · 跨类共享实现律 17 ⊆ 20.** `0x4e1960`（`c6411c01c3` = `mov byte [ecx+0x1c],1; ret`）`.rdata` 17 处，17/17 位于「虚表 + 0x48」；`0x4e1570`（0x2c 槽，循环 + `ret 4` 尾转 `[eax+0x6c]`）20 处，20/20 位于「虚表 + 0x2c」；17 个前者虚表全部包含于 20 个后者虚表集合。

**E · thunk 转发落点.** `0x723ea0`/`0x723eb0` = 9 字节 `8b01 c6412d 01|00 ff6048`，仅 imm8 不同；`ecx` = 槽地址 ⇒ `[ecx]=0x7e8088` ⇒ 尾转发落 `0x4e1960`，进入/退出时**同时**置 `[slot+0x1c]=1`，与 `+0x2d` 并行。

**F · 槽数组构造链.** `0x6cfba0` `bec0c1b000` / `bf19000000`（25）/ `call 0x69dcf0` / `83c660` / `4f`；`0xb0c1c0 + 25*0x60 = 0xb0cb20`（恰为 Deploy 全局）。元素构造器 `0x69dcf0`：`call 0x723e60`（装 `0x7e8118` ToggleClass，`ret 0x14`，清 `+0x2c/+0x2d/+0x30`）→ 清零 `+0x34/+0x38/+0x3c/+0x40/+0x44/+0x48/+0x4c/+0x55/+0x5c` → 从 `[0x87f6c4]` 拷 `+0x50` → `0x69dd23 c70688807e00` 覆写 `[esi]=0x7e8088`。全镜像 `0x7e8088` 6 处全为装表指令，数据段 0 静态指针。

**G · 两处 25 槽遍历循环.** `0x6d04d1..0x6d04ea`（`call [eax+0x20]` + `call [eax+0x34]`，`cmp esi,0xb0cb20`，`jl`）与 `0x6d05cc..0x6d05e2`（`mov edi,0xb0c1c0`、`call [edx+0x34]`、`83c760`、`81ff20cbb000`、`7ced`），上界常量与构造区间一致。

**H · 子代理与复算.** #961 hy4flash-free/exec 卡 R287-A-HANDLERS（80 轮配额）实测 15 轮 / 5.42 min（`_r287/cardA.py`+`cardA.txt`，10/10 PASS）；#962 hy4flash-free/exec 卡 R287-B-TEAM（80 轮配额）实测 11 轮 / 3.20 min（`_r287/cardB.py`+`cardB.txt`，17/17 PASS）；#963 deepseek/recheck 跨家族只读卡 R287-AUDIT（50 轮配额）实测 29 轮 / 5.13 min（`_r287/audit/auditA.py`+`auditA.txt`，23/23 PASS，主张 1/2 均 CONFIRMED，补报「R286 槽 0 应为槽 10」）。主会话复算 `_r287/m52_final.py` 35 项、`m80_final2.py` 23 项、`m82_auditrecheck.py` 7 项、`m61_slotverify.py` 15 项全 PASS。否证 5 条（R286 槽 0、卡 A 的 ecx 前提、主会话自身 6 条初版错判、审计员 0x6d04dc 实为 0x6d04de、卡 A 对 0x730af0 末指令形态的描述）。未取得 5 项（0x80ef/0xc0ef 空洞来历、Team02 写而不读、`+0x1c` 语义与读者、两状态字节依赖次序、遍历循环宿主函数定界）。
"""
LOCK = """
**RK · R287.**

**A · 订正.** TabClass 主视图虚表基址 `0x7edfb4`（非 R286 记的 `0x7edfe0`），`0x7edfdc = 基址+0x28` = 零基槽 10。证据：`0x5be9c7`/`0x6cfe86` 均 `c706b4df7e00`；`0x7edfb0` = COL `0x805ea0`（offset 0、pTD `.?AVTabClass@@`、pCHD numBase 10）；`0x7edfb4` 起 55 槽全 `.text` 止于 `0x7ee090=0`；`0x7edfe0` 全镜像 0 命中。反控 `0x7edfb4/0x7edfb8/0x7edfe0` → 槽 10/9/−1。

**B · 命令槽元素类.** `0x7e8088` 前导 COL `0x7fffb8`，pTD `.?AVShapeButtonClass@@`，numBase 5（ShapeButtonClass/ToggleClass/ControlClass/GadgetClass/LinkClass，mdisp 全 0），35 个代码槽止于 `0x7e8114=0x800010` ⇒ 槽元素是 Gadget 派生 UI 控件。

**C · 共享实现律.** `0x4e1960`（`c6411c01c3`）17 处全在「虚表+0x48」；`0x4e1570` 20 处全在「虚表+0x2c」；17⊆20。`0x723ea0/0x723eb0` 9 字节 thunk 尾转发 `[eax+0x48]`，`ecx`=槽地址 ⇒ 落 `0x4e1960` 置 `[slot+0x1c]=1`。

**D · 构造与遍历.** `0x6cfba0` 25 次 × `0x60` 调 `0x69dcf0`（先 `call 0x723e60` 装 `0x7e8118`，末尾 `0x69dd23` 覆写 `0x7e8088`）；`0xb0c1c0+0x960=0xb0cb20`。两处 25 槽遍历循环 `0x6d04d1..0x6d04ea`、`0x6d05cc..0x6d05e2`（上界常量 `0xb0cb20`、步长 `0x60`）。

**E · 子代理.** #961 hy4flash-free/exec 卡 R287-A-HANDLERS（80 轮配额）15 轮 / 5.42 min；#962 hy4flash-free/exec 卡 R287-B-TEAM（80 轮配额）11 轮 / 3.20 min；#963 deepseek/recheck 卡 R287-AUDIT（50 轮配额）29 轮 / 5.13 min。并发峰值 3 ≤ MAX_SUBAGENTS=4。三卡结论均由主会话复算（`_r287/m52_final.py` 35 项、`m80_final2.py` 23 项、`m82_auditrecheck.py` 7 项、`m61_slotverify.py` 15 项全 PASS）。

**F · 否证.** R286「`0x7edfe0` 槽 0」；卡 A 的「handler 入口 ecx = 命令槽基址」前提；主会话 m50 首版自身 6 条错判；审计员 `0x6d04dc` 实为 `0x6d04de`；卡 A 对 `0x730af0` 末指令形态的描述（末指令是 `jmp`，控制流仍终结于 `ret`）。

**G · 未取得.** ① `0x80ef`/`0xc0ef` 空洞来历；② Team02 写而不读的用途；③ `+0x1c` 语义与读者；④ `+0x2d`/`+0x1c` 依赖次序；⑤ 两处遍历循环宿主函数定界。
"""
open('/tmp/r287_S2.md','w').write(S2)
open('/tmp/r287_LED.md','w').write(LED)
open('/tmp/r287_LOCK.md','w').write(LOCK)
print('S2',len(S2.encode()),'LED',len(LED.encode()),'LOCK',len(LOCK.encode()))
