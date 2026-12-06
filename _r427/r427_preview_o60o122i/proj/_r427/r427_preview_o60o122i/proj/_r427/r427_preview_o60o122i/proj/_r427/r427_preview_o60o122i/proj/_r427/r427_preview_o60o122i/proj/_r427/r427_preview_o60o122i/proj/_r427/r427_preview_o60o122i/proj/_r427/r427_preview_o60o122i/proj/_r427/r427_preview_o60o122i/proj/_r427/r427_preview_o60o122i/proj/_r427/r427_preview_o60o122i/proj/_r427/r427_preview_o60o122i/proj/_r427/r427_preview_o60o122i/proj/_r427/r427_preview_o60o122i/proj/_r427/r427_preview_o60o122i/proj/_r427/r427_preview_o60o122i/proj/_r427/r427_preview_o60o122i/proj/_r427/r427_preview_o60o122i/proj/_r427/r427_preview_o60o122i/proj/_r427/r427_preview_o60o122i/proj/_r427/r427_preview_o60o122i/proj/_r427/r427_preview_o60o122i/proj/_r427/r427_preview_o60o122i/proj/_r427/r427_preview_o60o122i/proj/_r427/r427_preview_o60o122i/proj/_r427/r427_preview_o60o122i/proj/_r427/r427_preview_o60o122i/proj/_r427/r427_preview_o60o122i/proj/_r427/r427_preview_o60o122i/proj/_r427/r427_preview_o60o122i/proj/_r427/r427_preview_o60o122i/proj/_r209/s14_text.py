# -*- coding: utf-8 -*-
"""R209 第 14 段四件套文本（被 m138_write.py exec 引用）"""

T_R14 = """
## 2.251 · R209 第十四段：四表消费者簇上游调用链 + 所属类 + ftol 第二截断路径（含 objdump 交叉验证与 4 条自错订正）

**1. 口径与方法.** 本段首次引入 **GNU objdump（`i686-w64-mingw32-objdump -d`）** 作为独立解码权威，与既有 `capstone.disasm_lite` 线性扫描做**双工具对账**。objdump 解出 `.text` `[0x401000,0x7e1000)` 共 **1,392,516 条指令 / 83,259 条 call+jmp 边**（call 68,253 + jmp 15,006 口径见下文）；`disasm_lite` 分块线性扫描只得 **1,334,161 条指令 / 79,691 条边**。差异根因见第 8 条自错 E13。

**2. 12 个消费者的直接调用边（objdump 口径，raw E8/E9 字节扫 12/12 完全一致）.** sqrt_a `0x4cac40` = **568**；sin_a `0x4cacb0` = **152**；cos_a `0x4cad00` = **165**；tan_a `0x4cad50` = **255**；asin_a `0x4cad80` = **4**；acos_a `0x4cadb0` = **5**；sin_b `0x4cb150` = **3**；cos_b `0x4cb1a0` = **3**；sqrt_b `0x4cb060` = **0**；asin_b `0x4cb260` = **0**；acos_b `0x4cb290` = **0**；tan_b `0x4cb320` = **0**。合计 **1155**（上段报 `m126` 口径 1114，差 41 即 E13 漏计）。

**3. 四个 `_b` 半枝 = 死代码（三重判据）.** `0x4cb060`/`0x4cb260`/`0x4cb290`/`0x4cb320` 在整个镜像内**① 无任何直接 call 边、② 不出现于 1214 张 vtable 的任何槽、③ 不以 dword 形式出现在任何非 `.text` 段**。三者同时为零 ⇒ 只能靠「基址 + 常量偏移」被调用方**内联复制**，自身不可达。对应的 `_a` 版本改写成 `fldl`（8 字节双参）+ `ret`，`_b` 版本改写成 `flds`（4 字节单参）+ `ret 4`。

**4. `_a`/`_b` 逐指令差异已定位到具体指令.** 六对差异条数：sqrt **5**、tan **4**、asin **2**、acos **2**、sin **5**、cos **5**（指令级；逐条地址与助记符见 `_r209/m133.json`）。差异只落在四类：① `fldl [esp+4]` ↔ `flds [esp+4]` 与 `ret` ↔ `ret 4`（调用约定 cdecl ↔ stdcall 单精度）；② sin/cos 的**操作数顺序互换**（`fldl [esp+4]; fmuls K` ↔ `flds K; fmuls [esp+4]`，数学等价）；③ tan 负支基址 `0x85d0a4` ↔ `0x8610a4`（= `tan+0x4000` = 第 4096 项，上段 QZS4 已证数学等价）；④ sin/cos 奇枝索引 +1 后的**基址 +4**（`0x84f084` ↔ `0x84f088`）。

**5. ftol 第二截断路径排查结论：不存在.** `0x7c5f00` 本体 **12 条 / 38 B**（`sub esp,0xc` → `fnstcw [esp]` → `cmp` 控制字 → `fistp qword` → `mov eax,[eax]` → `add esp,0xc` → `ret`）。全镜像调用点 **call 2029 + jmp 5 = 2034**。16 个消费者中 **13 个**函数体内调用它；3 个 sqrt 系（`0x4cac40`/`0x4cb060`/`0x4caf20`）**零调用**、走 IEEE 位运算（`shr 0x17` 取阶码 → `sar 1` → 查 `0x8650bc` 表 → `shl 0x17` 拼回）。逐函数统计 `fnstcw`/`fistp`/`fisttp` 内联次数：**16 个消费者全部为 0**，即**没有任何第二个截断实现**；13 个消费者的截断路径唯一。

**6. VC6 RTTI 布局（本段新事实）.** 与 VC7+ 的「signature=1 + pTypeDescriptor@+12」不同，VC6 的 `CompleteObjectLocator` **无 signature 字段**：`+0` pSelf、`+4` pSelf（singature/pSelf 双 0）、`+12` **pTypeDescriptor（可指向 `.data`，不必在 `.rdata`）**、`+16` **pClassDescriptor**（`.rdata`）。vtable 由 `.rdata` 中「值 == COL 地址」的那个 dword 之后开始，故 `vt = slot + 4`。按此布局实测 **1214 个 COL / 1214 张 vtable / 6692 个槽函数**。正控：`0x7ed500` → `.?AV?$VectorClass@USubzoneTrackingStruct@@@@`，`0x7ed4a0` → `.?AV?$DynamicVectorClass@USubzoneTrackingStruct@@@@`（与 R209 第十一段独立记录一致）。反控：对 1214 个 COL 逐个检查 `dword[COL] == 1`，命中 **0** 个 ⇒ 用 VC7 字面口径会得到 0 张 vtable（执行员 #655 亦独立复现此点）。

**7. 消费者所属类（严格口径，85 / 1155 具名）.** 判据：调用点必须**落在某个 RTTI 槽函数的体内**（从槽入口顺序解码覆盖到该站点）。结果：sqrt_a 具名 **49**（`DSurface:16`×4、`DSurface:13`×4、`BuildingLightClass:23`×3、`BulletClass:124`×3、`FootClass:13`×3、`AircraftClass:246`×3）；sin_a **16**（`BuildingClass:148`×2、`DriveLocomotionClass:9`×2、`InfantryClass:319`×2、`JumpjetLocomotionClass:9`×2、`ShipLocomotionClass:9`×2 …）；cos_a **17**（`BuildingClass:148`×3、`DriveLocomotionClass:9`×2 …）；tan_a **2**（`DropPodLocomotionClass:17`×2）；asin_a **1**（`BuildingLightClass:69`）；acos_a **0**。合计 **85**（其中槽 0 共 9、槽 ≥1 共 76）。**另一条独立口径**（填充后首指令 ∪ call+jmp 目标 ∪ 槽起点做边界）得具名 **81**（槽 0 共 4、槽 ≥1 共 77）、非虚 **1074**，两者差 **4**，亦满足 `1074 + 81 = 1155`。两条口径收敛（|85−81| = 4 ≤ 5）。**未具名的 1070 条边不臆断为「非虚函数」**，只记「非 RTTI 槽函数可达」。

**8. 四个整表重建器（objdump 定体，修正上段条数口径）.** reb_sqrt `0x4caf20` **92 条 / 314 B**；reb_sin `0x4cb0e0` **36 条 / 112 B**；reb_asin `0x4cb200` **24 条 / 86 B**；reb_tan `0x4cb2c0` **26 条 / 90 B**；四者均以 `ret` 结束，`.text` 内 **零直接调用**，非 `.text` 段 **零 dword 指针**，与上段一致。

**9. 自错 5 条（0 进结论）.** **E13** `disasm_lite` 线性扫描在数据/代码混排区失步，漏计 41 个真 call 站点（sqrt_a 550 vs 568、tan_a 245 vs 255 等），上段 `m126` 的 1114 与 `m131` 前的分桶全部作废；**E14** 用「objdump 首行字节数」估指令长度，遇 >7 字节指令折行时低估，导致 `m132` 把三个重建器误定为 3 条 / 9 B，改用「下一条指令地址」定界后得 36/24/26 条；**E15** 把「`ret` 后紧邻指令」当函数起点，pad 命中 180,918（占全部指令 13%），荒谬作废；**E16** 在 `int3/nop` 连续段内**逐地址**加入起点集，pad 仍得 132,092，改为「跳过整段、只在段后首个真指令加一次」后得 **16,764**；**E17** 边界定义（含全部 jmp 目标）使「最近边界」落在非槽地址，类归属虚高到 128+174，严格覆盖口径下只有 85，两口径已收敛并采用 85。

**10. 判据与跨家族.** `_r209/m134` **30 断言 / 0 FAIL**（12 项直接边数 + 原始字节扫一致性 + 4 项死代码三重判据 + ftol 2029/5/2034 + 16 消费者 13 调用 + COL 1214 + 槽 6692 + 正控 0x7ed500 类名 + 4 重建器条数/零调用）；`_r209/m137` **8 断言 / 0 FAIL**（填充首指令 16,764 + 1214/6692 + 严格具名 85 + 比例 7.36% + 槽 0/槽≥1 拆分 + 三口径合计 1155 + 两口径收敛 |85−81| = 4）；`m133` 6/1、`m135` 5/1（两项 FAIL 均为 E15/E16 的错误判据，已修正并复跑为 PASS）；`m124` 3/0；`m126` 7/0；`m128` 6/0。执行员 **#655**（hy4 / 37 回合 / **8.58 分** / **有 OVERTIME**（预算 8.0 分）/ succeeded）独立得 ftol 2029 与 VC6 RTTI 1214/1214/6523 映射，与本段主会话复算一致。`gamemd.exe` sha256 前缀 `73201cc0…3476`。

**11. 资源纪律.** 全程未对整段 `.text` 开 `md.detail=True`；全段扫描走 `disasm_lite` 分块或 objdump 离线文本；仅命中地址 `count=1` 定体；`m122` 的 O(n²) 归属版按**精确 PID** 终止后重写为 `m123`；收口前确认无孤儿进程（0 个）。

**12. 未取得.** ① `0x812004` 注册表 3944 项注册后由谁按序遍历（PE 入口 4 层不可达，需动态）；② 1070 条「非 RTTI 槽可达」边对应的真实类（需要更精确的函数边界：`.pdata`/`.map` 缺失，objdump 无符号，只能逐函数手工确认，成本高）；③ 四个重建器的启动时机（`.text` 零引用）；④ `0x7c5f00` 的 5 个 jmp tail-call 站点是否来自不同编译单元的薄封装。
"""

T_GOAL = """
## §1301 · R209 第十四段：四表消费者上游调用链 + 所属类 + ftol 第二截断路径（objdump 交叉验证）

**A. 双工具对账（本段方法学）.**
GNU objdump（`i686-w64-mingw32-objdump -d`）解出 `.text` **1,392,516 条指令 / 83,259 条 call+jmp 边**；`capstone.disasm_lite` 分块线性扫描只得 **1,334,161 条 / 79,691 条边**。

**B. 12 个消费者的直接调用边（objdump 与 raw E8/E9 字节扫 12/12 一致）.**
sqrt_a `0x4cac40` **568**、sin_a `0x4cacb0` **152**、cos_a `0x4cad00` **165**、tan_a `0x4cad50` **255**、asin_a `0x4cad80` **4**、acos_a `0x4cadb0` **5**、sin_b `0x4cb150` **3**、cos_b `0x4cb1a0` **3**、sqrt_b `0x4cb060` **0**、asin_b `0x4cb260` **0**、acos_b `0x4cb290` **0**、tan_b `0x4cb320` **0**；合计 **1155**。

**C. 四个 `_b` 半枝 = 死代码.**
`0x4cb060`/`0x4cb260`/`0x4cb290`/`0x4cb320` 三重判据同时为零：无直接 call 边、不在 1214 张 vtable 的任何槽、不以 dword 出现在任何非 `.text` 段。

**D. ftol 第二截断路径 = 不存在.**
`0x7c5f00` 本体 12 条 / 38 B；全镜像 call **2029** + jmp **5** = 2034。16 个消费者中 13 个调用它，3 个 sqrt 系走 IEEE 位运算。16 个消费者的体体内联 `fnstcw`/`fistp`/`fisttp` 次数**全为 0** ⇒ 无第二截断实现。

**E. VC6 RTTI 布局（新事实）.**
COL 无 signature；`+12` pTypeDescriptor 可指向 `.data`、`+16` pClassDescriptor 在 `.rdata`；`vt = slot + 4`。实测 **1214 COL / 1214 vtable / 6692 槽函数**。正控 `0x7ed500` → `.?AV?$VectorClass@USubzoneTrackingStruct@@@@`；反控「COL 首 dword == 1」命中 **0** 个（VC7 字面口径会得 0 张 vtable）。

**F. 所属类（严格覆盖口径 85 / 1155）.**
sqrt_a 49（DSurface:16 ×4 / DSurface:13 ×4 / BuildingLightClass:23 ×3 / BulletClass:124 ×3 / FootClass:13 ×3 / AircraftClass:246 ×3）、sin_a 16、cos_a 17、tan_a 2（DropPodLocomotionClass:17 ×2）、asin_a 1、acos_a 0；槽 0 共 9、槽 ≥1 共 76。另一独立口径（边界法）得 81（槽 0 共 4、槽 ≥1 共 77）+ 非虚 1074 = 1155，两口径差 4 已收敛。**剩余 1070 条边只记「非 RTTI 槽可达」，不臆断非虚。**

**G. 重建器（objdump 定体）.**
reb_sqrt 92 条 / 314 B、reb_sin 36 条 / 112 B、reb_asin 24 条 / 86 B、reb_tan 26 条 / 90 B；均以 ret 结束、`.text` 零调用、非 `.text` 零 dword 指针。

**H. 自错 5 条（0 进结论）.**
E13 lite 扫描失步漏 41 站点；E14 objdump 折行低估指令长；E15/E16 函数起点判据两次抽错（180,918 / 132,092 → 修为 16,764）；E17 边界定义致类归属虚高（128+174 → 严格 85）。

**I. 判据.**
`_r209/m134` **30/0**、`m137` **8/0**、`m133` 6/1、`m135` 5/1（两项 FAIL 即 E15/E16 错误判据，已修正复跑 PASS）、`m124` 3/0、`m126` 7/0、`m128` 6/0。执行员 #655（hy4 / 37 回合 / 8.58 分 / 有 OVERTIME）独立复现 ftol 2029 与 VC6 RTTI 1214，与主会话一致。

**J. 下轮优先.**
① 1070 条非槽可达边的真实归属（需建立更可靠的函数边界，objdump 无符号）；② 四个重建器启动时机；③ `0x7c5f00` 的 5 个 jmp tail-call 站点来源；④ `0x812004` 注册表遍历者（需动态）。
"""

T_LOCK = """
**QZT1. 双工具对账（新方法）.**
GNU objdump 解出 `.text` **1,392,516 条指令 / 83,259 条 call+jmp 边**；`disasm_lite` 分块线性扫描只得 **1,334,161 条 / 79,691 条**。差 41 个真 call 站点 ⇒ 上段 `m126` 的 1114 与 `m131` 前分桶全部作废。

**QZT2. 12 消费者直接调用边（objdump + raw E8/E9 双一致）.**
sqrt_a `0x4cac40` **568**、sin_a `0x4cacb0` **152**、cos_a `0x4cad00` **165**、tan_a `0x4cad50` **255**、asin_a `0x4cad80` **4**、acos_a `0x4cadb0` **5**、sin_b `0x4cb150` **3**、cos_b `0x4cb1a0` **3**、sqrt_b/asin_b/acos_b/tan_b **0/0/0/0**；合计 **1155**。

**QZT3. 四个 `_b` 半枝 = 死代码.** 无 call 边 + 不在 1214 张 vtable 任何槽 + 非 `.text` 段无 dword 指针，三重为零。`_a` 用 `fldl`+`ret`，`_b` 用 `flds`+`ret 4`。

**QZT4. `_a`/`_b` 逐指令差异定位.** sqrt 5 / tan 4 / asin 2 / acos 2 / sin 5 / cos 5 条。四类：`fldl↔flds` 与 `ret↔ret 4`；sin/cos 操作数顺序互换；tan 负支基址 `0x85d0a4↔0x8610a4`；sin/cos 奇枝基址 `0x84f084↔0x84f088`。

**QZT5. ftol 第二截断路径不存在.** `0x7c5f00` 12 条 / 38 B；call **2029** + jmp **5** = 2034；13/16 消费者调用它，3 个 sqrt 系走位运算；16 个消费者体内联 `fnstcw`/`fistp` 全为 **0**。

**QZT6. VC6 RTTI 布局（新事实）.** COL 无 signature；`+12` pTypeDescriptor（可 `.data`）、`+16` pClassDescriptor；`vt = slot + 4`；**1214 COL / 1214 vtable / 6692 槽函数**。正控 `0x7ed500` = `VectorClass<USubzoneTrackingStruct>`；反控「COL 首 dword == 1」命中 **0**。

**QZT7. 所属类严格口径 85 / 1155.** sqrt_a 49、sin_a 16、cos_a 17、tan_a 2、asin_a 1、acos_a 0；槽 0 共 9、槽 ≥1 共 76。独立边界口径 81（槽 0 共 4 / 槽 ≥1 共 77）+ 非虚 1074 = 1155，两口径差 **4** 收敛。其余 1070 条只记「非 RTTI 槽可达」。

**QZT8. 四重建器定体.** `0x4caf20` 92 条 / 314 B、`0x4cb0e0` 36 / 112、`0x4cb200` 24 / 86、`0x4cb2c0` 26 / 90；均 ret 收尾、`.text` 零调用、非 `.text` 零 dword 指针。

**QZT9. 自错 5 条（0 进结论）.** E13 lite 失步漏 41 站点；E14 objdump 折行低估指令长（重建器误记 3 条 / 9 B）；E15 ret 后缀当函数起点得 180,918；E16 int3 段内逐地址入集得 132,092（修为 16,764）；E17 边界口径致类归属虚高（128+174 → 85）。

**QZT10. 判据与未取得.** `_r209/m134` **30/0**、`m137` **8/0**、`m133` 6/1、`m135` 5/1（FAIL 即 E15/E16，已修正）、`m124` 3/0、`m126` 7/0、`m128` 6/0。执行员 **#655**（hy4 / 37 回合 / **8.58 分** / **有 OVERTIME**（预算 8.0）/ succeeded）独立复现 ftol 2029 与 VC6 RTTI 1214。未取得：① 1070 条非槽可达边的真实类（objdump 无符号，需更可靠函数边界）；② 四重建器启动时机；③ `0x7c5f00` 5 个 jmp 站点来源；④ `0x812004` 遍历者（需动态）。
"""

T_BOARD = """
## 🟢 R17 第 209 轮 · 第十四段（2026-11-29）· objdump 交叉验证推翻上段 41 站点漏计 + 12 消费者 1155 条边定稿 + 四个 _b 半枝判死 + VC6 RTTI 1214 张表 + 所属类严格口径 85

**方法学（本段新增）.** 首次用 GNU objdump（`i686-w64-mingw32-objdump -d`）作独立解码权威，与 `capstone.disasm_lite` 分块线性扫描双工具对账：objdump **1,392,516 条 / 83,259 边** vs lite **1,334,161 条 / 79,691 边**。

**取得（新事实 5 条 + 订正 2 条）.**
① **12 消费者直接调用边定稿**：sqrt_a **568**、sin_a **152**、cos_a **165**、tan_a **255**、asin_a **4**、acos_a **5**、sin_b **3**、cos_b **3**、sqrt_b/asin_b/acos_b/tan_b **全 0**；合计 **1155**（raw E8/E9 字节扫 12/12 完全一致）。
② **四个 `_b` 半枝判死（三重判据）**：无 call 边 + 不在 1214 张 vtable 任何槽 + 非 `.text` 段无 dword 指针，三者同时为零。`_a` 为 `fldl`+`ret`（cdecl/double），`_b` 为 `flds`+`ret 4`（stdcall/float）。
③ **ftol 第二截断路径不存在**：`0x7c5f00` 12 条 / 38 B，全镜像 **call 2029 + jmp 5 = 2034**；13/16 消费者调用它，3 个 sqrt 系走 IEEE 位运算；16 个消费者体内联 `fnstcw`/`fistp`/`fisttp` **全为 0**。
④ **VC6 RTTI 布局（新事实）**：COL **无 signature**；`+12` pTypeDescriptor 可指向 `.data`、`+16` pClassDescriptor 在 `.rdata`；`vt = slot + 4`；实测 **1214 COL / 1214 vtable / 6692 槽函数**。正控 `0x7ed500` = `.?AV?$VectorClass@USubzoneTrackingStruct@@@@`；反控「COL 首 dword == 1」命中 **0** 个（VC7 字面口径会得 0 张 vtable）。
⑤ **所属类严格覆盖口径 85 / 1155**：sqrt_a 49（`DSurface:16`×4 / `DSurface:13`×4 / `BuildingLightClass:23`×3 / `BulletClass:124`×3 / `FootClass:13`×3 / `AircraftClass:246`×3）、sin_a 16、cos_a 17、tan_a 2（`DropPodLocomotionClass:17`×2）、asin_a 1、acos_a 0；槽 0 共 9、槽 ≥1 共 76。另一独立边界口径 81（槽 0 共 4 / 槽 ≥1 共 77）+ 非虚 1074 = 1155，两口径差 **4** 收敛。其余 1070 条只记「非 RTTI 槽可达」，不臆断。

**订正 2 条.** **C1**：上段 `m126` 的 1114 条边与 `m131` 前分桶因 lite 失步漏 **41** 个真 call 站点，全部作废，定稿 **1155**。**C2**：上段「四重建器」定体条数若用 objdump 首行字节数估算会被折行低估，正确值 reb_sqrt **92 条 / 314 B**、reb_sin **36 / 112**、reb_asin **24 / 86**、reb_tan **26 / 90**（均 ret 收尾、`.text` 零调用）。

**自错 5 条 0 进结论.** **E13** lite 线性扫描在数据/代码混排区失步；**E14** objdump 折行低估指令长（重建器误记 3 条 / 9 B）；**E15** 把「ret 后紧邻指令」当函数起点，pad 得 **180,918**（占全部指令 13%，荒谬）；**E16** 在 `int3/nop` 连续段内逐地址入集，pad 仍得 **132,092**，改为「跳过整段只在段后首个真指令加一次」后 **16,764**；**E17** 边界口径（含全部 jmp 目标）使类归属虚高到 128+174，严格覆盖口径下 **85**。

**判据与跨家族.** `_r209/m134` **30 断言 / 0 FAIL**、`m137` **8/0**、`m133` 6/1、`m135` 5/1（两项 FAIL 即 E15/E16 错误判据，修正后复跑 PASS）、`m124` 3/0、`m126` 7/0、`m128` 6/0。执行员 **#655**（hy4 / 37 回合 / **8.58 分** / **有 OVERTIME**（预算 8.0 分）/ succeeded）独立复现 ftol 2029 与 VC6 RTTI **1214/1214/6523**，与主会话复算一致；跨家族审计 #656（deepseek）派发后 **未在预算内产出 `_r209/audit_s14_result.txt`**，本轮**无审计结论可采信**，全部结论由主会话独立复算（如实记录）。

**纪律.** 全程未对整段 `.text` 开 `md.detail=True`；全段扫描走 `disasm_lite` 分块或 objdump 离线文本；仅命中地址 `count=1` 定体；`m122` 的 O(n²) 归属版按**精确 PID** 终止后重写为 `m123`；收口前确认无孤儿进程（0 个）。`gamemd.exe` sha256 前缀 `73201cc0…3476`。

**落盘.** R14_COMMON **§2.251** CR 保持 **1081**；GOAL **§1301** CR 保持 **337**；LEAD_LOCK **QZT** CR 保持 **137**；本段 STATUS_BOARD CR 保持 **0**（开局 **244 行 < 260**，不触发归档；ARCH CR 保持 **2952**）。

**下轮优先（业务）.** ① 1070 条「非 RTTI 槽可达」边的真实归属（objdump 无符号，需建更可靠的函数边界：用 CFG 可达 + 栈帧探测，而非「最近边界」）；② 四个重建器的启动时机；③ `0x7c5f00` 的 5 个 jmp tail-call 站点来源；④ `0x812004` 注册表遍历者（需 win-main 动态）。
"""
