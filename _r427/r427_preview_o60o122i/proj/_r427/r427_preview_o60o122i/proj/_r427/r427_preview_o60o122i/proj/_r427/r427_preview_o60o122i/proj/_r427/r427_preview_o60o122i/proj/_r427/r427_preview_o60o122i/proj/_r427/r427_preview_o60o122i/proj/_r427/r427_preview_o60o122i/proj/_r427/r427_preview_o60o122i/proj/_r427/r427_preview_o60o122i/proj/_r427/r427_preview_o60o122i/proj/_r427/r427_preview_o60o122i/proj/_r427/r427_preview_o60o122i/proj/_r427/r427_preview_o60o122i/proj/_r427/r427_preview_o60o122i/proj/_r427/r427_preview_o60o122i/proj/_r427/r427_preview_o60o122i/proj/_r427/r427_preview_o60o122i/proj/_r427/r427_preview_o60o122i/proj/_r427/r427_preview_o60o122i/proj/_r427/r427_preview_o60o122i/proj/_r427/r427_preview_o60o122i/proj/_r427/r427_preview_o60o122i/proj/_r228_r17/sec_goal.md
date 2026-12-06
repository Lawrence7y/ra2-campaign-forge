
## §1324 · R228（2026-11-30）· locale 初始化链三层闭合（NT 探针 0x7d745b → 0xb78564 二选一函数指针 → 0x7d7491 静态表 27×0x2c 二分）+ EnumSystemLocalesA 三回调 + 状态字 0xb7855c 位图 + 静态 pctype 表 0x87c59a 256 word + 🔴 三条前轮误判订正

**目标归属**：主攻·静态（gamemd.exe 关键调用链/数据结构字节实证）。

**本轮取得（新事实 6 组）**：
1. **EnumSystemLocalesA 三回调族**：`0x7d6eff`（37 条，唯一 ret `0x7d6f85`）在 `0x7d6f5e 6a01` + `0x7d6f60 68 866f7d00` + `0x7d6f65 ff15 10137e00` 注册 `0x7d6f86`；`[0x7e1310]` = **EnumSystemLocalesA（hint 119，RVA 口径）**。三个回调 `0x7d6f86`（165 条 / [0x7d6f86,0x7d718a) / ret 4 `0x7d7187`）、`0x7d71e0`（67 条 / ret 4 `0x7d729a`）、`0x7d72d4`（48 条 / ret 4 `0x7d7357`）同构；`0x7d735a`（5 条）用 **GetUserDefaultLCID（hint 369）** 播种 `0xb78560`/`0xb78544`。
2. **0xb78564 懒初始化语义 = NT 平台探针**：`0x7d745b`（18 条，2 ret `0x7d748c` 返 1 / `0x7d7490` 返 0）调 **GetVersionExA（hint 373）**，`0x7d747f 83bd7cffffff02` = `cmp [ebp-0x84],2`（wPlatformId==WIN32_NT）。`0x7d6d2a` 据此二选一：NT → `[0x7e130c]`=**GetLocaleInfoA（hint 284）**，否则 → 静态实现 `0x7d7491`。
3. **0x7d7491 = 静态 locale 表二分**：87 条 / 唯一 ret `0x7d74dc` = `c2 10 00`（ret 0x10，4 参）。表基 `0x87cc40`，**27 记录 × 0x2c = 0x4a4 B**（末尾 0x87d0e4），27 条 LCID 严格递增（40a…3c0a）。字段：+0 LCID / +4 内联十六进制串 / +0xc 语言全名指针 / +0x10 内联语言码 / +0x14 国家全名指针 / +0x18 内联国家码 / +0x1c 内联 OEM 代码页 / +0x24 内联 ANSI 代码页。LCType 分派 1→+4、3→+0x10、7→+0x18、0xb→+0x1c、0x1001→+0xc、0x1002→+0x14、0x1004→+0x24，其余直转 GetLocaleInfoA。
4. **状态字 0xb7855c 位图**：bit0 单值路径 / bit1 language 缓存命中 / bit2 成功 / bit8+bit9 已走 GetLocaleInfoA；返回值 `(NOT flag >> 2) & 1`。or 立即数两条：`0x304`（`0x7d701d`，被 R227 误当函数入口）与 `0x104`（`0x7d735a`）。
5. **静态 pctype 表 0x87c59a = 256 word**：`[0x87c59a,0x87c79a)`，`[0x87c590]` 静态即此址；bit0 大写 / bit1 小写 / bit2 数字 / bit3 空白 / bit4 标点 / bit5 控制 / bit7 十六进制；`0x80..0xff` 全 0（SBCS）；位 3 集合恰 {09,0a,0b,0c,0d,0x20}。
6. **代码页串→整数链**：`0x7d7374`（44 条）比对 `0x7fa2d8`="ACP" / `0x7fa2d4`="OCP"，命中分别取 LCType 0x1004 / 0xb，否则调 `0x7c9b72`（59 条十进制 atoi）；`0x7d46b9`（47 条，0 call）是整数转串核心，`0x7d468c`（18 条）为 4 参包装。

**🔴 三条订正**：（a）`0x7d7020` 不是函数入口——`0x7d701d..0x7d7026` 是 9 字节 `or word [0xb7855c],0x304`，`0x7d7020` 落 imm 区（endmap 起点集合不含它）；（b）`0x7d6cf0` 不是 list 分隔器而是 **strpbrk 位图扫描**（32 条，8×push eax 建 256 位位图，命中返 `lea eax,[esi-1]`，无分隔常量）；（c）`0x7cd790` 未命中返**已扫长度**（`0x7cd7b8 inc ecx` 先自增，唯一出口 `0x7cd7c6`），**不是 -1**。

**判据**：`_r228_r17/m3_main.py` 114/0、`m4_flags.py` 53/0、`m5_auditrc.py` 23/0 = **190 断言 0 FAIL**。跨家族：执行员 #742（hy4 免费，35/0）、#743（hy4 免费，63/0，其「0x7d6cf0 为字符集扫描器」被采纳）；审计 #744（deepseek 只读，122 断言 0 FAIL，TRUE 11 / PARTIAL 2 / FALSE 0），两 PARTIAL 经 m5 复算后采纳（0x7cd790 返 strlen；`0x7c9bc1` 幻影 → 真锚 `0x7c9bac`/`0x7c9bb3`）。

**下轮优先（业务）**：① 三回调体内 `0x7cd680`/`0x7c8d20` 逐参定名；② `0x7d7491` 27×7 字段与 Win32 LCType 常量表完整对应（须外部常量表，禁臆造）；③ `0x7c91d0`（109 条 3 ret）拷贝语义 + `0x7d7577`/`0x7d75b0`（hex vs alpha）两取值器差别；④ `0x7cda90`（54 条 2 ret）strcmp 4 字节展开路与 `0x7c8d20` 的差异；⑤ 状态字 bit0/bit1 写入点前置条件。
