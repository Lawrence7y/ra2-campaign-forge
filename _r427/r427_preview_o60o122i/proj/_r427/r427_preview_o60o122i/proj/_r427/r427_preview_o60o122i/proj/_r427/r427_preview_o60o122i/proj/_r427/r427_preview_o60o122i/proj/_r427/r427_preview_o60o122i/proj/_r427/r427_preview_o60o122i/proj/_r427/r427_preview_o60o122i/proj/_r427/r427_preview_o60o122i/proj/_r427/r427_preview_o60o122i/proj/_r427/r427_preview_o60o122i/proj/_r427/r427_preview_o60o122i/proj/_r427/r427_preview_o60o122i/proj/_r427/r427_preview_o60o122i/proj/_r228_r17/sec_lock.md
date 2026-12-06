
## QZAQ · R228（2026-11-30）· locale 初始化链三层闭合（0x7d745b NT 探针 → 0xb78564 二选一函数指针 → 0x7d7491 静态表 27×0x2c 二分）+ EnumSystemLocalesA 三回调 + 🔴 0x7d7020 幻影订正 + 🔴 0x7d6cf0 重新定性为 strpbrk 位图 + 静态 pctype 表 0x87c59a 256 word

**锚（🔴 0x7d7020 是幻影）**：`0x7d701d: 66 81 0d 5c 85 b7 00 04 03` = `or word [0xb7855c],0x304`，9 B，恰结束于 `0x7d7026`；`0x7d7020`/`0x7d7021` 均非指令起点（endmap 1394161 起点集合）。真入口 **`0x7d6f86`**：CFG 165 条 / [0x7d6f86,0x7d718a) / 唯一 ret `0x7d7187` = `c2 04 00`。

**锚（EnumSystemLocalesA 三回调）**：`0x7d6eff` 于 `0x7d6f5e 6a01` + `0x7d6f60 68 866f7d00` + `0x7d6f65 ff15 10137e00` 注册 `0x7d6f86`；`[0x7e1310]` = EnumSystemLocalesA（hint 119）。回调三兄弟 ret 均为 `ret 4`：`0x7d6f86`（165 条，ret `0x7d7187`）、`0x7d71e0`（67 条，ret `0x7d729a`，`0x7d71c4 68 e0 71 7d 00` 注册）、`0x7d72d4`（48 条，ret `0x7d7357`，`0x7d72b3 68 d4 72 7d 00` 注册）。`0x7d735a`（5 条）：`66 81 0d 5c 85 b7 00 04 01` + `call [0x7e1314]`（GetUserDefaultLCID hint 369）+ 写 `0xb78560`/`0xb78544`。`0x7d6f86` 作 4 字节立即数全文件恰 1 次（`0x3d6f61`）。

**锚（0xb78564 = NT 探针二选一）**：`0x7d745b` 18 条 / 2 ret（`0x7d748c` 返 1、`0x7d7490` 返 0）：`81ec94000000` → `c7856cffffff 94000000`(dwOSVersionInfoSize=0x94) → `ff15 84117e00` = **GetVersionExA（hint 373）** → `83bd7cffffff 02` = `cmp [ebp-0x84],2`（wPlatformId==NT）→ `6a01 58`。`0x7d6d2a`：`0x7d6d2d 391d6485b700`(读判 0) + `0x7d6d37 e81f070000`(call) + 成功 `0x7d6d40 a10c137e00`/`0x7d6d45 a36485b700`(GetLocaleInfoA hint 284) + 失败 `0x7d6d4c c7056485b700 91747d00`(0x7d7491)。引用面：写 2 / 读 1 / FF15 间接调用 9（`0x7d6e65`/`0x7d6e80`/`0x7d6fb4`/`0x7d6ffa`/`0x7d70cb`/`0x7d720c`/`0x7d7300`/`0x7d73c3`/`0x7d7413`）。两函数自身 global_refs 均空。

**锚（0x7d7491 静态 locale 表二分）**：87 条 / 唯一 ret `0x7d74dc` = `c2 10 00`（ret 0x10）。表基 `0x87cc40`（`0x7d74ac 8b8940cc8700`），**27×0x2c**（末尾 `0x87d0e4`），`0x7d7497 6a1a33f6`(hi=0x1a/lo=0)、`0x7d74a9 6bc92c`、`0x7d749c 8d0437`+`0x7d74a2 992bc2d1f8`。LCID 严格递增 40a…3c0a。字段：+0 LCID / +4 内联 hex 串 / +8 0 / +0xc 语言全名指针 / +0x10 内联语言码 / +0x14 国家全名指针 / +0x18 内联国家码 / +0x1c 内联 OEM CP / +0x20 0 / +0x24 内联 ANSI CP。分派 1→+4 / 3→+0x10 / 7→+0x18 / 0xb→+0x1c / 0x1001→+0xc / 0x1002→+0x14 / 0x1004→+0x24，其余 `0x7d74c8` 直转。附加转调：表项 NULL（`0x7d754a 0f8478ffffff`）、dwSize<1（`0x7d7553 0f8c6fffffff`）。命中路径 `0x7d7562` call `0x7c91d0`（109 条 / 3 ret）拷字段 + `0x7d756a 80641eff00` 置终止。

**锚（状态字 0xb7855c）**：写 = `0x7d701d or word,0x304`、`0x7d735a or word,0x104`、`0x7d7063 or dword,2`、`0x7d7094 or dword,1`（`83 0d` 族唯一）、`0x7d7278`/`0x7d7335 or dword,4`、`0x7d70f9 or byte[0xb7855d],2`、`0x7d7161 or byte[0xb7855d],1`、四处置 0（`0x7d6f7e`/`0x7d70d5`/`0x7d71d8`/`0x7d72cc`）。读 = `0x7d7034 test byte,2`、`0x7d7080 test byte,1`、`0x7d70a7 and ecx,0x300 + cmp`、`0x7d71cf test byte,4`、`0x7d6f70 f6c401`、`0x7d6f75 f6c402`、`0x7d6f7a a807`。返回 `0x7d717b f7d0 c1e802 83e001` = `(NOT flag>>2)&1`。

**锚（LCTYPE 极性 idiom）**：`and ax,0xf005`+`add 0x1002` ⇒ 0→0x1002、0xffffffff→7；`and ax,0xf002`+`add 0x1001` ⇒ 0→0x1001、0xffffffff→3（前者 `0x7d6fa9`/`0x7d6fea` 区；后者 `0x7d7201`/`0x7d72f5`）。

**锚（🔴 0x7d6cf0 重新定性）**：32 条 / 唯一 ret `0x7d6d29` = **strpbrk 位图版**：`0x7d6cf4 33c0` + 8×`push eax`（0x7d6cf6..0x7d6cfd）建 256 位位图 → `0x7d6d0b 0fab0424 bts [esp],eax`(@[ebp+0xc]) → `0x7d6d1b 0fa30424 bt [esp],eax`(@[ebp+8]) → 命中 `0x7d6d21 8d46ff lea eax,[esi-1]`，未命中 eax=0。无分隔常量、零全局引用 ⇒ R227「list 分隔器」作废。**0x7cd790** 35 条 / 唯一 ret `0x7cd7cd` 同构但返下标：`0x7cd7b4 83c9ff` → 循环头 `0x7cd7b8 41 inc ecx` **先自增** → `0x7cd7bd 7407 je 0x7cd7c6` → 唯一出口 `0x7cd7c6 8bc1` ⇒ **未命中返 strlen，-1 不可达**。

**锚（静态 pctype 表）**：`[0x87c59a,0x87c79a)` = 256 word，`[0x87c590]` 静态 = 0x87c59a，其后 `0x87c79c`=1。位：bit0 大写 / bit1 小写 / bit2 数字 / bit3 空白 / bit4 标点 / bit5 控制 / bit7 hex。实测：00/1a/7f→0x20；09/0a/0b/0c/0d→0x28；20→0x48；30-39→0x84；41-46→0x81、47-5a→0x01；61-66→0x82、67-7a→0x02；21/3a/5b/7b→0x10；0x80-0xff 全 0。0x80 位集合恰 22 字符；位 3 集合恰 {09,0a,0b,0c,0d,20}。

**锚（代码页链）**：`0x7d7374` 44 条 / 唯一 ret `0x7d73d9` / 唯一站点 `0x7d6dfa`：`0x7d7386 68d8a27f00`("ACP") / `0x7d7397 68d4a27f00`("OCP") + `0x7cda90` strcmp×2；ACP→LCType `0x1004`（`0x7d73b8 6804100000`）、OCP→`0xb`（`0x7d73ae 6a0b`）、否则 `0x7d73d1` call `0x7c9b72`（59 条，两处 `[0x87c79c]>1` 门，空白位 `0x7c9b9e 83e008`、数字位 `0x7c9bdb 83e004`、符号 `0x7c9bac 83fe2d`/`0x7c9bb3 83fe2b`、累加 `0x7c9be5 8d5c46d0`、`0x7c9bf6 f7d8`）。`0x7d46b9` 47 条 / 0 call：`0x7d46bc cmp [ebp+0x14],0` → `0x7d46cb c6012d` + `0x7d46cf f7de`；双 `div [ebp+0x10]`（`0x7d46dc`/`0x7d46e5`）；`cmp ebx,9` → `0x7d46ef 80c357` / `0x7d46f4 80c330`；`0x7d4701..0x7d470e` 反转。`0x7d468c` 18 条 / ret `0x7d46b8` / `add esp,0x10`（4 参）；5 站点 `0x4602df`/`0x4603d4`/`0x528e4b`/`0x7cbcbf`/`0x7d6e94`。

**锚（0x7d6d2a 四路分派）**：`0x7d6daf 891d5c85b700` 清状态 → 双非空 `0x7d6dc5`→`0x7d6eff`（37 条 / ret `0x7d6f85`）；仅 language `0x7d6dcc`→`0x7d718a`（22 条 / ret `0x7d71df`）；仅 territory `0x7d6ddb`→`0x7d729d`（15 条 / ret `0x7d72d3`）；双空 `0x7d6de2`→`0x7d735a`（5 条）。`0x7d73f9` 40 条 / 2 ret / `0x7d7408 25ff030000` + `0x7d740f 80cc04`，站点 `0x7d7156`/`0x7d726d`。

**判据**：`m3_main.py` **114/0** + `m4_flags.py` **53/0** + `m5_auditrc.py` **23/0** = **190 断言 0 FAIL**。全段扫描仅 `disasm_lite`（endmap 1394161 条，64 KB 窗口内重同步口径），未开 detail=True；命令全带 timeout；收口无孤儿进程。

**自错 9 条（0 进结论）**：首轮把 `0x7d7020` 当入口；三处切片长度 +1（`0x7d75a5`/`0x7d7497`/`0x7d749c`）；`L.DATA` 为 mmap 无 `.count` 致两处 AttributeError；`0x7d7543`/`0x7d7505` 切 6 B（实 5 B）；`0x7d746a`/`0x7d747f` 同 +1 B；sha 尾期望 `3476`（实 `7476`）；静态表「大写全 0x81」写死（A-F 0x81 / G-Z 0x01）；`or dword,1` 期望两站点（实唯一）；`83c9ffffff` 当 `or ecx,-1`（实 3 B）。另 `m4` C16 `test ah,imm8` 切 2 B（实 3 B）。

**跨家族**：执行员 **#742**（hy4 免费，`_r228_r17/e1/`，35/0；其 `[ebp-0x84]=dwBuildNumber` 判错，实为 `wPlatformId`）、**#743**（hy4 免费，`_r228_r17/e2/`，63/0；其 F3 重新定性与主会话一致并被采纳；`0x7d6d11 [ebp+0xc]` 为笔误，实 `8b7508`）；审计 **#744**（deepseek 只读，`_r228_r17/audit_ds/`，122 断言 0 FAIL，TRUE 11 / PARTIAL 2 / FALSE 0，17 负控全 PASS）。两 PARTIAL 经 `m5` 复算采纳（0x7cd790 返 strlen；`0x7c9bc1` 幻影 → `0x7c9bac`/`0x7c9bb3`），另采纳三条措辞订正。

**下轮**：① 三回调体内 `0x7cd680`（103 条）/`0x7c8d20`（85 条）逐参定名；② `0x7d7491` 27×7 字段与 Win32 LCType 常量表完整对应（须外部常量表，禁臆造）；③ `0x7c91d0`（109 条 / 3 ret）拷贝语义 + `0x7d7577`(hex)/`0x7d75b0`(alpha) 两取值器差别；④ `0x7cda90`（54 条 / 2 ret）strcmp 4 字节展开路；⑤ 状态字 bit0/bit1 写入点前置条件。
