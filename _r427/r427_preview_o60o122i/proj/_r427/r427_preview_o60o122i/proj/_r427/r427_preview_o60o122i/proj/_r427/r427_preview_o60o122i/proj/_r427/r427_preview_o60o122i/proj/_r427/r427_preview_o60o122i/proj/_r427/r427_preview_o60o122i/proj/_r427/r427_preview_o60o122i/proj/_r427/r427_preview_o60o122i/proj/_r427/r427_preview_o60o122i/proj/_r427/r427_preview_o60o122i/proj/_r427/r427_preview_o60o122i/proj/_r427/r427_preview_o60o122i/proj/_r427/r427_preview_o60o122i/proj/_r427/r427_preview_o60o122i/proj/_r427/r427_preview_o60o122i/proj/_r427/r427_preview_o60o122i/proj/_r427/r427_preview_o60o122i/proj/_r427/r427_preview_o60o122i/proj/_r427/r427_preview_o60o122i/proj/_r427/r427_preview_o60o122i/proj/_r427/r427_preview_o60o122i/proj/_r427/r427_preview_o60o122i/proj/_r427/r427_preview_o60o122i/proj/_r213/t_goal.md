## §1309 · R213：CRT 退出期三终止器定体（FILE 流 / 临界区 / console 句柄对 CONIN$+CONOUT$）+ mbcp_init 语义闭合（GetCPInfo 三分支 + LCMapString 三缓冲 + word 步长分类循环）+ setlocale 六分类表 0x87c484 十八 dword 全表（分类2→0xb782b0 / 分类1→0xb782b4，收口 R212 待办⑤）+ 🔴 线性条目数是分块边界量（六点实测）

**A. 口径订正（最重）.** R212 记「全 .text 线性 1394300 条 / `.byte` 139」当数字引用，本轮实测**同一 skipdata=True 口径下条目数随块长漂移**：0x1000→1395667（`.byte` 1088）、0x2000→1394906、0x4000→1394576、0x5000→1394490、0x8000→1394408、0x10000→1394300（`.byte` 139）、全段单遍→1394186（`.byte` 66）。只有**指令字节和 4063232 = `.text` rawsize** 是六档全等的不变量。跨家族审计 #686 给 1394246（其窗口 0xFFF0 边界），主会话同边界复算得 1394248（差 2）⇒ 两数不可互证，本条只保留「漂移 + 字节和不漂移」可复算断言，具体条目数不再单列。

**B. 三个退出期终止器（消费 `[0x815dc0,0x815dd0)`，零 E8 站点、dword 立即数全文件唯一命中即自身表槽）.**

| 地址 | 三口径（insns/字节和/ret） | 语义 |
|---|---|---|
| 0x7cb3e5 | 54 / 149 / 2（跨度 32925，因 `0x7cb3f3 jmp 0x7d3401`） | 退出进行中闸 `[0xb781fc]`（读 0x7cb3ea / 写 0x7cbe4e）→ 转 0x7d3401 段 **129 B/49 条/1 ret**：`[0xb79be0]` 计数 + `[0xb78bc4]` 基址，`cmp edi,0x14; jl` 分界 ⇒ **<20 槽关 FILE 流（0x7ca75b）**、**>=20 槽 DeleteCriticalSection（[0x7e11e4]）+ free 0x7c93e8 + 清槽** |
| 0x7d5791 | 44 / 109 / 1 | 同表遍历，`0x7cb428`/`0x7cb47a` 各 **35 B/13 条/2 ret** 做 `idx<0x14 ? 0x7cd9f5/0x7cda56 : EnterCriticalSection[0x7e11e8] / LeaveCriticalSection[0x7e11ec]`；命中 `test [eax+0xc],0x83` + `[eax+0x1c]≠0` → `0x7ca78c`（76 B/30 条/1 ret） |
| 0x7de12f | 18 / 45 / 1 | `mov esi,[0x7e11e0]`(CloseHandle) 后对 `[0x87dd84]`、`[0x87dd80]` 判 `-1/-2` 跳过、否则 **call esi**（寄存器调用，槽位只在 0x7de135 取一次） |

`[0x87dd80]`/`[0x87dd84]` 初值均 **0xfffffffe**（fileoff 4709760/4709764 = `fe ff ff ff`），各**恰 1 写点**：`0x7de10a` ← `0x7de0f1` 初始化器（`push "CONIN$"(0x7fa49c)` + `push 0xc0000000`）、`0x7de129` ← `0x7de110` 初始化器（`push "CONOUT$"(0x7fa4a4)` + `push 0x40000000`），两者都走 `call [0x7e11bc]`=CreateFileA ⇒ **stdin/stdout 控制台句柄对**。遍历器 `0x7cbed3` **26 B/12 条/1 ret** = (start,end) 每 4 字节取指针、非零 `call eax`；`0x7cbe1c` 内恰 2 处（0x7cbe8b → `[0x815dc0,0x815dd0)`、0x7cbe9c → `[0x815dd4,0x815ddc)`）⇒ 执行顺序 = 表中顺序 **0x7cb3e5 → 0x7d5791 → 0x7de12f → 0x7d9fbd(SEH 复位)**，随后 TerminateProcess/ExitProcess 直退。

**C. `mbcp_init 0x7d36d5`（389 B/124 条/1 ret）语义闭合.** `0x7d36de lea [ebp-0x14]` + `0x7d36e2 push eax` + `0x7d36e3 push [0xb78840]` + **`0x7d36e9 call [0x7e12d4]`=GetCPInfo**（R212 及本轮卡面写的 0x7d36e3 call 是错的）；`cmp eax,1; jne 0x7d380e` 进兜底，兜底 `0x7d3815..0x7d3855` 的 `cmp eax,` 集合实测恰 {0x41,0x5a,0x61,0x7a}（反控无 0x30/0x39）。CPINFO 成功路径 `[ebp-0x14]`=MaxCharSize、`[ebp-0x13..-0x10]`=DefaultChar、`[ebp-0xe]` 起 LeadByte 成对 (lo,hi) 以 0 收尾并填 `0x20`（`mov eax,0x20202020` + `rep stosd` + `rep stosb`）。三缓冲 `[ebp-0x514]`/`[ebp-0x214]`/`[ebp-0x314]`、源统一 `[ebp-0x114]`、长度经 `mov esi,0x100`（栈帧 `sub esp,0x514` 精确对齐最大缓冲）；三个 E8 站点 = `0x7d376f→0x7d9729`、`0x7d3793→0x7d10c2`（flag 0x100）、`0x7d37bb→0x7d10c2`（`push 0x200`）。分类循环 **`0x7d37cb mov dx,word ptr [ecx]` + 0x7d3806/0x7d3807 双 `inc ecx` ⇒ 2 字节步长**；`test dl,1`→`or [eax+0xb78961],0x10`+`[eax+0xb78860]=dl`（dl 来自 `[ebp+eax-0x214]`）、`test dl,2`→`|0x20`+`[ebp+eax-0x314]`、都不中→清 `[eax+0xb78860]`。

**D. `setlocale` 六分类表 `0x87c484`（18 dword = 6 槽 × 0xc，上界 0x87c4c0）.**

| tx | 名字 | 名字 VA | 名串指针 | 回调 | 形态 |
|---|---|---|---|---|---|
| 0 | LC_ALL | 0x7f97dc | 0 | 0x7ce046 | 空桩 |
| 1 | LC_COLLATE | 0x7f97d0 | 0x87c370 | 0x7d6ce7 | 空桩 |
| 2 | LC_CTYPE | 0x7f97c4 | 0x87c370 | 0x7d6aa2 | 真函数 |
| 3 | LC_MONETARY | 0x7f97b8 | 0x87c370 | 0x7d6830 | 真函数 |
| 4 | LC_NUMERIC | 0x7f97ac | 0x87c370 | 0x7d6624 | 真函数 |
| 5 | LC_TIME | 0x7f97a4 | 0x87c370 | 0x7d60b5 | 真函数 |

反控：槽 1..5 的 `+4` 全同（`0x87c370` 内容 `b'C'`）、`+8` 六回调两两不同且全落 .text、表外 `0x87c478`/`0x87c4cc` 不构成合法槽。索引式 `lea esi,[edi+edi*2]; lea ebx,[edi*4+0xb78298]; shl esi,2` ⇒ tx*12。`0x7cdd5a`（283 B/92 条/1 ret）内 `cmp edi,2 → [0xb782b0]`、`cmp edi,1 → [0xb782b4]` ⇒ **R212 待办⑤ 收口：`0x7d362f` 的 -4 分支读 `[0xb782b0]` 即 LC_CTYPE 缓存**；`[0xb782b0]` 写点恰 2（0x7cde1c 装入 / 0x7cde4f 回滚），E8 调用者 3（0x7cdb63/0x7cdc5c/0x7cdcf1，全在 0x7cdb14 主体，`cmp esi,5; jg` 拒越界），LC_ 前缀逐字节比 `'L','C','_'`，名字比对走 `0x7cda90`（96 B 内联化 strcmp，4/1/2 字节对齐三分支）。

**E. 辅助族.** `0x7d0a20` = **memcpy(dst=[ebp+8], src=[ebp+0xc], n=[ebp+0x10])**（`rep movsd` + `jmp [edx*4+0x7d0b68]` 尾跳表按 dst 对齐分派），被 setlocale 的保存/装载两处调用。`0x7c9430` 54 站点 / `0x7d3374` 6 站点维持「同族不同实现」；`0x7ca75b` 20 条 / `0x7ca78c` 30 条 / `0x7cb428`+`0x7cb47a` 各 13 条 2 ret。

**F. 判据与跨家族.** `_r213/v1.py` **89 断言 0 FAIL**（A3 正控 + C1–C19 + E1–E13，含 12 条反控）、`_r213/x1.py` **9 断言 0 FAIL**（复算审计订正）。执行员 `#684`（hy4，`_r213/exec_a/run.py` + 60043 B `report.txt`，T1–T4 全交付，无 OVERTIME）。审计 `#685`（deepseek 只读，`_r213/audit/a1.py|json|txt`）19 条给 **17 TRUE / 2 FALSE**，两条 FALSE 均为**表述形态错**而非事实错：C2「call 在 0x7d36e9 而非 0x7d36e3」、C11「call esi 而非 call dword [0x7e11e0]」；另 C12 订正「0x7de184 的 cmp 作用在 [0x87dd84]、[0x87dd80] 的 cmp 在 0x7dd348」——三条主会话 `_r213/x1.py` X1–X6 全复算成立并采纳；X8/X9 反控证明审计自身的 1394246 不可复现且条目数非不变量。

**G. 未取得.** ① `0x7d9729`/`0x7d10c2` 入参语义只到形态（GSTW/GSTA + MultiByteToWideChar）；② 分类 2..5 回调的装填字段未逐字节走完；③ `0x7daf28`（0x7d6624 三调）未定体；④ `0x87c370`/`0x87c374`/`0x87c3f8` 三串是否同池未定；⑤ 0x7d3401 段与 `_exit_core` 的持锁关系未证；⑥ `0x6be0cb` 后清理序列边界未推进。

