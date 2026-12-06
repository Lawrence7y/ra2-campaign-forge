# -*- coding: utf-8 -*-
"""R212 p2：四件套追加（R14 §2.258 / GOAL §1308 / LEAD_LOCK QZAA / STATUS_BOARD 第 212 轮）
纪律：每份先 wx 独占备份 + 断言旧 sha/CR/B -> 一次性写 -> 回读校验 CR 不变"""
import os,hashlib
ROOT='/home/t628/projects/ra2-campaign-forge'
TIER=ROOT+'/lead/next_re_20261117_r14'
BASE=ROOT+'/lead/R17_LEAD_BASELINE'
def append(path, block, exp_cr, tag, tail_nl=True):
    b=open(path,'rb').read()
    sha=hashlib.sha256(b).hexdigest(); nb=len(b)
    cr=b.count(b'\r')
    print('[%s] before %d B CR=%d sha=%s'%(tag,nb,cr,sha[:16]))
    assert cr==exp_cr, '%s CR %d != %d'%(tag,cr,exp_cr)
    bak=BASE+'/'+os.path.basename(path)+'.before_r212_%s_20261129.bak'%tag
    fd=os.open(bak,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644); os.write(fd,b); os.close(fd)
    assert open(bak,'rb').read()==b
    add=block.encode('utf-8')
    if b.endswith(b'\n') and add.startswith(b'\n'): pass
    new=b+add
    open(path+'.r212tmp','wb').write(new); os.replace(path+'.r212tmp',path)
    r=open(path,'rb').read()
    assert r==new
    print('[%s] after  %d B CR=%d (delta +%d B) sha=%s'%(tag,len(r),r.count(b'\r'),len(r)-nb,hashlib.sha256(r).hexdigest()[:16]))
    assert r.count(b'\r')==exp_cr, '%s CR drifted'%tag
    return sha,nb,hashlib.sha256(r).hexdigest(),len(r)

R14 = """## 2.258 R212：CRT 启动/退出序与 locale 族（__setmbcp 六函数 + __setargv/__setenvp + _exit 核心 + 四张 .data 指针表 + WinMain 可达边界）

**A. 口径先声明（本轮最重要，直接订正 R211）.** R211 §2.257 的「0x7cd917 体内有 3 个 ret」是**窗口越界**：该函数体是 `0x7cd917..0x7cd93b`（**37 B / 10 条 / 恰 1 个 ret**），R211 用的 48 B 窗口把下一条指令 `0x7cd93c`（另一函数首字节）吃进来了。本轮判据 `_r212/s2_FINAL.py` **94 断言 0 FAIL**，其中 D11/D12、E9/E10、F11/F12 都是针对这类窗口/切片错误的显式断言。

**B. `.data` 两张 CRT locale 表（新事实）.** ① 前置标志表 `0x87c950` = `01 02 04 08`（4 字节，`0x87c954` 补 `00000000`），由 `0x7d3482` 用 `mov dl, byte ptr [edx+0x87c950]` 逐项取用（`edx` = 第 0..3 个区间序号）⇒ 它是**逐区间类别标志**，不是索引表。② 代码页表 `0x87c958` 起 **恰 5 项**、步长 **0x30**、上界 `0x87ca48`（`0x87c958 + 5*0x30 == 0x87ca48` 实测为真；反控 `+6*0x30 = 0x87cb78 ≠ 0x87ca48`）。第 0 dword 逐项 = **932 / 936 / 949 / 950 / 1361**（0x3a4 / 0x3a8 / 0x3b5 / 0x3b6 / 0x551），即「日文 Shift-JIS / 简体中文 GBK / 韩文 / 繁体 Big5 / 韩文 Johab」五族；上界外首 dword = `0x00090020` 非代码页（反控成立）。③ 项内布局：`+0x10` 起 8 B = 4 组 `(lo,hi)` 字节区间，实测**仅第 0 项非零**且为 `a6 df`（其余 4 项全零，`0x7d3482` 的扫描循环据此跳过无区间项）；`+0x04 / +0x08 / +0x0c / +0x18` 为大小写映射表区。④ `0x7d3482` 用 `lea esi,[esi+0x87c95c]`（= 项 +0x04）与 `movsd`×3 拷 12 B 到 `0xb78850`，再用 `lea ebx,[esi+0x87c968]`（= 项 +0x10）逐项遍历区间，与上面布局逐字节吻合。

**C. locale 六函数全定体（CFG 口径，全部一次到底）.** `__setmbcp` `0x7d3482` = **429 B / 143 条 / 1 ret**；`cp_selector` `0x7d362f` = **74 B / 15 条 / 1 ret**（`cmp eax,-2/-3/-4` 三分支：-2 → `jmp [0x7e12dc]`=GetOEMCP、-3 → `jmp [0x7e12d8]`=GetACP、-4 → 读 `0xb782b0`，且三支都先置 `0xb782d8=1`）；`cp2lcid` `0x7d3679` = **51 B / 19 条 / 5 ret**（sub/dec 链常量映射：`0x3a4→0x411`、`0x3a8→0x804`、`0x3b5→0x412`、`0x3b6→0x404`、落空 `→0`；注意是 **sub 链不是 cmp 链**，执行员独立复核亦如此）；`mbcp_zero` `0x7d36ac` = **41 B / 17 条 / 1 ret**（`push 0x40; pop ecx; rep stosd` 清 `0xb78960` 一整块 = 256 B 特性位 + 清 `0xb78850/0x5c/0x40/0xa64`）；`mbcp_init` `0x7d36d5` = **389 B / 124 条 / 1 ret**（`call dword [0x7e12d4]`=GetCPInfo 取 CPINFO，按 `0x100` 项循环建上下界映射，`or byte [eax+0xb78961],0x10/0x20` 标大写/小写）；`mbcp_guard` `0x7d386a` = **28 B / 7 条 / 1 ret**（`cmp dword [0xb78bb8],0; jne; push -3; call 0x7d3482; pop; mov [0xb78bb8],1` ⇒ **幂等闸 + 传 -3**）。

**D. `-3` 到 R6009 的映射走完（R211 待办①闭合）.** 链路实测为：`mbcp_guard` 传 `-3` → `__setmbcp` 的 `call 0x7d362f` → `-3` 分支 `mov [0xb782d8],1; jmp [0x7e12d8]`(GetACP) → 返回后 `mov ebx,eax; cmp ebx,[0xb78840]`；不等则查 `0x87c958` 表、未命中即 `call [0x7e12d4]`(GetCPInfo)。**关键订正**：`-3` 本身**不产生任何错误码**——它是「取当前 ANSI 代码页」的选择器，`GetACP` 返回的 CP 值才进表。R211 把「`-3` + 表内 R6009 邻域」当 environment 定名的支撑，本轮判定为**错链**：`R6009` 的真实来源是三处 `push 9; call 0x7cd917`（`0x7d5b0e` / `0x7d5b3d` / `0x7dabe8`），三处**全部在 `__setenvp` 与 `argv_dup` 里**，与 `-3` 无关。故 `0x7d386a` 的定名改为 **CRT locale 幂等闸（`__setmbcp` 单次初始化守卫）**，不再挂 environment。

**E. 启动序 `__setargv` / `__setenvp` 定位（新事实）.** `0x7cd8aa call 0x7d5b79` → `0x7cd8af call 0x7d5ac0` → `0x7cd8b4 call 0x7cbdaf`（`_initterm`），三点在 `0x7cd8a0 call 0x7d5dc6`（取 argv 源串）之后、`0x7cd8c6 call 0x7d5a68` 之前，构成标准 CRT 启动序。① `0x7d5b79` = **153 B / 62 条 / 1 ret / 唯一调用点 0x7cd8aa**，体内 `call [0x7e11a8]`(GetModuleFileNameA, `push 0x104` 缓冲 `0xb783f8`) + `call 0x7d5c12` ×2 + `call 0x7c9430`，失败 `push 8; call 0x7cd917` ⇒ **`__setargv`（R6008 arguments）**。② `0x7d5ac0` = **185 B / 71 条 / 1 ret / 唯一调用点 0x7cd8af**，体内扫 `[0xb78228]` 环境块、`cmp al,0x3d` 数 `=` 个项、`call 0x7c9430` 分配两项、两处 `push 9; call 0x7cd917`、末尾 `call 0x7c93e8` 释放源块并置 `[0xb78bb4]=1` ⇒ **`__setenvp`（R6009 environment）**。③ `0x7dabac` = **103 B / 49 条 / 2 ret**，是「字符串数组深拷贝」辅助器：先数长度、`call 0x7c9430` 分配、逐项 `call 0x7d5408`(strdup) 拷贝、`push 9; call 0x7cd917` 兜底，体内含站点 `0x7dabe8`。**口径订正**：该函数此前被当作独立入口找不到宿主，本轮用 CFG 从 `0x7dabac` 起展开即自洽（3 个 ret 全部落在 `0x7dabba / 0x7dab9e / 0x7dac12`），是**真函数入口**而非某大函数的内联块。

**F. 退出序 `__amsg_exit` / `_exit` 核心（订正 + 新事实）.** ① `0x7cd917` = **37 B / 10 条 / 1 ret**：`cmp [0xb78230],1; jne; call 0x7d5ef8`（flush 一次）→ `push [esp+4]; call 0x7d5f31`（打印）→ `push 0xff; call dword [0x87c2a0]`；`[0x87c2a0] = 0x7cbded` = `push 0; push 1; push arg; call 0x7cbe1c` 的三参包装 ⇒ **`__amsg_exit` 经 `_exit` 核心退出，体内只有 1 个 ret，与 R211「3 个 ret」的差别纯属窗口口径**。② `_exit_core` `0x7cbe1c` = **165 B / 53 条 / 2 ret**，E8 调用者恰 4 个（`0x7cbde4 / 0x7cbdf5 / 0x7cbe04 / 0x7cbe13`，即三参/二参/一参/零参四个包装），体内 `call 0x7cbed3`(`_initterm`) **恰 2 次**（先 `0x815dc0..0x815dd0` 再 `0x815dd4..0x815ddc`），另有 `call [0x7e11b0]`(TerminateProcess) 直退路径 ⇒ **确认 `__amsg_exit` 语义上不返回**（本轮判 noreturn 成立，R211 待办②闭合）。③ `fatal_print` `0x7d5f31` = **339 B / 100 条 / 1 ret**，站点 5（`0x7cd929 / 0x7cd94e / 0x7d5f14 / 0x7d5f2a / 0x7dc6fc`），体内 `0x87cba8..0x87cc38` 18 项查表 + `GetModuleFileNameA` + `WriteFile` 到 `GetStdHandle(-0xc)` ⇒ **运行时错误打印器**。

**G. 四张 `.data` 指针表全表（新事实，含 R211 漏项）.** ① `[0x812000,0x815da4)` = **3945 槽**，首槽 0、**非零 3944**、全落 `.text`（`_initterm` 第一张，R211 已记 3944 项，本轮补「槽数 3945 / 首槽为 0」口径）。② `[0x815da8,0x815dbc)` = **5 槽 / 零 1** = `[0, 0x7c979c, 0x7cb33d, 0x7d386a, 0x7d9fac]` ⇒ **`__setmbcp` 幂等闸在这一张里**（R211 已记）。③ 🟡 **`[0x815dc0,0x815dd0)` = 4 槽 / 零 1 = `[0, 0x7cb3e5, 0x7d5791, 0x7de12f]`（R211 完全漏记）**，由 `_exit_core` 的第一次 `call 0x7cbed3` 消费。④ 🟡 **`[0x815dd4,0x815ddc)` = 2 槽 / 零 1 = `[0, 0x7d9fbd]`（R211 漏记）**，由 `_exit_core` 的第二次 `call 0x7cbed3` 消费 ⇒ `0x7d9fbd`（`push [0xb7856c]; call [0x7e1144]` = SetUnhandledExceptionFilter 复位）确认为**退出期终止器**，与 `0x7d9fac`（安装器）配对，两者都**零 E8 站点**，只经指针表进入（反控成立）。

**H. WinMain 可达边界（新事实 + 一处口径澄清）.** `0x6bb9a0` CFG：**3773 条**、**指令字节和 13069 B**、跨度 `0x6bb9a0..0x7b8724`（1035652 B，含中间不连续空段）、最远可达指令末 = `0x7b8724`。覆盖 `0x6be0cb / 0x6be14e / 0x6be15b` 三点。**口径澄清**：R211 与执行员都把「1035652 B」当「体大小」，但它只是**CFG 起止跨度**；真实指令字节和是 **13069**，两者不可混用（跨家族审计 #683 C13 独立指出，主会话 `_r212/r30_verify.py` 复算一致）。`0x6be0cb` 复核：**零 E8 站点、零 dword 立即数引用**（4 字节对齐与非对齐全 0），紧前 5 字节 `e8 75 8c d4 ff` = `call 0x406d40`，故它**不是独立函数入口**，只是 `0x6bb9a0` 可达流里的一个指令点（R211 待办⑥的「OLE 清理器起点」按此收口：起点应取 `0x6be0cb` 前最近的 `call 0x406d40` 之后，属清理序列中段）。

**I. 全 `.text` 线性口径（沿用并复核）.** `disasm_lite` + 64 KB 分块：解码条目 **1394300**、其中 capstone `.byte` 伪条目 **139**、纯指令 **1394161**、指令字节和 **4063232** = 段 `rawsize`（完全相等）。跨家族审计 #683 复核同值，并指出「1394300 是 skipdata=True 的条目数，报数时必须声明口径」——本轮采纳。

**J. 分配器族与三处遗留（本轮部分闭合）.** ① `0x7c9430` = `push [0xb782c4]; push [esp+8]; call 0x7c9442` 的 **18 B 包装 / 6 条 / 54 站点**，`0x7c9442` 内 `cmp [esp+4],-0x20; ja` 后走 `0x7c946e`（`cmp esi,[0x87c584]` 阈值分支）⇒ **calloc/realloc 族包装**。② `0x7d3374` = **141 B / 56 条 / 6 站点**，`imul` 两参、`cmp -0x20` 上界、`call 0x7cfb13`(堆位图分配) + `call [0x7e1278]`(HeapAlloc) + `call 0x7d75e0`(memset 四参) ⇒ **带清零的向量分配器**。两者**同族但非等价**（`0x7c9430` 无清零、走 `0x7c9442` 位图；`0x7d3374` 带 `memset` 且乘算溢出检查），R211 待办④**判定为「同族不同实现」而非「同一函数两份拷贝」**。③ `seh_probe` `0x7dc1aa` = **24 B / 11 条 / 1 ret**：`push 1; pop esi; push [esp+8]; call [0x7e11b4]`(IsBadCodePtr) `; test eax,eax; je; xor esi,esi; mov eax,esi` ⇒ 语义 = **「过滤器指针有效则返回 1，否则 0」的判据器**，在 `0x7d9f93` 被以 `[0xb7856c]` 为实参调用（R211 待办③闭合）。

**K. 判据与跨家族.** 主判据 `_r212/s2_FINAL.py` **94 断言 0 FAIL**（A 5 / B 2 / C 9 / D 17 / E 13 / F 12 / G 10 / H 9 / I 9 / J 7，含 C3/C4/B2/G9/H5/H6/H8/J7 等 11 条反控）。执行员 #680（hy4，15 回合 / 2.92 分，无 OVERTIME）独立取证：IAT 11 槽、表 5 项、`0x7d3679` 51 B/19 条与 objdump 一致、全段 1394300 条、四目标零站点，并**主动报告 4 处与卡面提示不一致**（无 cmp 只有 sub 链、T6 题述指针表按 strict `(ptr,0)` 口径不存在、T7 只经指针表进入不成立），主会话逐条复算后**全部采纳并据此改写结论**。跨家族审计 #681（deepseek 只读，12 回合 / 4.18 分，无 OVERTIME）C1–C14 全 TRUE，并提出两条口径修正（1394300 需声明 skipdata、1035652 是跨度不是体大小），主会话 `_r212/r30_verify.py` 复算一致后写入 H/I 两段。

**L. 自错 4 条 0 进结论（全部被自己的断言或审计抓出）.** ① 首版判据把 `0x7d3679` 的返回值期望写成 `[0x411,0x804,0x412,0x404]`（按源码顺序），实测 `sorted` 后是 `[0x404,0x411,0x412,0x804]` ⇒ 改为「集合 + 逐点对」双重断言。② 首版把 `--amsg_exit` 的 ret 窗口写成 `0x7cd917..0x7cd93b` 切片宽度差 1（少 1 字节），0xc3 计数报 0 ⇒ 修正切片到 `0x7cd93c`。③ 首版 `__setenvp` 的 `cmp al,0x3d` 断言用了固定 5 字节切片 `3c3d7401`（实际 4 字节 `3c3d7401`+下一条），改用指令级 `cmp al, 0x3d` 判据。④ 首版看板归档脚本给 `BOARD_ARCHIVE` 追加 CRLF，实测该文件是**混合行尾**（CR=2952 是历史 CRLF 残留、其余 7992 行纯 LF），追加 CRLF 会使 `re-tool` 的 CR 不变量立即红 ⇒ 改为只追加 LF，并从 `wx` 备份完整恢复后重跑（CR 保持 2952）。

**M. 落盘.** R14_COMMON 本节（CR 保持 **1081**）；GOAL **§1308**（CR 保持 **337**）；LEAD_LOCK **QZAA**（CR 保持 **137**）；STATUS_BOARD 第 212 轮（CR 保持 **0**，开局 **271 行 >= 260 ⇒ 已归档最早 2 段共 33 行，归档 CR 保持 2952 / LF 10944→10977，看板 271→238 行**）。备份均在 `R17_LEAD_BASELINE/` 以 `wx` 独占创建并回读校验。

**N. 资源纪律.** 未对整段 `.text` 开 `md.detail=True`；全段线性扫描一律 `disasm_lite` + 64 KB 分块；函数定体用 CFG 有界切片（<= 4096 B 局部、<= 80000 条上限）；所有命令带 `timeout`；收口前确认无孤儿进程。`gamemd.exe` sha256 `73201cc0…3476`、4825360 B。

"""

GOAL = """
## §1308 · R212：CRT 启动/退出序与 locale 族（六函数定体 + 四张 .data 指针表 + R211 三处口径订正）

**口径订正（最重）.** ① R211「`0x7cd917` 有 3 个 ret」错：真体 `0x7cd917..0x7cd93b` = **37 B / 10 条 / 1 ret**，48 B 窗口越界吃到下一条函数首字节。② R211「`-3` → R6009」是错链：`-3` 只是「取当前 ANSI 代码页」选择器（`cp_selector 0x7d362f` 的 -3 分支 `jmp [0x7e12d8]`=GetACP），不产生错误码；R6009 真源是三处 `push 9; call 0x7cd917`，全在 `__setenvp 0x7d5ac0`(两处) 与 `argv_dup 0x7dabac`(一处)。③ 「1035652 B」是 WinMain 的 CFG 起止跨度，指令字节和只有 **13069**（3773 条），两者不可混用。

**locale 六函数（CFG 定体，98% 以上语义闭合）.** `__setmbcp 0x7d3482` 429 B/143 条/1 ret（表 `0x87c958` 5 项步长 0x30、上界 `0x87ca48`、CP = 932/936/949/950/1361）；`cp_selector 0x7d362f` 74 B/15 条（-2→GetOEMCP、-3→GetACP、-4→`[0xb782b0]`）；`cp2lcid 0x7d3679` 51 B/19 条/5 ret（sub 链 `0x3a4→0x411`、`0x3a8→0x804`、`0x3b5→0x412`、`0x3b6→0x404`、落空 0）；`mbcp_zero 0x7d36ac` 41 B/17 条（清 256 B 特性位）；`mbcp_init 0x7d36d5` 389 B/124 条（GetCPInfo + 0x100 项循环）；`mbcp_guard 0x7d386a` 28 B/7 条（幂等闸 + 传 -3）。表内布局：项 +0x04/+0x08/+0x0c 大小写映射、+0x10 起 8 B 四组 lead/trail 区间（仅第 0 项 `a6..df` 非零）；前置标志表 `0x87c950=01 02 04 08` 为逐区间类别标志。

**启动序（新事实）.** `0x7cd8a0 call 0x7d5dc6` → `0x7cd8aa call 0x7d5b79`（**`__setargv`** 153 B/62 条，GetModuleFileNameA + `push 8` R6008）→ `0x7cd8af call 0x7d5ac0`（**`__setenvp`** 185 B/71 条，扫 `=` 数项 + 两处 `push 9` R6009 + 置 `[0xb78bb4]=1`）→ `0x7cd8b4 call 0x7cbdaf`（`_initterm` 45 B/12 条）。`0x7dabac` = 字符串数组深拷贝辅助器 **103 B/49 条/2 ret**（数长度 + `call 0x7c9430` 分配 + 逐项 `call 0x7d5408` strdup + `push 9` 兜底）。

**退出序（新事实）.** `_exit_core 0x7cbe1c` 165 B/53 条/2 ret，E8 调用者恰 4 个（`0x7cbde4/0x7cbdf5/0x7cbe04/0x7cbe13` = 三/二/一/零参包装），体内 `call 0x7cbed3` 恰 2 次并有 `TerminateProcess` 直退 ⇒ `__amsg_exit 0x7cd917`（37 B/10 条/1 ret，`[0x87c2a0]=0x7cbded` 三参包装）**语义上不返回**。`fatal_print 0x7d5f31` 339 B/100 条，站点 5，18 项错误码表 + `GetModuleFileNameA` + `WriteFile(GetStdHandle(-0xc))`。

**四张 `.data` 指针表（R211 漏两张）.** ①`[0x812000,0x815da4)` 3945 槽/零 1/非零 3944 全落 `.text`；②`[0x815da8,0x815dbc)` 5 槽 = `[0,0x7c979c,0x7cb33d,0x7d386a,0x7d9fac]`；③🟡`[0x815dc0,0x815dd0)` **4 槽 = `[0,0x7cb3e5,0x7d5791,0x7de12f]`**；④🟡`[0x815dd4,0x815ddc)` **2 槽 = `[0,0x7d9fbd]`**，③④ 分别由 `_exit_core` 两次 `_initterm` 消费 ⇒ `0x7d9fbd`(SEH 过滤器复位) 是**退出期终止器**，与 `0x7d9fac`(安装器) 配对，两者零 E8 站点。

**分配器与 SEH 判据器.** `0x7c9430` = 18 B/6 条/54 站点 calloc 族包装（`push [0xb782c4]` 后进 `0x7c9442` 位图分配）；`0x7d3374` = 141 B/56 条/6 站点带清零向量分配器（`imul` + `-0x20` 上界 + 堆位图 + HeapAlloc + `memset 0x7d75e0`）⇒ **同族不同实现，非等价**（R211 待办④判为「同族」）。`0x7dc1aa` = 24 B/11 条/1 ret 的 `IsBadCodePtr` 判据器（有效返回 1 否则 0），`0x7d9f93` 以 `[0xb7856c]` 为实参调用（R211 待办③闭合）。

**WinMain 可达边界.** CFG 3773 条 / 指令字节和 13069 B / 最远可达末 `0x7b8724` / 覆盖 `0x6be0cb`、`0x6be14e`、`0x6be15b`。`0x6be0cb` 零 E8 站点、零 dword 引用，紧前 `e8 75 8c d4 ff` = `call 0x406d40` ⇒ 非独立函数入口（R211 待办⑥按此收口）。

**判据与跨家族.** `_r212/s2_FINAL.py` **94 断言 0 FAIL**（11 条反控）。执行员 #680（hy4，15 回合/2.92 分）独立取证并主动报告 4 处与卡面不一致，主会话全采纳；跨家族审计 #681（deepseek，12 回合/4.18 分）C1–C14 全 TRUE + 两条口径修正，`_r212/r30_verify.py` 复算一致。自错 4 条 0 进结论（返回值排序、ret 窗口差 1 字节、`cmp` 固定切片、归档 CRLF 追加把 CR 不变量打红后从备份恢复）。

**下轮优先（业务）.** ① `0x7d36d5`（389 B）的 0x100 项循环内部：`0x7d9729` / `0x7d10c2` 两 helper 的入参语义与「大小写映射表」生成规则逐字节走完，把 `mbcp_init` 从形态 proven 抬到语义 proven；② `0x815dc0..0x815dd0` 三个终止器 `0x7cb3e5` / `0x7d5791` / `0x7de12f` 各自定体与语义（退出期调用顺序）；③ `0x7c9442` / `0x7cfb13` 两个分配核心的堆位图算法（`0x87c584` 阈值语义）；④ `0x7d5c12`（`__setargv` 的两参调用）与 `0x7d5408`(strdup) 的同族核对；⑤ `0x7d3482` 体内 `0x7d362f` 之外的另一条 `-4` 路径（`[0xb782b0]` 写入者）；⑥ `0x6be0cb` 之后清理序列的完整边界（以 `call 0x406d40` 为界向前/向后各定 1 段）。

"""

LOCK = """
### QZAA · R212（2026-11-29）· CRT 启动/退出序与 locale 族全解 + 四张 .data 指针表（R211 漏两张）+ R211 三处口径订正

**QZAA1. 口径订正三条（最重）.** ① R211 §2.257 的「`0x7cd917` 体内有 3 个 ret」是**窗口越界**：真体 `0x7cd917..0x7cd93b` = **37 B / 10 条 / 恰 1 ret**，48 B 窗口把下一条函数首字节 `0x7cd93c` 吃进来。② R211 的「`-3` → R6009」是**错链**：`-3` 是「取当前 ANSI 代码页」选择器（`0x7d362f` 的 -3 分支 `jmp dword [0x7e12d8]` = GetACP），不产生错误码；R6009 真源是 `push 9; call 0x7cd917` 三处，全在 `__setenvp 0x7d5ac0`（`0x7d5b0e`/`0x7d5b3d`）与 `argv_dup 0x7dabac`（`0x7dabe8`）。③「1035652 B」是 WinMain 的 **CFG 起止跨度**，指令字节和只有 **13069 B**（3773 条），两口径不可混用（审计 #683 C13 指出，`_r212/r30_verify.py` 复算一致）。

**QZAA2. `.data` locale 两表（新事实）.** 前置标志表 `0x87c950` = `01 02 04 08`（`0x87c954` 补零），是**逐区间类别标志**（`0x7d3482` 用 `mov dl, byte ptr [edx+0x87c950]` 取用，`edx` = 区间序号 0..3）。代码页表 `0x87c958` 起 **恰 5 项**、步长 **0x30**、上界 **`0x87ca48`**（`0x87c958+5*0x30==0x87ca48`；反控 `+6*0x30=0x87cb78≠`）。第 0 dword 逐项 = **932/936/949/950/1361**（0x3a4/0x3a8/0x3b5/0x3b6/0x551 = 日文 SJIS / 简中 GBK / 韩文 / 繁中 Big5 / 韩文 Johab）；上界外首 dword `0x00090020` 非代码页（反控成立）。项内：`+0x04/+0x08/+0x0c` 大小写映射、`+0x10` 起 8 B 四组 `(lo,hi)`，实测**仅第 0 项 `a6 df` 非零**其余全零；`0x7d3482` 的 `lea esi,[esi+0x87c95c]`(+0x04) `movsd`×3 与 `lea ebx,[esi+0x87c968]`(+0x10) 逐项遍历与布局逐字节吻合。

**QZAA3. locale 六函数定体（CFG）.** `__setmbcp 0x7d3482` **429 B/143 条/1 ret**（体内 3 常量 `0x87c958/0x87ca48/0x87c950` 各 1 处引用、3 次 movsd、2 次 `call 0x7d3679`、1 次 `call [0x7e12d4]`）；`cp_selector 0x7d362f` **74 B/15 条/1 ret**（`cmp eax,-2/-3/-4` → GetOEMCP / GetACP / `[0xb782b0]`，三支均先置 `[0xb782d8]=1`）；`cp2lcid 0x7d3679` **51 B/19 条/5 ret**（sub/dec 链：`0x3a4→0x411`、`0x3a8→0x804`、`0x3b5→0x412`、`0x3b6→0x404`、落空 0；**是 sub 链不是 cmp 链**）；`mbcp_zero 0x7d36ac` **41 B/17 条**（`push 0x40; pop ecx; rep stosd` 清 `0xb78960` 256 B 特性位 + 清 `0xb78850/5c/40/a64`）；`mbcp_init 0x7d36d5` **389 B/124 条/1 ret**（`call [0x7e12d4]`=GetCPInfo，0x100 项循环，`or byte [eax+0xb78961],0x10/0x20` 标大小写）；`mbcp_guard 0x7d386a` **28 B/7 条/1 ret**（`cmp [0xb78bb8],0; jne; push -3; call 0x7d3482; mov [0xb78bb8],1` ⇒ 幂等闸）。定名订正：`0x7d386a` 由 R211 的 environment 挂靠改为 **CRT locale 幂等闸**。

**QZAA4. 启动序 `__setargv`/`__setenvp`（新事实）.** `0x7cd8a0 call 0x7d5dc6`（取 argv 源串）→ `0x7cd8aa call 0x7d5b79` → `0x7cd8af call 0x7d5ac0` → `0x7cd8b4 call 0x7cbdaf`（`_initterm`）→ `0x7cd8c6 call 0x7d5a68`。① `0x7d5b79` = **`__setargv` 153 B/62 条/1 ret / 唯一站点 `0x7cd8aa`**，体内 `call [0x7e11a8]`(GetModuleFileNameA，`push 0x104` 缓冲 `0xb783f8`) + `call 0x7d5c12`×2 + `call 0x7c9430`，失败 `push 8; call 0x7cd917`（R6008 arguments）。② `0x7d5ac0` = **`__setenvp` 185 B/71 条/1 ret / 唯一站点 `0x7cd8af`**，扫 `[0xb78228]`、`cmp al,0x3d` 数 `=` 项、`call 0x7c9430` 分配两项、两处 `push 9`（R6009 environment）、末尾 `call 0x7c93e8` 释放并置 `[0xb78bb4]=1`。③ `0x7dabac` = **字符串数组深拷贝辅助器 103 B/49 条/2 ret**（数长度 → `call 0x7c9430` → 逐项 `call 0x7d5408`(strdup) → `push 9` 兜底；体内含站点 `0x7dabe8`），CFG 自洽故为真入口而非内联块。

**QZAA5. 退出序（订正 + 新事实）.** `_exit_core 0x7cbe1c` **165 B/53 条/2 ret**，E8 调用者恰 4 个 `0x7cbde4/0x7cbdf5/0x7cbe04/0x7cbe13`（三/二/一/零参包装），体内 `call 0x7cbed3` **恰 2 次** + `call [0x7e11b0]`(TerminateProcess) 直退 ⇒ **`__amsg_exit` 语义不返回**（R211 待办②闭合）。`__amsg_exit 0x7cd917` **37 B/10 条/1 ret**，`cmp [0xb78230],1` → `call 0x7d5ef8`(flush) → `call 0x7d5f31`(打印) → `push 0xff; call dword [0x87c2a0]`，而 **`[0x87c2a0]=0x7cbded`** 是 `push 0; push 1; push arg; call 0x7cbe1c` 的三参包装。`fatal_print 0x7d5f31` **339 B/100 条**，站点 5（`0x7cd929/0x7cd94e/0x7d5f14/0x7d5f2a/0x7dc6fc`），18 项错误码表 + GetModuleFileNameA + WriteFile(GetStdHandle(-0xc))。

**QZAA6. 四张 `.data` 指针表（R211 漏两张）.** ① `[0x812000,0x815da4)` **3945 槽 / 零 1 / 非零 3944**，全落 `.text`（`_initterm` 第一张；R211 只记 3944 项，本轮补「槽数 3945 + 首槽为 0」）。② `[0x815da8,0x815dbc)` **5 槽 / 零 1** = `[0,0x7c979c,0x7cb33d,0x7d386a,0x7d9fac]`。③ 🟡 `[0x815dc0,0x815dd0)` **4 槽 / 零 1** = `[0,0x7cb3e5,0x7d5791,0x7de12f]`（R211 未记）。④ 🟡 `[0x815dd4,0x815ddc)` **2 槽 / 零 1** = `[0,0x7d9fbd]`（R211 未记）。③④ 分别由 `_exit_core` 的两次 `call 0x7cbed3` 消费 ⇒ `0x7d9fbd`（`push [0xb7856c]; call [0x7e1144]` = SetUnhandledExceptionFilter 复位）是**退出期终止器**，与 `0x7d9fac`（安装器）配对，两者**零 E8 站点**只经指针表进入（反控成立）。

**QZAA7. 分配器族与 SEH 判据器.** `0x7c9430` = **18 B/6 条/54 站点** calloc 族包装（`push [0xb782c4]; push [esp+8]; call 0x7c9442`），`0x7c9442` 内 `cmp [esp+4],-0x20; ja` → `0x7c946e`(`cmp esi,[0x87c584]` 阈值)。`0x7d3374` = **141 B/56 条/6 站点**带清零向量分配器（`imul` 两参 + `-0x20` 上界 + `call 0x7cfb13` 堆位图 + `call [0x7e1278]`(HeapAlloc) + `call 0x7d75e0`(memset 四参)）⇒ 与 `0x7c9430` **同族不同实现，非等价**（R211 待办④判「同族」）。`0x7dc1aa` = **24 B/11 条/1 ret**，`push 1; pop esi; push [esp+8]; call [0x7e11b4]`(IsBadCodePtr); `test; je; xor esi,esi` ⇒ **「过滤器指针有效返回 1，否则 0」判据器**，`0x7d9f93` 以 `[0xb7856c]` 为实参调用（R211 待办③闭合）。

**QZAA8. WinMain 可达边界.** CFG **3773 条 / 指令字节和 13069 B / 最远可达末 `0x7b8724` / 跨度 1035652 B**，覆盖 `0x6be0cb`、`0x6be14e`、`0x6be15b`。`0x6be0cb` **零 E8 站点、零 dword 立即数引用**（4 对齐+非对齐全 0），紧前 5 B `e8 75 8c d4 ff` = `call 0x406d40` ⇒ **非独立函数入口**，只是 `0x6bb9a0` 可达流里的指令点（R211 待办⑥收口）。

**QZAA9. 全 `.text` 线性口径.** `disasm_lite` + 64 KB 分块：解码条目 **1394300**（其中 capstone `.byte` 伪条目 **139**、纯指令 **1394161**）、指令字节和 **4063232** = 段 `rawsize`（完全相等）。报数必须声明 `skipdata=True`（采纳审计 #683 C6 口径）。

**QZAA10. 判据与跨家族.** `_r212/s2_FINAL.py` **94 断言 0 FAIL**（A5/B2/C9/D17/E13/F12/G10/H9/I9/J7，含 11 条反控）。执行员 #680（hy4，15 回合/2.92 分，无 OVERTIME）独立取证并**主动报告 4 处与卡面不一致**（无 cmp 只有 sub 链 / strict `(ptr,0)` 口径下题述指针表不存在 / 「只经指针表进入」不成立 / 四目标零站点），主会话逐条复算后全采纳。跨家族审计 #683（deepseek 只读，12 回合/4.18 分，无 OVERTIME）C1–C14 全 TRUE + 两条口径修正（`skipdata` 声明、跨度≠体大小），`_r212/r30_verify.py` 复算一致。自错 4 条 0 进结论：① 返回值期望按源码序写成 `[411,804,412,404]`（实测 sorted 后 `[404,411,412,804]`）；② `__amsg_exit` ret 窗口切片差 1 字节致 0xc3 计数报 0；③ `cmp al,0x3d` 用固定 5 字节切片致假失败；④ 归档脚本给 `BOARD_ARCHIVE` 追加 CRLF，而该文件是**混合行尾**（CR=2952 历史残留 / 其余 7992 行纯 LF），会使 CR 不变量立刻红 ⇒ 改只追加 LF 并从 `wx` 备份完整恢复后重跑（CR 保持 2952）。

**QZAA11. 收口.** R14_COMMON **§2.258** CR 保持 **1081**（2239717→见收口实测 B）；GOAL **§1308** CR 保持 **337**（5640569→见收口实测 B）；本段 **QZAA** CR 保持 **137**（1719170→见收口实测 B）；STATUS_BOARD 第 212 轮 CR 保持 **0**（开局 **271 行 >= 260 ⇒ 归档最早 2 段 33 行**，归档 CR 保持 **2952** / LF 10944→10977，看板 271→238 行）。备份均在 `R17_LEAD_BASELINE/` 以 `wx` 独占创建并回读校验。

**QZAA12. 未取得（如实）.** ① `0x7d36d5` 的 0x100 项循环内部（`0x7d9729` / `0x7d10c2` 两 helper 入参语义）未逐字节走完，`mbcp_init` 只到形态 proven；② `0x815dc0..0x815dd0` 三个终止器 `0x7cb3e5`/`0x7d5791`/`0x7de12f` 的体与语义未定；③ `0x7c9442`/`0x7cfb13` 堆位图算法与 `0x87c584` 阈值语义未解；④ `0x7d5c12`/`0x7d5408` 只确认调用关系未定体；⑤ `0x7d3482` 的 `-4` 路径写入者 `[0xb782b0]` 未定；⑥ `0x6be0cb` 之后清理序列边界未定（本轮只证它不是入口）。

"""

BOARD = """
## 🟢 R17 第 212 轮（2026-11-29）· CRT 启动/退出序与 locale 族全解（六函数 CFG 定体 + 四张 .data 指针表，R211 漏两张）+ WinMain 可达边界 + R211 三处口径订正

- **口径订正（最重）**：① R211「`0x7cd917` 有 3 个 ret」是**窗口越界**——真体 `0x7cd917..0x7cd93b` = **37 B / 10 条 / 恰 1 ret**，48 B 窗口吃到下一条函数首字节 `0x7cd93c`；② R211「`-3` → R6009」是**错链**——`-3` 只是「取当前 ANSI 代码页」选择器（`0x7d362f` 的 -3 分支 `jmp [0x7e12d8]`=GetACP），不产生错误码；R6009 真源是 `push 9; call 0x7cd917` 三处（`0x7d5b0e`/`0x7d5b3d` 在 `__setenvp`、`0x7dabe8` 在深拷贝辅助器），故 `0x7d386a` 改定为 **CRT locale 幂等闸**，不再挂 environment；③ 「1035652 B」是 WinMain 的 **CFG 起止跨度**，指令字节和只有 **13069 B**（3773 条）。
- **locale 两表（新事实）**：前置标志表 `0x87c950` = `01 02 04 08` 是**逐区间类别标志**（`mov dl, byte ptr [edx+0x87c950]`，`edx`=区间序号 0..3）；代码页表 `0x87c958` 起**恰 5 项**、步长 **0x30**、上界 **`0x87ca48`**（`+5*0x30` 相等，反控 `+6*0x30=0x87cb78≠`），第 0 dword = **932/936/949/950/1361**（日文SJIS/简中GBK/韩文/繁中Big5/韩文Johab），上界外首 dword `0x00090020` 非代码页；项内 `+0x10` 起 8 B 四组 `(lo,hi)`，**仅第 0 项 `a6 df` 非零**。
- **locale 六函数定体**：`__setmbcp 0x7d3482` **429 B/143 条/1 ret**（3 常量各 1 引用 + 3 次 movsd + 2 次 `call 0x7d3679` + 1 次 `call [0x7e12d4]`）；`cp_selector 0x7d362f` **74/15/1**（-2→GetOEMCP、-3→GetACP、-4→`[0xb782b0]`，三支均置 `[0xb782d8]=1`）；`cp2lcid 0x7d3679` **51/19/5**（**sub 链**：`0x3a4→0x411`、`0x3a8→0x804`、`0x3b5→0x412`、`0x3b6→0x404`、落空 0）；`mbcp_zero 0x7d36ac` **41/17/1**（`rep stosd` 清 `0xb78960` 256 B）；`mbcp_init 0x7d36d5` **389/124/1**（GetCPInfo + 0x100 项循环 + `or [eax+0xb78961],0x10/0x20`）；`mbcp_guard 0x7d386a` **28/7/1**（幂等闸 + 传 -3）。
- **启动序（新事实）**：`0x7cd8a0 call 0x7d5dc6` → `0x7cd8aa call 0x7d5b79`（**`__setargv` 153/62/1**，GetModuleFileNameA + `push 0x104` + `push 8` R6008）→ `0x7cd8af call 0x7d5ac0`（**`__setenvp` 185/71/1**，`cmp al,0x3d` 数项 + 两处 `push 9` + 置 `[0xb78bb4]=1`）→ `0x7cd8b4 call 0x7cbdaf`（`_initterm` 45/12/1）→ `0x7cd8c6 call 0x7d5a68`；另有 `0x7dabac` = 字符串数组深拷贝辅助器 **103/49/2**（数长度 + `call 0x7c9430` + 逐项 `call 0x7d5408` strdup）。
- **退出序（新事实）**：`_exit_core 0x7cbe1c` **165/53/2**，E8 调用者恰 4 个 `0x7cbde4/0x7cbdf5/0x7cbe04/0x7cbe13`（三/二/一/零参包装），体内 `call 0x7cbed3` **恰 2 次** + `TerminateProcess` 直退 ⇒ **`__amsg_exit` 语义不返回**；`__amsg_exit 0x7cd917` **37/10/1**，`[0x87c2a0]=0x7cbded` = `push 0; push 1; push arg; call 0x7cbe1c` 三参包装；`fatal_print 0x7d5f31` **339/100/1**，站点 5，18 项错误码表 + `WriteFile(GetStdHandle(-0xc))`。
- **四张 `.data` 指针表（R211 漏两张）**：①`[0x812000,0x815da4)` **3945 槽/零 1/非零 3944** 全落 `.text`（R211 只记 3944 项）；②`[0x815da8,0x815dbc)` **5/零1** = `[0,0x7c979c,0x7cb33d,0x7d386a,0x7d9fac]`；③🟡`[0x815dc0,0x815dd0)` **4/零1** = `[0,0x7cb3e5,0x7d5791,0x7de12f]`；④🟡`[0x815dd4,0x815ddc)` **2/零1** = `[0,0x7d9fbd]` ⇒ `0x7d9fbd`(SEH 复位) 是**退出期终止器**、与 `0x7d9fac`(安装器) 配对，两者零 E8 站点。
- **分配器族与 SEH 判据器**：`0x7c9430` **18/6/54 站点** calloc 族包装（`0x7c9442` 内 `cmp [esp+4],-0x20` → `0x7c946e` 的 `0x87c584` 阈值）；`0x7d3374` **141/56/6 站点**带清零向量分配器（`imul`+`-0x20` 上界+堆位图+HeapAlloc+`memset 0x7d75e0`）⇒ **同族不同实现，非等价**；`0x7dc1aa` **24/11/1** = `IsBadCodePtr` 判据器（有效 1 否则 0），`0x7d9f93` 以 `[0xb7856c]` 调用。
- **WinMain 可达边界**：CFG **3773 条 / 指令字节和 13069 B / 最远可达末 `0x7b8724` / 跨度 1035652 B**，覆盖 `0x6be0cb`/`0x6be14e`/`0x6be15b`；`0x6be0cb` **零 E8 站点、零 dword 引用**，紧前 `e8 75 8c d4 ff` = `call 0x406d40` ⇒ **非独立函数入口**。
- **全 `.text` 线性口径**：解码 **1394300**（capstone `.byte` 伪条目 **139** / 纯指令 **1394161**）、指令字节和 **4063232** = 段 `rawsize`（相等）；报数须声明 `skipdata=True`。
- **判据**：`_r212/s2_FINAL.py` **94 断言 0 FAIL**（A5/B2/C9/D17/E13/F12/G10/H9/I9/J7，含 **11 条反控**）。
- **跨家族**：执行员 `#680`（hy4，15 回合/2.92 分，无 OVERTIME）独立取证并**主动报告 4 处与卡面不一致**，主会话逐条复算后全采纳；审计 `#683`（deepseek 只读，12 回合/4.18 分，无 OVERTIME）**C1–C14 全 TRUE** + 两条口径修正（`skipdata` 声明、跨度≠体大小），`_r212/r30_verify.py` 复算一致。
- **自错 4 条 0 进结论**：① 返回值期望按源码序写成 `[411,804,412,404]`（实测 sorted 后 `[404,411,412,804]`）；② `__amsg_exit` ret 窗口切片差 1 字节致 0xc3 计数报 0；③ `cmp al,0x3d` 用固定 5 字节切片致假失败；④ 归档脚本给 `BOARD_ARCHIVE` 追加 CRLF，而该文件是**混合行尾**（CR=2952 历史残留 + 7992 行纯 LF），会使 CR 不变量立刻红 ⇒ 改只追加 LF 并从 `wx` 备份完整恢复后重跑（CR 保持 2952）。
- **落盘**：R14_COMMON §2.258 **CR 保持 1081**（2239717→见收口实测 B）；GOAL §1308 **CR 保持 337**（5640569→见收口实测 B）；LEAD_LOCK **QZAA** **CR 保持 137**（1719170→见收口实测 B）；STATUS_BOARD 第 212 轮 **CR 保持 0**（开局 **271 行 >= 260 ⇒ 归档最早 2 段 33 行**，归档 **CR 保持 2952** / LF 10944→10977，看板 271→**238 行**）。
- **下轮优先（业务）**：① `0x7d36d5` 的 0x100 项循环内部（`0x7d9729`/`0x7d10c2` 入参语义）逐字节走完，把 `mbcp_init` 抬到语义 proven；② `0x815dc0..0x815dd0` 三个终止器 `0x7cb3e5`/`0x7d5791`/`0x7de12f` 定体与退出期顺序；③ `0x7c9442`/`0x7cfb13` 堆位图算法与 `0x87c584` 阈值语义；④ `0x7d5c12`/`0x7d5408`(strdup) 同族核对；⑤ `0x7d3482` 的 `-4` 路径写入者 `[0xb782b0]`；⑥ `0x6be0cb` 前后清理序列边界（以 `call 0x406d40` 为界各定一段）。
"""

append(TIER+'/R14_COMMON.md', R14, 1081, 'r14')
append(ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md', GOAL, 337, 'goal')
append(ROOT+'/lead/LEAD_LOCK', LOCK, 137, 'lock')
append(TIER+'/STATUS_BOARD.md', BOARD, 0, 'board')
