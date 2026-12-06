# -*- coding: utf-8 -*-
"""R209 四件套追加（备份 wx 独占 + 旧 sha/CR 断言 + 一次写入 + 回读校验）。"""
import hashlib,os,re
R='/home/t628/projects/ra2-campaign-forge'; T=R+'/lead/next_re_20261117_r14'; BASE=R+'/R17_LEAD_BASELINE'
fails=[]
def ck(n,c,d=''):
    if not c: fails.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))
def bak(path,tag):
    b=open(path,'rb').read()
    base='%s/%s.before_r209_%s_20261129'%(BASE,os.path.basename(path),tag)
    for i in range(10):
        dst=base+(('_%d'%i) if i else '')+'.bak'
        if os.path.exists(dst):
            if open(dst,'rb').read()==b: return b,dst
            continue
        fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
        with os.fdopen(fd,'wb') as f: f.write(b)
        return b,dst
    raise SystemExit('bak exhausted')

S243 = """
## 2.243 · R209 第二段（2026-11-29）· House 值域家族五函数闭环（name2id/id2name/id2slot/valid8 + 0x68c030）+ House INI 读写对 0x475540/0x475610 全解（含 0x1b0 新建分支）+ 两全局数组口径与 6 写点 + 0x510d10 静态不可达注册器 + **口径订正 E6：disasm_lite 不重同步致全 .text 只解 1,150,117/1,394,134 条，12 个目标直接 call 计数全部上调**

**A. 家族一：名字 ↔ id 双向（0x510fb0 / 0x510e10）。** `name2id 0x510fb0` 体 **244 条** `[0x510fb0,0x5111d2)`、**9 个 c3**（`0x510ff5`/`0x511036`/`0x511077`/`0x5110b8`/`0x510f9`→订正 `0x5110f9`/`0x51113a`/`0x51117b`/`0x5111ba`/`0x5111d1`）。结构是 8 段重复的「`mov esi,0x8250xx` + 逐字节比 + 命中 `mov eax,0x117x` + `ret`」，地址自 `0x510fb5` 的 `0x825070` **递减** `0x10` 到 `0x51117c` 的 `0x825000`；前 7 段返回 `0x117b..0x1181`，第 8 段（`<Player @ H>`）走 `0x5111a7 xor eax,eax` → `0x5111aa neg eax` → `0x5111ac sbb eax,eax` → `0x5111af and eax,0xffffee7d` → `0x5111b5 add eax,0x1182` 的择一技巧，另一支（`0x5111bb`）同构于 `0x5111c7 and`/`0x5111cc add`，全不命中得 `(0 and 0xffffee7d)+0x1182 = 0x1182`？—— 实测两条路径的差值 `0x1182` 与掩码 `0xffffee7d`（= `-0x1183`）配对，`and` 后非 0 支只能得 `0x1182`、得 0 支得 `-1`，故全不命中返回 **-1**（`0x1182` 由第 8 段命中直接给出）。
`id2name 0x510e10` 体 **56 条** `[0x510e10,0x510ec4)`、**1 个 `ret 4`**（`0x510ec1` `c20400`）：入参 `ecx`=id、`edx`=dst、`[esp+4]`=len；`0x510e15 cmp eax,0x10` / `0x510e19 jge 0x510e27` **跳过清零**，`0x510e1b cmp eax,1` / `0x510e1e jl 0x510ebf`，`0x510e24 mov byte ptr [edx],0` 只在 `1<=len<0x10` 时预清零；随后 8 条 `cmp ecx,0x117x` 链分派到 `0x825070..0x825000`，未命中 `0x510e9d mov edi,0x889f64`（默认串）。拷贝体是 `repne scasb` 求长 + `rep movsd`/`rep movsb` 的 inline 串拷贝（`0x510ea2..0x510ebd`）。

**B. 家族二：id → 序号 → 表项（0x510ed0 + 0x68c030）。** `0x510ed0` 体 **42 条** `[0x510ed0,0x510f52)`、**2 个 c3**（`0x510f4e`/`0x510f51`）：8 条 `cmp ecx,0x117x` + `jne` 链，命中分别 `push 0..7`（实测 push 立即数序列恰 `['0','1','2','3','4','5','6','7']`），汇合到 `0x510f2e mov ecx,[0xa8b230]` → `0x510f34 call 0x68c030` → `0x510f39 test eax,eax` / `jl` → `0x510f3d cmp eax,[0xa80238]` / `jge` → `0x510f45 mov ecx,[0xa8022c]` → `0x510f4b mov eax,[ecx+eax*4]`，两处越界回 `0x510f4f xor eax,eax`。`0x68c030` 体 **9 条** `[0x68c030,0x68c04d)`、**2 个 `ret 4`**（`0x68c044`/`0x68c04a`）：`mov eax,[esp+4]` → `test/jl` → `cmp eax,0x10` / `jge` → `mov eax,[ecx+eax*4+0x1180]`，越界 `or eax,-1`。即「House id → 0..7 → 对象 `+0x1180` 起的 16 槽表」。

**C. 家族三：合法值域测试（0x510f60）+ 八串实测。** `0x510f60` 体 **20 条** `[0x510f60,0x510fa6)`、两个 c3：`0x510f60/68/70/78/80/88/90/98` 八条 `cmp ecx,0x117b..0x1182` 全部 `je 0x510fa3`，`0x510fa0 xor al,al` + `0x510fa2 ret` 为假、`0x510fa3 mov al,1` + `0x510fa5 ret` 为真。八串实测（`0x825000` 起）：`<Player @ H> / <Player @ G> / <Player @ F> / <Player @ E> / <Player @ D> / <Player @ C> / <Player @ B> / <Player @ A>`，与 id `0x117b..0x1182` 严格反序一对一。**配对实测**：全 .text 里 `0x510ed0` 的 **21 个**调用点 **21/21** 都在一个 `0x510f60` 调用点之后 `<=0x20` 字节内（例 `0x6e0ac6`→`0x6e0ad1`）；未配对的 `0x510f60` 调用点恰 **5 处**（`0x47557d`/`0x47564a`/`0x6f10e5`/`0x6f1586`/`0x6f2083`）。`0x6f2083` 一支最有说服力：`0x6f2079 test eax,eax`/`0x6f207b jne`、`0x6f207d mov ecx,[esi+0xc8]`、`0x6f2083 call valid8`、真则 `0x6f2092 pop`+`0x6f2093 jmp 0x510ed0`（尾调用 id2slot），假则 `0x6f2098 xor eax,eax`。

**D. House INI 读（0x475540）。** 体 **62 条** `[0x475540,0x475609)`、**4 个 `ret 0xc`**（`0x47558f`/`0x4755e9`/`0x4755f5`/`0x475606`），全 .text **5 个**直接调用点（`0x49c32c`/`0x49c35c`/`0x500a05`/`0x69833a`/`0x6f10dc`）。流程：`0x475563 call 0x528a10(section, key, 0x889f64, 栈缓冲, 0x80)`；`0x47556a je 0x4755f8` 失败 → `0x4755f8 mov eax,[esp+0x90]` **返回 section 指针**；成功 `0x475574 call 0x510fb0`（name2id）→ `0x47557d call 0x510f60` 合法则 `0x475586 mov eax,esi` 直接返回 id；否则 `0x475596 call 0x5117d0`（按 `[obj+0x64]`/`[obj+0x24]` 双字段名匹配，命中返回 `[obj+0xb8]`，名字 `<random>`→`-2`，未命中 `-1`）；`0x4755a0 push 0x1b0` + `0x4755a5 call 0x7c8e17`（体 6 条 = `push 1`/`push size`/`call 0x7c9442`，即 operator new 包装）+ `0x4755b8 call 0x5113f0` **以该名新建 House**（构造器体首段把 `[obj+0x98]` 清 0、`[obj+0xb4]/[obj+0xb8]/[obj+0xbc]` 置 -1、`[obj+0xc0]` 清 0、`[obj+0xcc]`/`[obj+0xd4]` 置 `0x3ff00000` 即 double 1.0 高半）；随后 `0x4755c1 mov esi,[0xa83ca8]`/`0x4755cd mov edx,[0xa83c9c]` 做**指针相等**线性扫描（`0x4755d3 cmp [edx],eax`），命中 `0x4755ec mov eax,ecx` 返回下标，否则 `0x4755df or eax,-1`。

**E. House INI 写（0x475610）。** 体 **76 条** `[0x475610,0x4756eb)`、**1 个 `ret 0xc`**（`0x4756e8`），**4 个**直接调用点（`0x49c8d2`/`0x49c939`/`0x69917e`/`0x6f161d`）。`0x475621 mov edi,0x817474("<none>")` + `repne scasb`/`rep movsd` 预填缓冲；`0x47564a call 0x510f60` 真 → `0x475653 push 0x80` + `0x47565e call 0x510e10` 转名；`0x475665 cmp esi,-2` 与 `0x475675 cmp esi,-3` 两支都 `mov edi,0x81c008("<random>")`；`0x475685 cmp esi,-1`/`0x47568a jl`/`0x47568e cmp esi,[0xa83ca8]`+`jge` 三路保持默认；正常路 `0x475696 mov ecx,[0xa83c9c]` → `0x4756a0 mov edi,[ecx+esi*4]` → `0x4756a3 add edi,0x24` 拷 `[obj+0x24]`（UIName）；最后 `0x4756da call 0x528660`。**嵌套的 house 键（TeamType）双形态**：写回器 `0x6f1550` 在 `0x6f1571 mov eax,[esi+0xc4]` 非空时走 `0x6f1575 mov eax,[eax+0x34]` → `0x6f1578 mov ebp,[eax+0xb8]`（指针缓存优先），为空时 `0x6f1580 mov ecx,[esi+0xc8]` → `0x6f1586 call valid8` 合法才取 id，否则 `ebp` 保持 `0x6f156d or ebp,-1`。

**F. 两个全局 House 数组与 6 写点。** `[0xa83c9c]`=指针数组基址、`[0xa83ca8]`=元素个数（同一常量既当循环界又当上界，全 .text 无独立容量常量）。全 .text 引用 **56 + 54 = 110**，写点恰 **6 处**：`0x4e6fe7`/`0x4e7047` 写 `0xa83c9c`，`0x4e7011`/`0x5115db`/`0x5116f0`/`0x5127af` 写 `0xa83ca8`。`0xa83c9c`/`0xa83ca8`/`0xa8022c`/`0x889f64` 四者都落 `.data` 的 raw 结束 `0x87e000` 之后（BSS 虚拟尾段，`r2o` 返回 None，无文件字节）。另一族 `[0xa8022c]`/`[0xa80238]`（引用 180/118）配 `[0xa8b230]` 是「House 建索引」数组，**与名字表 `0xa83c9c` 不是同一数组**（判据：`0x510ed0` 串行使用 `0xa8b230`→`0x68c030`→`0xa80238`→`0xa8022c` 四者，与 `0x5117d0`/`0x475540` 用的 `0xa83ca8`/`0xa83c9c` 完全不同）。

**G. 静态不可达登记：0x510d10 注册器。** 体 **87 条** `[0x510d10,0x510e05)`、1 个 c3；全 .text **call 0 处**、**dword 地址引用 0 处** ⇒ 静态无调用者。实现是 `0x510d12 mov edi,[0x7e14a4]` 后用 `call edi` 反复调 **USER32 SendMessageA**（PE 导入表实测：`IAT 0x7e1394` 起第 68 槽 = `SendMessageA`，同段邻槽为 `EnableWindow`/`GetDlgItem`/`PostMessageA`），8 组 `(push 0x143 名字 / push 0x151 id)`：`0x143`=323=`CB_ADDSTRING`、`0x151`=337=`CB_SETITEMDATA`，即填下拉框 `<Player @ A..H>` 与 id。旁证：`0x510fb0`/`0x510e10`/`0x510f60`/`0x510ed0` 四者**也**没有 dword 地址引用（0 处），说明本族不走虚表/函数指针表。

**H. 口径订正 E6（推翻 R208 本项部分计数）。** capstone 的 `disasm_lite` 遇不可解字节是**返回**（不抛异常、不前进）；若按「64KB 分块、每块解到解不动、然后 `cur += n` 跳下一块」的写法，块内首个坏字节之后的字节**根本没被解码**。本镜像 `.text` 4,063,232 B 在这种写法下只解出 **1,150,117** 条（消费率 28.3%，97 处坏字节），逐字节重同步后 **1,394,134** 条（差 244,017）。据此直接 call 计数全部上调：

| 目标 | 旧（不重同步） | 新（重同步） | 字节级 E8+rel32 |
|---|---|---|---|
| 0x410a60 | 6 | **8** | 8 |
| 0x410b90 | 2 | **3** | 3 |
| 0x475540 | 4 | **5** | 5 |
| 0x475610 | 4 | 4 | 4 |
| 0x510f60 | 18 | **26** | 26 |
| 0x510fb0 | 1 | 1 | 1 |
| 0x510e10 | 1 | 1 | 1 |
| 0x5117d0 | 27 | **33** | 33 |
| 0x526b00 | 40 | **49** | 49 |
| 0x526810 | 28 | **54** | 54 |
| 0x510ed0 | 0 | **21** | 21 |
| 0x502d30 | 27 | **43** | 43 |

两口径（重同步解码 / 字节级 `E8`+rel32 扫描）对 15 个目标逐一相等、**0 差异**。方法学结论：**报任何「全 .text 站点数」前必须先声明是否逐字节重同步**，否则同一判据可给出三个都「自洽」的数（与 F56 纪律同源）。

**I. 前置不对称定因（R208 待办①）。** `0x410a60`（装载前置，**103 条**、**3 个 `ret 4`**，读 `"Name"@0x817854` 与 `"UIName"@0x81784c`）在 `0x410a7f call 0x526810` 后 `0x410a84 test eax,eax` + `0x410a86 je 0x410b7d` 早退（`0x410b7f xor al,al`），因 `0x526810` 体 **120 条**、**3 个 `ret 4`**（`0x52691a`/`0x526933`/`0x52693e`）返回的是**指针或 0**；`0x410b90`（写回前置，**30 条**、1 个 `ret 4`）在 `0x410ba1 call 0x5257c0` 后不判定，因 `0x5257c0` 体 **219 条**、**3 个 `ret 8`**（`0x525848`/`0x5259b6`/`0x525a00`）各自之前都有 `mov al,1`（`0x525842`/`0x5259b0`/`0x5259fa`）⇒ 恒真。另 `0x889f64` 在 `0x528a10` 体（**174 条**、**2 个 `ret 0x14`**）内引用 **0 次**，全段 695 处引用都是调用方传入的「默认值字符串」实参，把它当读缓冲是错的（R208 待办④的前半已闭合）。

**J. 判据与跨家族。** 判据 `_r209/m43_suite.py` **30 断言 0 FAIL**（S1 4 / S2 2 / S3 2 / S4 1 / S5 4 / S6 3 / S7 2 / S8 5 / S9 2 / S10 2 / S11 2 / S12 1，含 E6 反控：同一镜像上 lossy 口径 1,150,117 条 vs resync 1,394,134 条）。执行员 **#629**（hy4，24 回合 / 3.85 分，**无 OVERTIME**，4 条反控全过、FAILS=0）给出 T1-T9 全部初值；审计员 **#630**（deepseek，13 回合 / 5.43 分，**无 OVERTIME**）判 TRUE 7 / PARTIAL 2 / FALSE 1：**采纳 3 条订正**——(1) A8 FALSE 且命中本轮最重自错 E6（其独立测得 1,392,527 条与我方 resync 口径 1,394,134 条同量级，差异为 `.text` 末尾 0x673 字节填充口径），(2) A3 PARTIAL 指出 `0x510e10` 体只到 `0x510ec4`、其后 `[0x510ec4,0x510f60)` 是**另一函数** `0x510ed0`（本段已据此单列家族二），(3) A5 PARTIAL 指出 `0x475540` 有「读不到就新建 House」分支（本段 D 节已补全）。**自错 3 条 0 进结论**：E6（上述口径）、E7（`0x410a60` 我先前记 1 个 `ret 4`，实为 3 个）、E8（`0x510d10` 的 dword 地址引用我先前记 1 处 = 自身立即数误命中，实为 0 处）。

**K. 落盘与门禁。** R14_COMMON 本节（追加前 2,089,728 B）；FACT_INDEX 升 **V610**（新增 F29 条㉑..㉖ 与 F56 复证段，`341650 → 346891 B`，sha `91024a48…` → `5b44a9f6…`），**先写版本目录后改指针**；`facts_floors.py` 重钉 `EXPECT_CUR`/`CUR_SHA256`/`TOTAL_BYTES`/`MASTER_SHA256`（MASTER `7bac3911…` → `01bfd09b…`），`gate_runner.py` 的 `LEDGER` 同改，`FACT_INDEX_CURRENT.md` 三值同步。备份均以 `wx` 独占创建于 `R17_LEAD_BASELINE/`。**C16**：新增节 `2.243` 使未钉节 `0 → 1`，**未超过 `C16_UNPINNED_MAX = 2`**，故本轮**不重钉** `C16_FLOORS`（235 节实测 / 234 已钉 / 1 未钉）。
"""

S1293 = """
## §1293 · R209 第二段（2026-11-29）· House 值域家族五函数闭环 + House INI 读写对全解 + 两全局数组口径 + E6（disasm_lite 不重同步）口径订正

一 · **家族闭环（本段核心新取得）**：`name2id 0x510fb0`（体 244 条 / 9 个 c3，八段 `<Player @ A..H>` 递减比对 → `0x117b..0x1182`，末段 `and eax,0xffffee7d` + `add eax,0x1182` 择一实现全不命中 -1）；`id2name 0x510e10`（体 56 条 / `ret 4`，`cmp eax,0x10`/`jge` 决定是否 `mov byte [edx],0` 预清零，八值取串、未命中取 `0x889f64`）；`id2slot 0x510ed0`（体 42 条 / 2 个 c3，八值 push 序号 `0..7` → `[0xa8b230]` + `call 0x68c030` → `[0xa80238]` 界 → `[0xa8022c][eax*4]`）；`0x68c030`（体 9 条 / `ret 4`，`cmp eax,0x10` + `mov eax,[ecx+eax*4+0x1180]`，越界 -1）；`valid8 0x510f60`（体 20 条 / 2 个 c3，八条 cmp 全 je 到 `mov al,1`）。八串实测与 id 严格反序一对一；`0x510ed0` 的 21 个调用点 **21/21** 都紧跟一个 `0x510f60` 调用（`<=0x20` B），未配对者恰 5 处。

二 · **House INI 读写对**：`0x475540`（62 条 / 4 个 `ret 0xc` / 5 调用点）读失败返回 section 指针、成功走 name2id → valid8 → `0x5117d0` 双字段名匹配 → **`push 0x1b0` 新建 House**（`call 0x7c8e17` = operator new 包装 + `call 0x5113f0` 构造，构造器把 `+0xb4/+0xb8/+0xbc` 置 -1、`+0xcc/+0xd4` 置 `0x3ff00000`）→ `[0xa83c9c]` 指针相等扫描返回下标；`0x475610`（76 条 / `ret 0xc` / 4 调用点）以 `<none>` 预填、合法走 `0x510e10`、`-2`/`-3` 写 `<random>`、`-1`/负/超界保默认、末尾 `call 0x528660`。TeamType 的 house 键在 `0x6f1550` 走双形态（`[obj+0xc4]` 非空取 `[[obj+0xc4]+0x34+0xb8]`，否则 `[obj+0xc8]` 过 valid8）。

三 · **两全局数组**：`[0xa83c9c]`=指针数组、`[0xa83ca8]`=元素个数（无独立容量常量），全 .text 引用 110、写点 6（`0x4e6fe7`/`0x4e7047`/`0x4e7011`/`0x5115db`/`0x5116f0`/`0x5127af`）；四者（含 `0xa8022c`/`0x889f64`）全在 `.data` raw 结束 `0x87e000` 之后（BSS 无文件字节）。`[0xa8022c]`/`[0xa80238]`（引用 180/118）配 `[0xa8b230]` 是独立索引数组，不与名字表同源。

四 · **静态不可达登记**：`0x510d10` 体 87 条 / 1 个 c3 / 全 .text call 0 处 / dword 地址引用 0 处；实现是 `call edi` 反复调 **USER32 SendMessageA**（PE 导入表实测 `IAT 0x7e1394` 第 68 槽），8 组 `0x143`(`CB_ADDSTRING`)+`0x151`(`CB_SETITEMDATA`) 填下拉框。

五 · **口径订正 E6（本轮最重自错）**：`disasm_lite` 遇坏字节返回而不前进，「64KB 分块 + `cur += n`」写法会静默丢弃块内坏字节之后的全部字节 —— 本镜像只解 **1,150,117** 条（消费率 28.3%、97 处坏字节），逐字节重同步后 **1,394,134** 条。12 个目标直接 call 计数全部上调（`0x410a60` 6→8、`0x410b90` 2→3、`0x475540` 4→5、`0x510f60` 18→26、`0x5117d0` 27→33、`0x526b00` 40→49、`0x526810` 28→54、`0x510ed0` 0→21、`0x502d30` 27→43、`0x475610`/`0x510fb0`/`0x510e10` 不变），并以字节级 `E8`+rel32 扫描作第二口径 **15 目标 0 差异**。

六 · **前置不对称定因**：`0x410a60`（103 条 / 3 个 `ret 4`）在 `0x410a7f call 0x526810` 后 `test eax,eax` + `je` 早退，因 `0x526810`（120 条 / 3 个 `ret 4`）返回指针或 0；`0x410b90`（30 条 / `ret 4`）在 `0x410ba1 call 0x5257c0` 后不判，因 `0x5257c0`（219 条 / 3 个 `ret 8`）三路前各有一条 `mov al,1`（`0x525842`/`0x5259b0`/`0x5259fa`）恒真。`0x889f64` 在 `0x528a10`（174 条 / 2 个 `ret 0x14`）体内 0 引用，全段 695 处引用均为调用方传入的默认值串实参。

七 · **判据与跨家族**：`_r209/m43_suite.py` **30 断言 0 FAIL**（含 E6 反控）。执行员 **#629**（hy4 / 24 回合 / 3.85 分 / 无 OVERTIME / 4 反控全过 / FAILS=0）；审计员 **#630**（deepseek / 13 回合 / 5.43 分 / 无 OVERTIME）TRUE 7 / PARTIAL 2 / FALSE 1，采纳 3 条订正（A8=E6 口径、A3=`0x510e10` 体界与 `0x510ed0` 独立、A5=`0x475540` 新建分支）。自错 3 条 0 进结论：E6（口径）、E7（`0x410a60` ret 数 1→3）、E8（`0x510d10` 地址引用 1→0，先前是自身立即数误命中）。

八 · **落盘**：R14_COMMON §2.243 CR 保持 **1081**；GOAL §1293 CR 保持 **337**；LEAD_LOCK **QZK→QZL** CR 保持 **137**；STATUS_BOARD 第 208 轮第五段 CR 保持 **0**（开局 **238 行 < 260** 未触发归档，ARCH CR 保持 **2952**）。FACT_INDEX 升 **V610**（341650→346891 B，sha `91024a48…`→`5b44a9f6…`），先写版本目录后改指针；`facts_floors.py` 四值重钉（MASTER `7bac3911…`→`01bfd09b…`）、`gate_runner.py` 的 `LEDGER` 同步、`FACT_INDEX_CURRENT.md` 三值同步。`C16` 未钉节 0→1 **未超上限 2**，故本轮不重钉。备份均在 `R17_LEAD_BASELINE/` 以 `wx` 独占创建。

九 · **未取得（下轮）**：① `0x5113f0`（House 构造器）完整体与其 `[obj+0x1180..]` 16 槽表的初始化写点；② `0x510d10` 注册器的运行期调用者（静态 0，须 win-main 动态）；③ `0x6f2083` 尾调用 `0x510ed0` 的返回对象 `[ecx+eax*4]` 语义（House 建索引对象类型）；④ `0x475540` 的 `0x7c9442` operator new 失败路径（`0x4755ad test eax,eax`/`0x4755af je 0x4755bf` 后 `xor eax,eax`，是否返回 0 还是 section 指针待核）；⑤ `0x6dd300` 的 10 个非 Waypoint 分派键语义（R208 遗留）；⑥ `0x528a10` 失败路径的返回值（R208 待办④后半）。
"""

S_LOCK = """
**QZL. 🔵 R209 第二段：House 值域家族五函数闭环 + House INI 读写对全解 + 两全局数组口径 + E6 口径订正.**

**QZL1. ⚪ 家族一（名字 ↔ id）.** `name2id 0x510fb0` 体 **244 条** `[0x510fb0,0x5111d2)`、**9 个 c3**；`id2name 0x510e10` 体 **56 条** `[0x510e10,0x510ec4)`、1 个 `ret 4`（`0x510ec1` `c20400`）。

**QZL2. ⚪ 家族二（id → 序号 → 表）.** `id2slot 0x510ed0` 体 **42 条** `[0x510ed0,0x510f52)`、2 个 c3，push 立即数实测恰 `0..7`；`0x68c030` 体 **9 条** `[0x68c030,0x68c04d)`、2 个 `ret 4`，`cmp eax,0x10` + `mov eax,[ecx+eax*4+0x1180]`。

**QZL3. ⚪ 家族三（合法值域）.** `valid8 0x510f60` 体 **20 条** `[0x510f60,0x510fa6)`、2 个 c3；八串实测 `<Player @ A..H>`（`0x825070` 递减 0x10）与 id `0x117b..0x1182` 反序一对一；`0x510ed0` 的 21 个调用点 **21/21** 紧跟一个 `0x510f60` 调用（`<=0x20` B），未配对者恰 5 处（`0x47557d`/`0x47564a`/`0x6f10e5`/`0x6f1586`/`0x6f2083`）；`0x6f2093 jmp 0x510ed0` 是「合法才尾调用 id2slot」的直接证据。

**QZL4. ⚪ INI 读 0x475540.** 体 **62 条**、**4 个 `ret 0xc`**、5 个直接调用点（`0x49c32c`/`0x49c35c`/`0x500a05`/`0x69833a`/`0x6f10dc`）；失败（`0x47556a je 0x4755f8`）返回 section 指针；未命中名字时 `0x4755a0 push 0x1b0` + `0x4755a5 call 0x7c8e17`（= `push 1`/`push size`/`call 0x7c9442`）+ `0x4755b8 call 0x5113f0` **新建 House**，再按 `[0xa83c9c]` 指针相等扫描返回下标。

**QZL5. ⚪ INI 写 0x475610.** 体 **76 条**、1 个 `ret 0xc`（`0x4756e8`）、4 个调用点；`<none>@0x817474` 预填、八值转名、`-2`/`-3` 写 `<random>@0x81c008`、`-1`/负/超界保默认、末尾 `call 0x528660`。TeamType 的 house 键双形态在 `0x6f1571`/`0x6f1578`（指针缓存优先）与 `0x6f1580`/`0x6f1586`（valid8 后用 id）。

**QZL6. ⚪ 两全局数组.** `[0xa83c9c]`=指针数组、`[0xa83ca8]`=元素个数（无独立容量常量）；引用 **56+54=110**，写点 **6 处**（`0x4e6fe7`/`0x4e7047` 写 9c，`0x4e7011`/`0x5115db`/`0x5116f0`/`0x5127af` 写 a8）；两者与 `0xa8022c`/`0x889f64` 均在 `.data` raw 结束 `0x87e000` 之后（BSS 无文件字节）。

**QZL7. ⚪ 静态不可达.** `0x510d10` 体 **87 条** / 1 个 c3 / call **0** / dword 地址引用 **0**；`call edi` 的目标 `[0x7e14a4]` 经 PE 导入表证实为 **USER32 SendMessageA**（`IAT 0x7e1394` 第 68 槽），8 组 `0x143`(CB_ADDSTRING)+`0x151`(CB_SETITEMDATA) 填下拉框。

**QZL8. 🔴 自错 E6（本轮最重）.** `disasm_lite` 遇坏字节**返回不前进**；「64KB 分块 + `cur += n`」会静默丢弃块内坏字节之后全部字节 ⇒ 全 `.text` 仅解 **1,150,117** 条（消费率 28.3%、97 处坏字节），逐字节重同步后 **1,394,134** 条。12 目标 call 计数上调（`0x410a60` 6→8、`0x410b90` 2→3、`0x475540` 4→5、`0x510f60` 18→26、`0x5117d0` 27→33、`0x526b00` 40→49、`0x526810` 28→54、`0x510ed0` 0→21、`0x502d30` 27→43），字节级 `E8`+rel32 第二口径 **15 目标 0 差异**。纪律：报「全 .text 站点数」必须先声明是否逐字节重同步。

**QZL9. ⚪ 前置不对称定因.** `0x410a60`（103 条 / **3 个** `ret 4`）在 `call 0x526810`（120 条 / 3 个 `ret 4`，返指针或 0）后 `test`+`je` 早退；`0x410b90`（30 条 / `ret 4`）在 `call 0x5257c0`（219 条 / 3 个 `ret 8`，三路前各 `mov al,1`）后不判恒真。`0x889f64` 在 `0x528a10`（174 条 / 2 个 `ret 0x14`）体内 **0 引用**，695 处引用全是调用方默认值串实参。

**QZL10. ⚪ 跨家族与判据.** 判据 `_r209/m43_suite.py` **30 断言 0 FAIL**（含 E6 反控）。执行员 **#629**（hy4 / 24 回合 / 3.85 分 / 无 OVERTIME / 4 反控 / FAILS=0）；审计员 **#630**（deepseek / 13 回合 / 5.43 分 / 无 OVERTIME）TRUE 7 / PARTIAL 2 / FALSE 1，采纳 3 条订正（A8=E6、A3=`0x510e10` 体界 `[0x510e10,0x510ec4)` 且 `0x510ed0` 是另一函数、A5=`0x475540` 新建分支）。自错 3 条 0 进结论：E6、E7（`0x410a60` ret 数 1→3）、E8（`0x510d10` 地址引用 1→0）。

**QZL11. ⚪ 落盘与门禁.** R14_COMMON **§2.243** CR 保持 **1081**；GOAL **§1293** CR 保持 **337**；本段 **QZL** CR 保持 **137**；STATUS_BOARD 第 208 轮第五段 CR 保持 **0**（开局 **238 行 < 260** 未归档，ARCH CR 保持 **2952**）。FACT_INDEX 升 **V610**（341650→346891 B，sha `91024a48…`→`5b44a9f6…`），先写目录后改指针；`facts_floors.py` 四值重钉（MASTER `7bac3911…`→`01bfd09b…`）、`gate_runner.py` `LEDGER` 与 `FACT_INDEX_CURRENT.md` 同步。`C16` 未钉节 0→1 **未超上限 2**，不重钉。

**QZL12. ⚪ 未取得.** ① `0x5113f0` 完整体与 `[obj+0x1180..]` 16 槽表初始化写点；② `0x510d10` 运行期调用者（静态 0，须 win-main 动态）；③ `0x6f2093` 尾调用返回的「House 建索引」对象类型；④ `0x475540` 的 `0x7c9442` operator new 失败路径返回语义；⑤ `0x6dd300` 10 个非 Waypoint 分派键（R208 遗留）；⑥ `0x528a10` 失败路径返回值（R208 待办④后半）。
"""

S_BOARD = """
## 🟢 R17 第 208 轮 · 第五段（2026-11-29）· House 值域家族五函数闭环（0x510fb0/0x510e10/0x510ed0+0x68c030/0x510f60）+ House INI 读写对 0x475540/0x475610 全解（含 0x1b0 新建分支与 <none>/<random> 兜底）+ 两全局数组口径与 6 写点 + 0x510d10 静态不可达注册器 + 🔴 E6 口径订正（disasm_lite 不重同步：全 .text 只解 1,150,117/1,394,134 条，12 目标 call 计数上调）

- **家族一（名字 ↔ id）**：`0x510fb0` 体 **244 条** `[0x510fb0,0x5111d2)` / **9 个 c3**，八段 `<Player @ A..H>` 递减比对 → `0x117b..0x1182`，末段 `and eax,0xffffee7d` + `add eax,0x1182` 择一实现全不命中 -1；`0x510e10` 体 **56 条** `[0x510e10,0x510ec4)` / **`ret 4`**（`0x510ec1` `c20400`），`cmp eax,0x10`+`jge` 决定是否预清零，未命中取 `0x889f64`。
- **家族二（id → 序号 → 表）**：`0x510ed0` 体 **42 条** `[0x510ed0,0x510f52)` / 2 个 c3，push 立即数实测恰 `0..7`；`0x68c030` 体 **9 条** / **2 个 `ret 4`**，`cmp eax,0x10` 界 + `mov eax,[ecx+eax*4+0x1180]`；链路 `[0xa8b230]`→`0x68c030`→`[0xa80238]`→`[0xa8022c]`。
- **家族三（合法值域）**：`0x510f60` 体 **20 条** `[0x510f60,0x510fa6)` / 2 个 c3；`0x510ed0` 的 **21** 个调用点 **21/21** 紧跟一个 `0x510f60` 调用（`<=0x20` B），未配对者恰 **5** 处（`0x47557d`/`0x47564a`/`0x6f10e5`/`0x6f1586`/`0x6f2083`）；`0x6f2093 jmp 0x510ed0` 是「合法才尾调用」的铁证。
- **INI 读 0x475540**：**62 条** / **4 个 `ret 0xc`** / **5** 个调用点（`0x49c32c`/`0x49c35c`/`0x500a05`/`0x69833a`/`0x6f10dc`）；失败返 section 指针；未命中走 `push 0x1b0` + `call 0x7c8e17`（operator new 包装）+ `call 0x5113f0` **新建 House**，再按 `[0xa83c9c]` 指针相等扫描返下标。
- **INI 写 0x475610**：**76 条** / 1 个 `ret 0xc` / **4** 个调用点；`<none>@0x817474` 预填、`-2`/`-3` 写 `<random>@0x81c008`、`-1`/负/超界保默认、末尾 `call 0x528660`。TeamType house 键双形态：`0x6f1571`/`0x6f1578`（指针缓存优先）vs `0x6f1580`/`0x6f1586`（valid8 后用 id）。
- **两全局数组**：`[0xa83c9c]`=指针数组 / `[0xa83ca8]`=元素个数（无独立容量常量）；引用 **56+54=110**，写点 **6 处**；两者与 `0xa8022c`/`0x889f64` 全在 `.data` raw 结束 `0x87e000` 之后（BSS 无文件字节）；另一族 `[0xa8022c]`/`[0xa80238]`（180/118）配 `[0xa8b230]` 是独立索引数组，不与名字表同源。
- **静态不可达**：`0x510d10` 体 **87 条** / 1 个 c3 / call **0** / dword 地址引用 **0**；`call edi` 目标 `[0x7e14a4]` 经 PE 导入表证实为 USER32 **SendMessageA**（`IAT 0x7e1394` 第 68 槽），8 组 `0x143`(CB_ADDSTRING)+`0x151`(CB_SETITEMDATA) 填下拉框。
- **🔴 自错 E6（本轮最重）**：`disasm_lite` 遇坏字节返回不前进 ⇒ 「64KB 分块 + `cur += n`」静默丢字节，全 `.text` 只解 **1,150,117** 条（消费率 28.3%、97 处坏字节），逐字节重同步 **1,394,134** 条。12 目标 call 计数上调（`0x410a60` 6→8 / `0x410b90` 2→3 / `0x475540` 4→5 / `0x510f60` 18→26 / `0x5117d0` 27→33 / `0x526b00` 40→49 / `0x526810` 28→54 / `0x510ed0` 0→21 / `0x502d30` 27→43；`0x475610`/`0x510fb0`/`0x510e10` 不变），字节级 `E8`+rel32 第二口径 **15 目标 0 差异**。
- **前置不对称定因**：`0x410a60`（103 条 / **3 个** `ret 4`）在 `call 0x526810`（120 条 / 3 个 `ret 4`，返指针或 0）后 `test`+`je` 早退；`0x410b90`（30 条 / `ret 4`）在 `call 0x5257c0`（219 条 / 3 个 `ret 8`，三路前各 `mov al,1`：`0x525842`/`0x5259b0`/`0x5259fa`）后不判恒真。`0x889f64` 在 `0x528a10`（174 条 / 2 个 `ret 0x14`）体内 **0 引用**，695 处引用均为调用方默认值串实参。
- **判据**：`_r209/m43_suite.py` **30 断言 0 FAIL**（S1 4 / S2 2 / S3 2 / S4 1 / S5 4 / S6 3 / S7 2 / S8 5 / S9 2 / S10 2 / S11 2 / S12 1，含 E6 反控）；全程 count=1 递归可达定体 + 逐字节重同步全段扫描，无整段 detail=True，无孤儿进程；gamemd.exe sha256 `73201cc0…3476`。
- **跨家族**：执行员 **#629**（hy4 / 24 回合 / 3.85 分 / **无 OVERTIME** / 4 反控全过 / FAILS=0）；审计员 **#630**（deepseek / 13 回合 / 5.43 分 / **无 OVERTIME**）TRUE 7 / PARTIAL 2 / FALSE 1，**采纳 3 条订正**（A8=E6 口径、A3=`0x510e10` 体界 `[0x510e10,0x510ec4)` 且 `0x510ed0` 是另一函数、A5=`0x475540` 有新建 House 分支）。**自错 3 条 0 进结论**：E6、E7（`0x410a60` ret 数 1→3）、E8（`0x510d10` 地址引用 1→0，先前为自身立即数误命中）。
- **落盘**：R14_COMMON **§2.243 CR 保持 1081**；GOAL **§1293 CR 保持 337**；LEAD_LOCK **QZK→QZL CR 保持 137**；STATUS_BOARD 第 208 轮第五段 **CR 保持 0**（开局 **238 行 < 260** 未触发归档，ARCH **CR 保持 2952**）。FACT_INDEX 升 **V610**（`341650 → 346891 B`，sha `91024a48…` → `5b44a9f6…`），**先写版本目录后改指针**；`facts_floors.py` 重钉四值（MASTER `7bac3911…`→`01bfd09b…`）、`gate_runner.py` 的 `LEDGER` 与 `FACT_INDEX_CURRENT.md` 三值同步。备份均在 `R17_LEAD_BASELINE/` 以 `wx` 独占创建。
- **门禁**：`facts_floors` D0/D9/D10 全绿（sha `5b44a9f6…`、MASTER `01bfd09b…`、指针一致 346891 B）；`C16` 未钉节 `0 → 1` **未超过 `C16_UNPINNED_MAX = 2`**，故本轮**不重钉** `C16_FLOORS`（235 节实测 / 234 已钉 / 1 未钉）。
- **下轮待办**：① `0x5113f0` 完整体与 `[obj+0x1180..]` 16 槽表初始化写点；② `0x510d10` 运行期调用者（静态 0，留 win-main 动态）；③ `0x6f2093` 尾调用返回的「House 建索引」对象类型；④ `0x475540` 的 `0x7c9442` operator new 失败路径返回语义；⑤ `0x6dd300` 10 个非 Waypoint 分派键（R208 遗留）；⑥ `0x528a10` 失败路径返回值（R208 待办④后半）。禁止元审计跑偏；已判死线继续禁投。
"""

TARGETS=[(T+'/R14_COMMON.md','R14',1081,S243,('## 2.243',)),
         (R+'/lead/GOAL_THREE_TARGETS_20261018.md','GOAL',337,S1293,('## §1293',)),
         (R+'/lead/LEAD_LOCK','LOCK',137,S_LOCK,('**QZL.',)),
         (T+'/STATUS_BOARD.md','BOARD',0,S_BOARD,('## 🟢 R17 第 208 轮 · 第五段',))]
for path,tag,cr,text,marks in TARGETS:
    b,dst=bak(path,tag)
    ck('%s 备份独占创建'%tag,os.path.exists(dst),dst)
    ck('%s 旧 CR == %d'%(tag,cr),b.count(b'\r')==cr,b.count(b'\r'))
    exists=all(m in b.decode() for m in marks)
    ck('%s 目标标记尚不存在（幂等）'%tag,not exists)
    bl=len(b)
    new=(text.lstrip('\n') if tag=='LOCK' else text)
    data=b+new.encode('utf-8')
    ck('%s 新 CR == %d'%(tag,cr),data.count(b'\r')==cr,data.count(b'\r'))
    if tag=='BOARD':
        ck('%s 行数 <= 300'%tag,data.count(b'\n')<=300,data.count(b'\n'))
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o644)
    with os.fdopen(fd,'wb') as f: f.write(data)
    back=open(path,'rb').read()
    ck('%s 回读字节一致'%tag,len(back)==len(data) and back==data,(bl,len(back)))
    ck('%s 回读含新标记'%tag,all(m in back.decode() for m in marks))
print('\nFAILS=%d'%len(fails))
