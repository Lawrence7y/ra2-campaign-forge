# -*- coding: utf-8 -*-
"""R228 p2：R14_COMMON 追加 §2.236。独占备份 -> 断言旧 sha/CR -> 一次性写入 -> 回读。"""
import os, hashlib
ROOT='/home/t628/projects/ra2-campaign-forge'; BASE=ROOT+'/R17_LEAD_BASELINE'
RC=ROOT+'/lead/next_re_20261117_r14/R14_COMMON.md'
fails=[]
def ck(n,c,d=''):
    if not c: fails.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))
def bak(path,tag):
    b=open(path,'rb').read()
    base='%s/%s.before_r228_%s'%(BASE,os.path.basename(path),tag)
    for i in range(10):
        dst=base+(('_%d'%i) if i else '')+'_20261129.bak'
        if os.path.exists(dst):
            if open(dst,'rb').read()==b: return b,dst
            continue
        fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
        with os.fdopen(fd,'wb') as f: f.write(b)
        return b,dst
    raise SystemExit('bak exhausted')

APP = """
## 2.236 · R228（2026-11-29）· 0x7ed480/0x7ed9bc 两张 vftable 定性为 VectorClass&lt;CellClass*&gt; 与 DynamicVectorClass&lt;CellClass*&gt;（7 槽逐一语义 + 对象布局 +0/+4/+8/+0xc/+0xd/+0x10）+ 0x6f06e0 实为 TeamTypeClass 构造器（R227「到达 0」订正）+ TeamTypeClass +0xf2..+0xf7 六个 INI 键名落定 + 0x7f6bf4 表跨度订正

**一 · 两张 vftable 的 RTTI 归属（R227 待办④关闭）.** `0x7ed480` 前一个 dword = `0x8055e0`，`0x7ed9bc` 前一个 dword = `0x805b10`，两者都是合式 MSVC COL 记录（`+0` sig ∈ {0,1,2}、`+4` mdisp = **0**、`+8` cdOffset = **0**、`+12` pTD 落 `.data`、`+16` pCHD 落 `.rdata`），TD 内联名（`pTD+8`）实测分别为 **`.?AV?$VectorClass@PAVCellClass@@@@`** 与 **`.?AV?$DynamicVectorClass@PAVCellClass@@@@`**。反控：`0x7ed478` / `0x7ed9b4` 都不是 COL（它们是**上一张**表的末槽 `.text` 指针 `0x567230` / `0x5ac570`），故「vftable 起点 −4 = COL」的判据必须取紧邻的那个 dword，不能跨过 4 字节。

**二 · 两表各 7 槽，同址槽 = [1,6]**（新取得）. 连续 `.text` 指针区实测 `[0x7ed480,0x7ed49c)` = 7 项（`0x589060`/`0x589ca0`/`0x589ce0`/`0x589d90`/`0x589dc0`/`0x589e00`/`0x588ef0`），表尾 `0x7ed49c = 0x805598`（`.rdata`）；`[0x7ed9bc,0x7ed9d8)` = 7 项（`0x5ad570`/`0x589ca0`/`0x5ad010`/`0x5ac5a0`/`0x5ad0c0`/`0x5ac5d0`/`0x588ef0`），表尾 `0x7ed9d8 = 0x00192000`（**不属于任何段**，说明该表在 `.rdata` 里是最后一张）。**同址槽恰 [1,6]**（`0x589ca0` 数组相等、`0x588ef0` 下标取元素），**异址槽恰 [0,2,3,4,5]** ⇒ 派生类只覆盖 5 个槽。

**三 · 7 槽逐一语义（按体内判据，14 个函数体全反汇编）.** 基表：slot0 `0x589060` = **scalar deleting dtor**（`test al,1` 分支 + 两次 `call 0x7c8b3d`（释放器）+ `ret 4`，体内 `mov [esi],0x7ed480` 回写本表）；slot1 `0x589ca0` = **数组逐元素相等**（`cmp esi,[edi+8]` 长度比对 + `inc edx`/`add eax,4`/`jl` 循环）；slot2 `0x589ce0` = **容量设置**（`lea eax,[ebp*4]` + `call 0x7c8e17`（分配器）+ 长度截断 `jge`）；slot3 `0x589d90` = **Clear**（3 条写入：`[esi+4]=0`、`[esi+8]=0`、`[esi+0xd]=0`，条件释放）；slot4 `0x589dc0` = **IndexOf**（循环上界读 `[ecx+8]`，命中返回下标、未命中 `or eax,-1`）；slot5 `0x589e00` = **GetSize**（`(栈参 − [ecx+4]) >> 2`，即指针差除以元素宽 4）；slot6 `0x588ef0` = **operator[]**（`mov eax,[ecx+4]` / `mov ecx,[esp+4]` / `mov eax,[eax+ecx*4]` / `ret 4`）。
派生表：slot0 `0x5ad570` 与基表 slot0 **逐指令同构**（24 条，仅 jcc 相对目标不同），同样 `mov [esi],0x7ed480` ⇒ **析构时把 vfptr 还原成基类表**（基类子对象析构语义）；slot2 `0x5ad010`（90 条）在基表版本上增补 **`mov [esi+0x10]` 家族**（`[esi+8]` 与新容量比较后 `mov [esi+0x10],eax` 收缩）；slot3 `0x5ac5a0`（19 条）比基表 slot3 多 **1 条 `mov dword [esi+0x10], ebx`**（清零新字段）；slot4 `0x5ad0c0`（17 条）循环上界改读 **`[ecx+0x10]`**，体内**完全不含** `[ecx+8]`；slot5 `0x5ac5d0` 与基表 slot5 **逐指令同构**（10 条 / 27 B，除 jcc 目标外 mnemonic 与 op_str 全等）。

**四 · 对象布局（字节级，新取得）.** 由第三段 14 个函数体的偏移集合收敛：**`+0x00` vfptr**、**`+0x04` 数组基址**、**`+0x08` 元素个数**、**`+0x0c` byte（slot4/slot5 的「已初始化」守卫：为 0 时 GetSize 返回 0、IndexOf 返回 0）**、**`+0x0d` byte（「数组由本对象 new 出来的」所有权标志：置 1 时 Clear 才释放）**；`DynamicVectorClass` 额外 **`+0x10` = capacity（容量）**—— 唯一证据链是「派生 slot3 写 0 / 派生 slot4 用它当循环上界 / 派生 slot2 在元素数变小时 `mov [esi+0x10],eax` 收缩」，三处同字段互证，且基表 7 槽体内 `+0x10` 出现 **0** 次。构造器 `0x7632d0` 实测初始化序列 `[esi+4]=arg2` → `[esi+8]=arg1` → `[esi+0xc]=1` → `[esi+0xd]=0` → `[esi]=0x7ed480` → （可选分配）→ `[esi]=0x7ed9bc` → `[esi+0x14]=0xa` → `[esi+0x10]=0`，`ret 8`（两实参 thiscall），**先写基表后写派生表**正是基类→派生类构造顺序的字节证据。

**五 · 构造与安装面 19 处（新取得）.** 全文件 dword `0x7ed480` 出现 **14 次**、`0x7ed9bc` **5 次**，**全部在 `.text`**，且**19/19 全部落在某条 `mov` 的 imm32 位置**（逐点重建指令起点验证，无一例外）。安装目标偏移实测五种：`[reg]`（`0x565ac5`/`0x589068`/`0x5ad578`/`0x5ad83a`/`0x75edb6`/`0x763286`/`0x7632ed`/`0x763313`）、`[esi+0x138]`（`0x565123`/`0x565211`/`0x5653a7`）、`[esi+0x1f0]`（`0x75e9fe`/`0x75ea25`/`0x75ec74`/`0x75ec90`）、`[esp+0xc]`（`0x59b916`/`0x5fded3`）、`[esp+0x2c]`（`0x59b759`/`0x5fde28`）⇒ **这两种栈槽是临时对象（C++ 值语义局部变量）的 vfptr 安装**，不是堆对象。

**六 · 工厂内联构造（`0x75e9c0..0x75ea5f` 与镜像 `0x75ec40..0x75ecd0`）.** 同一对象 `esi` 上连续：`0x75e9e7 [esi+0x1f8]=5` → `0x75e9f1 byte[esi+0x1fc]=1` → `0x75e9f8 byte[esi+0x1fd]=0` → `0x75e9fe [esi+0x1f0]=0x7ed480`（**基表先**）→ `0x75ea08 call 0x7c8e17`（分配 5 项）→ `0x75ea18 [esi+0x1f4]=eax` 数组指针 → `0x75ea1e byte[esi+0x1fd]=1`（所有权）→ `0x75ea25 [esi+0x1f0]=0x7ed9bc`（**派生表后**）⇒ 这段是 `DynamicVectorClass<CellClass*>` 成员 `obj+0x1f0` 的**就地构造**，其 `+0x10` capacity 字段落在 **`obj+0x200`**（`0x75ea39 [esi+0x200]=ebx`），与 R226/R227 记的「this 来自容器 `obj+0x200`」是**同一偏移的两重角色**（不同类，不可互代）。

**七 · `0x6f06e0` 实为 TeamTypeClass 构造器（R227 待办⑤关闭 + 「到达 0」订正）.** 该函数体内 `0x6f07fd [esi]=0x7f47d0`、`0x6f0803 [esi+4]=0x7f47b4`、`0x6f080a [esi+8]=0x7f47ac`、`0x6f0811 [esi+0xc]=0x7f47a4`，其中 `0x7f47d0` 前驱 COL 实测名 = **`.?AVTeamTypeClass@@`**（主视图 27 槽，`[0x7f47d0,0x7f483c)`）⇒ **`0x6f06e0` = TeamTypeClass 构造器**，不是「默认头初始化器」。入口边界：`0x6f06d8 ret` + `0x6f06d9..0x6f06df` **7×90** 填充。**到达面订正（R227 QZE8 末句「对齐 call/jmp 到达 0 处」是错的）**：对齐 `call` 站点 **恰 3 个 = `0x6c2551`/`0x6f198a`/`0x6f1a70`**，`jmp` **0** 个；用不经 capstone 的 `e8/e9 + rel32` 暴力字节扫独立复算，同样 **3 个且地址完全一致**。R227 记的「dword 出现 0 次」**仍然成立**（`.text` 内 rel32 不存绝对地址，故 0 次与 3 个调用点不矛盾）。

**八 · TeamTypeClass `+0xf2..+0xf7` 六个 INI 键名落定（新取得）.** INI 读函数 `0x6f108a`（到 `0x6f1542`）实测 **27 次** `call 0x5276d0`（读 int）/`call 0x5295f0`（读 bool），每次调用前 `push` 的键名字面量 + 调用后首条 `mov [esi+N]` 的目标可一一配对（call-centric 配对，脚本 m19）。`+0xf0..+0xf7` 区间实测：**`+0xf2 = AvoidThreats`**（`0x6f1386` 调用 / `0x6f138b` 写入，键串 `0x843008`）、**`+0xf3 = IonImmune`**（`0x6f13a0` / `0x6f13ab`，`0x842ffc`）、**`+0xf4 = TransportsReturnOnUnload`**（`0x6f13ee` / `0x6f13f9`，`0x842fc8`）、**`+0xf5 = AreTeamMembersRecruitable`**（`0x6f1408` / `0x6f141a`，`0x842fac`）、**`+0xf6 = IsBaseDefense`**（`0x6f13ba` / `0x6f13ce`，`0x81a7ec`）、**`+0xf7 = OnlyTargetHouseEnemy`**（`0x6f13d4` / `0x6f13d9`，`0x842fe4`）；`+0xf0`/`+0xf1` 在该函数体内**站点 0**（不由 INI 赋值，与构造器 `0x6f07cd/0x6f07d3` 写 `al`/`bl` 自洽）。**推论（属语义推断、非字节级命名证据）**：R227 的「`0x6f06e0` 默认头初始化器」与「`+0xf2/+0xf3` 是 VQA BlockW/BlockH」在 **TeamTypeClass 这一族上完全不成立** —— `+0xf2/+0xf3` 在 TeamTypeClass 里是两个 bool 开关（AvoidThreats / IonImmune），在 VQA 容器里才是宏块尺寸；**同一偏移在不同类上语义不同，禁跨类互代**，R227 已声明的「三个写站分属三类」由此获得类名级证据：`0x6f06e0`（TeamTypeClass ctor）与 `0x6f108a`（TeamTypeClass INI 读）同族，`0x408080` 侧对象带 `+0xa4`、体内无 vftable 写，**类归属仍未取得**。

**九 · `0x7f6bf4` 表跨度订正.** R227 记「连续区 `[0x7f6bf4,0x7f6dd8)` 共 122 项」**自相矛盾**：半开区间 `[0x7f6bf4,0x7f6dd8)` 只有 **121** 项。实测真实区 = **`[0x7f6bf4, 0x7f6ddc)` 122 项**，因为 `0x7f6dd8 = 0x426520`（`.text`）仍是第 122 项，`0x7f6ddc = 0` 才是终点。该表前驱 COL = `0x80d418`（名 `.?AVWaveClass@@`，pCHD `0x80d408`），表内 **不含** `0x7c2590`（R226 工厂不属 WaveClass 视图）。同一口径下 `0x7f47d0` 区 = `[0x7f47d0,0x7f483c)` **27 项**。

**十 · `+0xf2`/`+0xf3` 站点口径澄清（非订正）.** 三套口径实测：①仅 `[esi+disp32]` 形态 = **`+0xf2` 8 处（写 2）/ `+0xf3` 9 处（写 3）**；②全基址（含 `[eax+]`/`[ecx+]`/`[esp+]`）= **11 / 10**；③剔除栈基址后 = **10 / 10**，与 R227 记的「10/10」**一致**。故 R227 的 10/10 是「对象基址、不含 `esp`」口径，**不是错**，但必须注明排除 `[esp+0xf2]`（`0x5de397`，`mov word [esp+0xf2],0`，栈缓冲）与 `[eax+0xf2]`（`0x4dc76d`，`[eax]` 来自 `[ecx+0x5d4]`→`[eax+0x24]` 的两级解引用，**类归属未取得**）。三个 `[esi+0xf3]` 写站按新证据归类：`0x6f07df`（TeamTypeClass ctor 置 0）、`0x6f13ab`（TeamTypeClass INI 读 IonImmune）、`0x408095`（`0x408080` 体内置 0，调用 `0x7c91d0` 与 `lea eax,[esi+0xa4]` 相关，类未取得）。

**十一 · 判据与跨家族.** `_r228/` 取证脚本 m1..m23；两套带断言：`m9_suite` **37 断言 / 0 FAIL**、`m22_suite2` **26 断言 / 0 FAIL**，另 `m15_audit_recompute` **16 断言 / 0 FAIL**（§2.12 规则 D 复算）。
exec `#603`（hy4，16 回合 / 4.92′，无 OVERTIME）：T1/T3/T4/T5 与主会话一致（同址槽 [1,6]、19/19 命中全是 `mov` imm32、两表末项与端点、dword `0x6f06e0` 0 次）；其 **T2 槽语义** 把 `0x589dc0`/`0x589e00`/`0x5ac5d0` 判 UNKNOWN（只看到 `[ecx+0xc]` 守卫未跟进 `jne` 后的主体）、把 `0x5ad0c0` 判「线性查找求下标」而未注意它读的是 `+0x10` 而非 `+8` —— 主会话 m5 用「ret 后接 90 填充」定函数尾后补齐，判为 GetSize / IndexOf(+0x10)；其 **T5 报「对齐 call/jmp 0 站点」**与主会话实测 **3/0** 冲突，经 m8 逐站点字节与 `e8/e9+rel32` 暴力扫双口径确认为 **3**，故不采信其 0。其自报两处自身脚本 bug（Counter 混用、op_str 多写 `mov` 前缀）已如实记录、0 进结论。
审计 `#604`（deepseek，12 回合 / 3.65′，无 OVERTIME）**A7 / B3 / C8（含 1 PARTIAL）/ D9 / E8，PASS 34 / PARTIAL 1 / FAIL 0**。其唯一 PARTIAL 是对卡面 C1 的**正确否证**：`0x589060`/`0x5ad570` 体内 **`ret 4` 恰 1 条**（`0x5890a6`/`0x5ad5b6`），卡面写的「两条出口 ret 4」把 `7×90` 之后**下一个** deleting-dtor 的 `ret 4` 计入了 —— 经 m15 **A1~A4 复算成立（16/0）**，已在本段第三段按「单条 `ret 4` + 两条出口路径」订正表述。其四条附加观察全部采纳：vftable 起点 −4 才是 COL 而 −8 是上一表末槽（已进第一段反控）、`0x565ac5`/`0x59b916` 等 19 点逐点重建指令起点 bad=0（已进第五段）、`0x75e9fe` 与 `0x75ea25` 距离 **0x27**（已进第六段）、其扫描器报 bad=0 而主会话 skipdata 残留 **65** 条属**扫描器口径差**（主会话 1 392 592 条 + 65 条 `.byte`，覆盖 4 060 045/4 060 045 B = 100.00%，两者不矛盾）。
自错 3 条 **0 进结论**：E1 `m4_slots` 在**首个 `ret`** 处截断函数体，致 `0x589dc0`/`0x589e00`/`0x5ad0c0` 只看到守卫段（改判据为「ret 后接 `90` 填充 或 命中已知 call 目标」后 m5 补齐）；E2 `m23` 的字节级反控只匹配「`disp32` 是指令末字段」的形态，漏掉 `mov byte [esi+0xf3], imm8`（`c6 86 f3 00 00 00 00`，imm8 在 disp32 之后），且把 `0f 8e f2 00 00 00`（`jle rel32`）误计为 `[esi+0xf2]`，故字节口径 **12/9** 不可用，第十段一律改用 op_str 口径；E3 `m10` 的 `IDX` 用「索引表元组」而非地址建字典，致 `0x408080`/`0x410800` 全部 KeyError（改 `ADDR=[i[0] for i in INS]` 后恢复）。

**未取得**：①`0x408080` 与 `0x4dc76d` 两个写/读站点的类归属（vftable 未定位）；②`+0x0c` 守卫字节的置位者（14 个槽体内只见读，构造器只在 `0x7632e3` 置 1）；③`0x7ed9bc` 作为容器第二接口表时（`obj+0x1f0`）7 槽的对外语义是否与作 vftable 时同义；④`0x7f47d0` TeamTypeClass 主视图 27 槽的具名含义；⑤`0x565123`/`0x5653a7` 三处 `[esi+0x138]` 安装点的宿主类。
`gamemd.exe` sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`。
"""

b,dst=bak(RC,'S2236')
ck('R1 备份独占创建',os.path.exists(dst),dst)
ck('R2 旧 CR==1081',b.count(b'\r')==1081,b.count(b'\r'))
ck('R3 旧字节==2014456',len(b)==2014456,len(b))
ck('R4 旧 sha==df00a45d',hashlib.sha256(b).hexdigest().startswith('df00a45d'),hashlib.sha256(b).hexdigest()[:16])
ck('R5 追加段无 CR','\r' not in APP)
ck('R6 追加段以空行开头',APP.startswith('\n'))
ck('R7 追加段含 §2.236 标题','## 2.236 · R228' in APP)
s=b.decode('utf-8')
ck('R8 旧文件末节 = 2.235','2.235 · R227' in s and '2.236' not in s)
if fails: print('[ABORT]',fails); raise SystemExit(1)
new=(s+APP).encode('utf-8')
open(RC,'wb').write(new)
back=open(RC,'rb').read()
ck('R9 回读 CR==1081',back.count(b'\r')==1081,back.count(b'\r'))
ck('R10 回读字节增长',len(back)>len(b),(len(b),len(back)))
ck('R11 回读含 2.236',b'## 2.236' in back)
ck('R12 回读 sha 一致',hashlib.sha256(back).hexdigest()==hashlib.sha256(new).hexdigest())
print('[WROTE] R14_COMMON %d -> %d B sha=%s'%(len(b),len(new),hashlib.sha256(new).hexdigest()[:16]))
print('[SUMMARY] fails=%s'%(fails if fails else 'NONE'))
