# -*- coding: utf-8 -*-
"""R228 p5：FACT_INDEX V608 -> V609，只在 F29.limitations 追加 R228 实测段（先写新目录）。"""
import hashlib, os
ROOT='/home/t628/projects/ra2-campaign-forge'; TIER=ROOT+'/lead/next_re_20261117_r14'
OLD=TIER+'/R17_R131_FACTINDEX_V608/FACT_INDEX.tsv'
NEWD=TIER+'/R17_R131_FACTINDEX_V609'; NEW=NEWD+'/FACT_INDEX.tsv'
fails=[]
def ck(n,c,d=''):
    if not c: fails.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))
raw=open(OLD,'rb').read(); h=hashlib.sha256(raw).hexdigest()
ck('W1 旧 V608 332984 B / sha 0e1fc944',len(raw)==332984 and h.startswith('0e1fc944'),(len(raw),h[:16]))
ck('W2 旧 CR == 0',raw.count(b'\r')==0)
txt=raw.decode('utf-8'); lines=txt.split('\n')
ck('W3 58 行（57 + 末空）',len(lines)==58 and lines[-1]=='',len(lines))
rows=[l.split('\t') for l in lines[:57]]
ck('W4 每行 5 列',all(len(r)==5 for r in rows),set(len(r) for r in rows))
f29=[r for r in rows if r[0]=='F29'][0]
ck('W5 F29 lim > 100000 B',len(f29[4].encode())>100000,len(f29[4].encode()))
APP=('**【R228 实测·VectorClass/DynamicVectorClass 两表 7 槽全解；0x6f06e0 = TeamTypeClass 构造器（到达 3 处订正）；TeamTypeClass +0xf2..+0xf7 六 INI 键名；0x7f6bf4 表跨度订正；statement 与 grade 均不改】** '
'R228 用 `_r228/` m1..m23 取证脚本、两套断言 `m9_suite` 37/0 + `m22_suite2` 26/0，另 `m15_audit_recompute` 16/0（§2.12 规则 D），在现盘 `ra2bench/gamemd.exe`（sha256 `73201cc0...f3fcf67476`）上重算：'
'① **两表 RTTI 归属（R227 待办④关闭）**：`0x7ed480` 前驱 dword `0x8055e0`、`0x7ed9bc` 前驱 `0x805b10`，两条均合式 COL（`+0` sig ∈ {0,1,2} / `+4` mdisp = **0** / `+8` cdOffset = **0** / `+12` pTD 落 `.data` / `+16` pCHD 落 `.rdata`），TD 内联名（pTD+8）实测 **`.?AV?$VectorClass@PAVCellClass@@@@`** 与 **`.?AV?$DynamicVectorClass@PAVCellClass@@@@`**。反控：`0x7ed478`/`0x7ed9b4` 都**不是** COL —— 它们是上一张表的末槽 `.text` 指针（`0x567230`/`0x5ac570`），故「vftable−4 = COL」必须取紧邻那个 dword。'
'② **两表各 7 槽，同址槽恰 [1,6]**：基表区 `[0x7ed480,0x7ed49c)` 7 项 = `0x589060`/`0x589ca0`/`0x589ce0`/`0x589d90`/`0x589dc0`/`0x589e00`/`0x588ef0`，表尾 `0x7ed49c = 0x805598`（`.rdata`）；派生区 `[0x7ed9bc,0x7ed9d8)` 7 项 = `0x5ad570`/`0x589ca0`/`0x5ad010`/`0x5ac5a0`/`0x5ad0c0`/`0x5ac5d0`/`0x588ef0`，表尾 `0x7ed9d8 = 0x00192000`（**不属任何段**）。同址 **恰 [1,6]**、异址 **恰 [0,2,3,4,5]**。'
'③ **14 个函数体全反汇编后的槽语义**：slot0 = scalar deleting dtor（`test al,1` + 两次 `call 0x7c8b3d` + **单条 `ret 4`**；体内 `mov [esi],0x7ed480` ⇒ 析构时 vfptr 还原基表）；slot1 = 数组逐元素相等（`cmp esi,[edi+8]` + `inc edx`/`add eax,4`/`jl`）；slot2 = 容量设置（`lea eax,[ebp*4]` + `call 0x7c8e17` 分配器 + 长度截断）；slot3 = Clear（写 `[+4]/[+8]/[+0xd]`）；slot4 = IndexOf（**基表上界读 `[ecx+8]`、派生改读 `[ecx+0x10]`**，两体内互不含对方偏移）；slot5 = GetSize（`(栈参−[ecx+4])>>2`，基/派生 **10 条 / 27 B 逐指令同构**，仅 jcc 目标不同）；slot6 = operator[]（`mov eax,[ecx+4]` / `mov eax,[eax+ecx*4]` / `ret 4`）。'
'④ **对象布局（新取得）**：`+0x00` vfptr、`+0x04` 数组基址、`+0x08` 元素个数、`+0x0c` byte 初始化守卫（为 0 时 GetSize 返回 0、IndexOf 返回 0）、`+0x0d` byte 所有权标志（1 才允许 Clear 释放）、**`+0x10` capacity（仅 DynamicVectorClass）**——三处同字段互证（派生 slot3 写 0、派生 slot4 当循环上界、派生 slot2 收缩时 `mov [esi+0x10],eax`），且基表 7 槽体内 `+0x10` 出现 **0** 次。构造器 `0x7632d0`（`ret 8`）实测序列 `[+4]=arg2 → [+8]=arg1 → [+0xc]=1 → [+0xd]=0 → [0]=0x7ed480 →（可选分配）→ [0]=0x7ed9bc → [+0x14]=0xa → [+0x10]=0`，**先基表后派生表** = 基类→派生类构造顺序的字节证据。'
'⑤ **安装面 19 处**：dword `0x7ed480` 全文件 **14 次**、`0x7ed9bc` **5 次**，全在 `.text`，**19/19 全部落在 `mov` 的 imm32**（逐点重建指令起点 bad=0）；目标偏移五种 `[reg]` 8 处 / `[esi+0x138]` 3 处 / `[esi+0x1f0]` 4 处 / `[esp+0xc]` 2 处 / `[esp+0x2c]` 2 处 ⇒ 后两种是**值语义临时对象**的 vfptr 安装。工厂内联：`0x75e9e7 [+0x1f8]=5` → `0x75e9f1 [+0x1fc]=1` → `0x75e9fe [+0x1f0]=0x7ed480` → `0x75ea08 call 0x7c8e17` → `0x75ea18 [+0x1f4]=eax` → `0x75ea1e [+0x1fd]=1` → `0x75ea25 [+0x1f0]=0x7ed9bc`；capacity 落 `obj+0x200`（与 R226「this 来自 `obj+0x200`」是**同偏移两重角色**，不同类禁互代）。'
'⑥ **`0x6f06e0` = TeamTypeClass 构造器（R227 待办⑤关闭 + 到达面订正）**：体内 `0x6f07fd [esi]=0x7f47d0`、`0x6f0803 [+4]=0x7f47b4`、`0x6f080a [+8]=0x7f47ac`、`0x6f0811 [+0xc]=0x7f47a4`；`0x7f47d0` 前驱 COL 名实测 **`.?AVTeamTypeClass@@`**（主视图 **27 槽** `[0x7f47d0,0x7f483c)`）⇒ **不是「默认头初始化器」**。入口边界 `0x6f06d8 ret` + `0x6f06d9..0x6f06df` **7×90**。**R227 记「对齐 call/jmp 到达 0 处」是错的**：对齐 `call` 恰 **3 个 = `0x6c2551`/`0x6f198a`/`0x6f1a70`**、`jmp` **0** 个；不经 capstone 的 `e8/e9 + rel32` 暴力字节扫独立复算同 **3 个且同址**。R227 的「dword 出现 0 次」**仍成立**（`.text` 内 rel32 不存绝对地址），二者不矛盾。'
'⑦ **TeamTypeClass `+0xf2..+0xf7` 六个 INI 键名（新取得）**：`0x6f108a..0x6f1542` 内 **27 次** `call 0x5276d0`（读 int）/`call 0x5295f0`（读 bool）的 call-centric 配对（键名 = 调用前最近键串 push，目标 = 调用后首条 `mov [esi+N]`）实测 **`+0xf2 = AvoidThreats`**（`0x6f1386`→`0x6f138b`，串 `0x843008`）、**`+0xf3 = IonImmune`**（`0x6f13a0`→`0x6f13ab`，`0x842ffc`）、**`+0xf4 = TransportsReturnOnUnload`**（`0x6f13ee`→`0x6f13f9`，`0x842fc8`）、**`+0xf5 = AreTeamMembersRecruitable`**（`0x6f1408`→`0x6f141a`，`0x842fac`）、**`+0xf6 = IsBaseDefense`**（`0x6f13ba`→`0x6f13ce`，`0x81a7ec`）、**`+0xf7 = OnlyTargetHouseEnemy`**（`0x6f13d4`→`0x6f13d9`，`0x842fe4`）；`+0xf0`/`+0xf1` 站点 **0**（与 ctor `0x6f07cd`/`0x6f07d3` 写 `al`/`bl` 自洽）。⇒ **同偏移跨类语义不同，禁互代**：`+0xf2/+0xf3` 在 TeamTypeClass 是两个 bool 开关，在 VQA 容器才是 BlockW/BlockH（R227 已声明的「三个写站分属三类」由此获得类名级证据：`0x6f06e0` 与 `0x6f108a` 同族 TeamTypeClass；`0x408080` 侧对象带 `+0xa4`、体内无 vftable 写，**类归属仍未取得**）。'
'⑧ **`0x7f6bf4` 表跨度订正**：R227 记「`[0x7f6bf4,0x7f6dd8)` 共 122 项」**自相矛盾**（该半开区间只有 **121** 项）。实测真实区 = **`[0x7f6bf4,0x7f6ddc)` 122 项**（`0x7f6dd8 = 0x426520` 仍是第 122 项，`0x7f6ddc = 0` 才是终点）。前驱 COL `0x80d418` = **`.?AVWaveClass@@`**（pCHD `0x80d408`），表内**不含** `0x7c2590`（R226 工厂不属 WaveClass 视图）。同口径 `0x7f47d0` 区 = `[0x7f47d0,0x7f483c)` **27 项**。'
'⑨ **`+0xf2/+0xf3` 站点口径澄清（非订正）**：三套口径实测 ①仅 `[esi+disp32]` = **8（写 2）/ 9（写 3）**；②全基址 = **11 / 10**；③剔除 `[esp+]` = **10 / 10**，与 R227 记的 10/10 一致 ⇒ R227 是「对象基址、不含 esp」口径，**不是错**，但须注明排除 `0x5de397`（`mov word [esp+0xf2],0`，栈缓冲）与 `0x4dc76d`（`[eax+0xf2]`，`[eax]` 经 `[ecx+0x5d4]`→`[eax+0x24]` 两级解引用，**类归属未取得**）。'
'⑩ **跨家族**：exec `#603`（hy4，16 回合 / 4.92 分，无 OVERTIME）T1/T3/T4/T5 与主会话一致；其 T2 把 `0x589dc0`/`0x589e00`/`0x5ac5d0` 判 UNKNOWN（只看到 `+0xc` 守卫、未跟进 `jne` 后主体）、把 `0x5ad0c0` 未辨「读 `+0x10` 而非 `+8`」——主会话 m5 改判据为「ret 后接 90 填充 或 命中已知 call 目标」定尾后补正为 GetSize / IndexOf(+0x10)；其 T5「对齐 call/jmp 0 站点」与实测 **3/0** 冲突，m8 双口径（capstone 对齐 + `e8/e9+rel32` 暴力）确认为 3，不采信其 0。审计 `#604`（deepseek，12 回合 / 3.65 分，无 OVERTIME）**A7 / B3 / C8（含 1 PARTIAL）/ D9 / E8 ⇒ PASS 34 / PARTIAL 1 / FAIL 0**；其唯一 PARTIAL 是对卡面 C1 的**正确否证**（每体 `ret 4` 恰 1 条 `0x5890a6`/`0x5ad5b6`，卡面「两条出口 ret 4」把 7×90 之后下一个 dtor 计入），经 m15 **A1~A4 16/0** 复算成立并在正文按「单条 `ret 4` + 两条出口路径」订正；其四条附加观察全部采纳（−4 才是 COL / 19 点 bad=0 / `0x75e9fe`→`0x75ea25` 距离 0x27 / 其 bad=0 与主会话 skipdata 残留 65 条属扫描器口径差，主会话 1 392 592 条覆盖 4 060 045/4 060 045 B = 100.00%）。'
'⑪ **自错 3 条 0 进结论**：E1 `m4_slots` 在**首个 `ret`** 处截断函数体（`0x589dc0`/`0x589e00`/`0x5ad0c0` 只见守卫段）；E2 `m23` 字节级反控漏 `mov byte [esi+0xf3], imm8`（imm8 在 disp32 之后）且把 `0f 8e f2 00 00 00`（`jle rel32`）误计为 `[esi+0xf2]` ⇒ 12/9 不可用，本次一律改用 op_str 口径；E3 `m10` 的 IDX 用元组而非地址建字典致 `0x408080`/`0x410800` 全 KeyError。'
'⑫ **未取得**：`0x408080`（写 `[esi+0xf3]=0`、调 `0x7c91d0`、对象带 `+0xa4`）与 `0x4dc76d` 两站点的类归属；`+0x0c` 守卫字节的置位者（14 槽只见读，ctor 仅在 `0x7632e3` 置 1）；`0x7ed9bc` 作容器第二接口表（`obj+0x1f0`）时 7 槽对外语义是否与作 vftable 同义；`0x7f47d0` TeamTypeClass 主视图 27 槽的具名含义；`[esi+0x138]` 三处安装点（`0x565123`/`0x565211`/`0x5653a7`）的宿主类。**')
f29[4]=f29[4]+APP
out='\n'.join('\t'.join(r) for r in rows)+'\n'
nb=out.encode('utf-8')
ck('W6 新 CR == 0','\r' not in out)
ck('W7 新字节增长',len(nb)>len(raw),(len(raw),len(nb)))
ck('W8 行数仍 57',len(out.split('\n'))==58,len(out.split('\n')))
ck('W9 其余 56 行逐字节不变',
   all(rows[i][j]==l.split('\t')[j] for i,l in enumerate([x for x in lines[:57]]) for j in (0,1,2,3) if rows[i][0]!='F29' or j!=4))
if fails: print('[ABORT]',fails); raise SystemExit(1)
os.makedirs(NEWD,exist_ok=True)
open(NEW,'wb').write(nb)
back=open(NEW,'rb').read()
ck('W10 回读 sha 一致',hashlib.sha256(back).hexdigest()==hashlib.sha256(nb).hexdigest())
ck('W11 旧 V608 未被改',len(open(OLD,'rb').read())==332984)
print('[WROTE] V609 %d -> %d B sha=%s'%(len(raw),len(nb),hashlib.sha256(nb).hexdigest()[:16]))
print('[SUMMARY] fails=%s'%(fails if fails else 'NONE'))
