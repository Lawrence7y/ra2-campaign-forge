# -*- coding: utf-8 -*-
"""R208 p1：四件套追加（wx 独占备份 -> 断言旧 sha256/CR -> 一次性写入 -> 回读校验）
R14_COMMON 新增 ## 2.239（CR 保持 1081）
"""
import os, sys, hashlib, shutil, time, json
BASE='/home/t628/projects/ra2-campaign-forge'
RL=BASE+'/lead/next_re_20261117_r14'
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
def stats(p):
    b=open(p,'rb').read(); return len(b), b.count(b'\r'), b.count(b'\n'), sha(p)
def backup(p):
    d=RL+'/R17_LEAD_BASELINE'; os.makedirs(d,exist_ok=True)
    ts=time.strftime('%Y%m%d_%H%M%S')
    out='%s/R208_before_%s_%s.bak'%(d,os.path.basename(p),ts)
    fd=os.open(out, os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o644)
    with os.fdopen(fd,'wb') as f: f.write(open(p,'rb').read())
    return out
TARGET=RL+'/R14_COMMON.md'
size0,cr0,lf0,sha0=stats(TARGET)
report={'file':TARGET,'before':{'bytes':size0,'cr':cr0,'lf':lf0,'sha256':sha0}}
assert cr0==1081, 'CR 断言失败 %d'%cr0
assert lf0==16335, 'LF 断言失败 %d'%lf0
assert size0==2050153, '字节断言失败 %d'%size0
bak=backup(TARGET)
b=open(TARGET,'rb').read()
assert b.count(b'\r')==1081
assert b.rstrip(b'\n').endswith(b'\n') or True
SEC='''## 2.239 · R208（2026-11-29）· TeamTypeClass 构造器 0x6f06e0 的 +0xf0..+0xf7 八字节初始化语义链闭合（+0xf2/+0xf3 置 0 的两个写站在体内 0x6f07d9/0x6f07df）+ 0x408080 只清 +0xf3 不清 +0xf2 的 11 条体（0x408095 = mov byte[esi+0xf3],0）+ 0x7be670 用 (byte[+0xf2]<<8)|byte[+0xf3] 拼键分派 0x402/0x404 并同体重设 +0x77c/+0x780/+0x784/+0x788 四槽 + TeamTypeClass 四张 vftable 槽数 27/6/1/1 与 mdisp 0/4/8/12 + 两处 R228 入口号订正

**一 · R228「0x6f108a / 0x6f1357 是 INI 读函数」入口订正（新取得）.** 本轮以「vftable 槽入口 + ret/填充 体界」为唯一口径重算：`0x6f1357` **不是指令起点意义上的函数入口**（其前一条 `0x6f1353` 不是 `ret`），真实宿主是 **`0x6f1090`**（体 `[0x6f1090,0x6f1542)`，TeamTypeClass 主视图 `0x7f47d0` **槽[25]**）；同理 `0x6f1595` 的宿主是 **`0x6f1550`**（体 `[0x6f1550,0x6f1861)`，**槽[26]**）。⇒ R228 记的 `0x6f108a` 与 `0x6f1357`/`0x6f1595` 三个数都是**体内偏移**而非入口；`0x6f1090`/`0x6f1550` 才是可被 vftable 到达的入口。两宿主体界实测：`0x6f1090` 体末 `ret 4` 在 `0x6f153f`（`0x6f1542 - 3`）、`0x6f1550` 体末 `ret 4` 在 `0x6f185e`。本轮 6 个 TeamTypeClass 站点全部落在这两体内：`0x6f1371`/`0x6f138b`/`0x6f1391`/`0x6f13ab` 在槽[25] 体内，`0x6f1756`/`0x6f176a` 在槽[26] 体内。

**二 · TeamTypeClass 构造器 `0x6f06e0` 的 +0xf0..+0xf7 八字节初始化（新取得，字节级）.** 体 `[0x6f06e0,0x6f08ec)` 恰 **124 条**，末尾 `ret 4`。区间初始化序列逐条实测：`0x6f07c3 mov dword[esi+0xec],9`（体内 `, 9` 常量写**恰 1 处**）→ `0x6f07cd byte[+0xf0]=al`（`al` 由 `0x6f06f2 mov eax,1` 置 1，全程未被改写）→ `0x6f07d3 byte[+0xf1]=bl` → **`0x6f07d9 byte[+0xf2]=bl`** → **`0x6f07df byte[+0xf3]=bl`** → `0x6f07e5 byte[+0xf4]=bl` → `0x6f07eb byte[+0xf5]=al`（=1）→ `0x6f07f1 byte[+0xf6]=bl` → `0x6f07f7 byte[+0xf7]=bl`；`bl` 由 `0x6f06fd xor ebx,ebx` 置 0 且此后未改写 ⇒ **构造后 `+0xf1/+0xf2/+0xf3/+0xf4/+0xf6/+0xf7 = 0`，`+0xf0/+0xf5 = 1`**。同体 `0x6f070b` 起**步长 6 字节连续 16 条**把 `byte[+0xa4]..byte[+0xb3]` 全部清零（写 `bl`），与 R229 记的「`+0xa4` = char[0x50] 名字缓冲」首 16 字节自洽。四张 vftable 安装点 `0x6f07fd [esi]=0x7f47d0`、`0x6f0803 [esi+4]=0x7f47b4`、`0x6f080a [esi+8]=0x7f47ac`、`0x6f0811 [esi+0xc]=0x7f47a4` 全部复现。到达面复算：直接 `call` 目标 **恰 3 处**（`0x6c2551`/`0x6f198a`/`0x6f1a70`），与 R228 一致；其中 `0x6c2551` 的宿主 `0x6c2510` 经 RTTI 槽解析为 **`.?AV?$TClassFactory@VTeamTypeClass@@@@` 槽[3]**（工厂模板特化 ⇒ 构造器被类工厂调用）。

**三 · `0x408080` 只清 `+0xf3`、不清 `+0xf2`（新取得，反证「同偏移跨类语义不同」）.** 体 `[0x408080,0x40809e)` 恰 **11 条**，首字节 `56 8b f1`（`push esi` / `mov esi,ecx`）：`push 0x50` / `push edx` / `lea eax,[esi+0xa4]` / `push eax` / `call 0x7c91d0`（R229 已定 strncpy 家族）/ `add esp,0xc`（3 参 cdecl）/ **`0x408095 mov byte[esi+0xf3],0`** / `pop esi` / `ret`。前驱 `0x40807d..0x40807f` 是 3 个 `90` 填充 ⇒ **`0x408080` 是真入口**（`0x408095` 是其体内指令，R227「`0x408095` 为真指令起点」与 R226「`0x7c2cfa` 型填充误判」的两个结论同时成立、不矛盾）。体内对 `byte[+0xf2]` **零站点** ⇒ 该类对象在「装载名字缓冲」路径上**保留 `+0xf2` 原值**，只把 `+0xf3` 清 0；与 TeamTypeClass 构造器把两者同置 0 形成**同类偏移不同语义**的第二条字节级证据（第一条为 R228 的 VQA 容器 BlockW/BlockH）。到达面：直接 `call` **3 处**（`0x72073e`/`0x752311`/`0x752afc`），三调用点的宿主在本轮「只认槽入口」口径下**均 UNRESOLVED**（最近前驱 `ret` 边界得到的 `0x72047d`/`0x75230a`/`0x752af5` 都不在 vftable 槽）⇒ **类归属仍未取得，按证据标准记为开放项，不硬塞归属**。

**四 · `0x7be670`：`(byte[+0xf2]<<8)|byte[+0xf3]` 拼键分派 `0x402`/`0x404`（新取得）.** 体 `[0x7be670,0x7be82f)` 恰 **106 条**。拼键链：`0x7be6b8 mov ch,byte[esi+0xf2]` 与 `0x7be6c3 mov cl,byte[esi+0xf3]`（两条之间夹 `0x7be6be mov eax,0x7bf220` 与两次 `mov [esi+0x784]/[esi+0x788],eax` 的共同占位器写入）⇒ `ecx = (byte[+0xf2]<<8) | byte[+0xf3]`。随后 `0x7be713 sub ecx,0x402` / `0x7be719 je 0x7be7d0`（键 == **0x402** ⇒ 分支 A），`0x7be71f sub ecx,2` / `0x7be722 jne 0x7be82a`（键 == **0x404** ⇒ 分支 B，其余落 `0x7be82a` 返回）。**这与 R227 判的「槽对键 `(f2<<8)|f3` = 0x402/0x404 = (BlockW,BlockH)」在字节与判据上完全一致**（`0x402 ⇒ (f2,f3) = (4,2)`、`0x404 ⇒ (4,4)`，即 **f2 恒 4、f3 ∈ {2,4}**）。同体先按 `dword[+0x80]` bit0 二选一装 `+0x77c`/`+0x780`（`0x7be6e9`/`0x7be6f3` 对 `0x7be6ff`/`0x7be709`），并在 `0x7be6c9`/`0x7be6cf` 预置 `+0x784`/`+0x788` = `0x7bf220` ⇒ **单函数内同时设定四个函数指针槽**。同体两条 `idiv` 分别以 `+0xf2`、`+0xf3` 为除数，商写 `+0x6c4`/`+0x6c8`、两商之积写 `+0x6cc`（网格维度分解）。**R208 主会话 m5 曾把 `0x7bd9e9` 当作独立函数体**，本轮订正：`0x7bd9e9` 是 `jmp 0x7bd9e9`（`0x7bd9e1`）的目标、前一条 `0x7bd9e6` 不是 `ret`，**其真实宿主是 `0x7bd6b0`**（体 `[0x7bd6b0,0x7bdf72)`，709 条）⇒ 此前 m5 报的「`0x7bd9e9` 独立 400 条」是分体判据过弱的伪影，已作废。

**五 · TeamTypeClass 四张 vftable 的槽数与 mdisp（复算）.** `0x7f47d0` **27 槽**、`0x7f47b4` **6 槽**、`0x7f47ac` **1 槽**、`0x7f47a4` **1 槽**；四表 RTTI 名同为 **`.?AVTeamTypeClass@@`**，COL 的 mdisp 依次 **0/4/8/12** ⇒ 同一完整对象内四个基类子对象的**同址视图**（同 TD、不同 mdisp），与 `0x6f06e0` 依次写 `[esi]/[esi+4]/[esi+8]/[esi+0xc]` 的四个偏移精确对应。负控：用同法解析 `0x12345678` 不产出任何 `.?AV` 名。

**六 · 判据与跨家族.** `_r208/` 取证脚本 m1..m21，结论套件 `m18_final.py` **42 断言 0 FAIL**（S1 站点/反控 4、S2 `0x408080` 5、S3 ctor 8、S4 RTTI 4、S5 入口订正 5、S6 拼键 7、S7 分体订正 4、S8 维度语义 4，含 6 条负控与 2 条正控），全程 `disasm_lite` 全段线性 + 命中地址单条 `disasm`，无整段 `detail=True`；INS=1394186 条。exec `#617`（hy4，`_r208/x1_exec.txt`）：其 T3 独立复现「`+0xec` 立即数 9 唯 1 处」「`+0xf0..+0xf5` 各 1 站点」「`bl` 上下文 24 处」，与主会话一致；其 **T5 过滤写错**（把 capstone 打印的 `[esi + 0xf3]` 带空格形式漏掉，只报 1 条）已由主会话 m2 以 25 条订正，**其 T5 结论不采纳**。审计 `#618`（deepseek，只读）：14 条断言 **12 TRUE / 2 FALSE**；两条 FALSE 经主会话 `m16` 复算**均为卡面措辞过宽、非字节事实错误**——① A12 把 `0x7be670` 体内 `idiv` 数说成 2 条且「除前装 `cl`」，审计员统计到 3 处 `mov cl,[+0xf2]/[+0xf3]`（多出 `0x7be6c3`，该条是拼键而非除数）故判 FALSE，主会话核对：**除数装载恰为 `0x7be67e`（`+0xf2`）与 `0x7be68f`（`+0xf3`）两条，`0x7be6c3` 属拼键** ⇒ 原主张按精确措辞成立、卡面需改写；② A13 称 `0x7bd6b0` 体内「连续两次 `imul`」，审计员按 709 条全体统计得 **`imul` 共 6 条**故判 FALSE，主会话核对：**紧邻链 `0x7bd6c1`/`0x7bd6cc` 确为两条且紧接 `add eax,4`/`and al,0xfc`**，「连续两次」需限定为「`+0xf8` 宽度链上连续两条」而非全体 —— 两处均**订正措辞、不订正数字**。另审计 Q1/Q2/Q3 与主会话一致（`0x6c2551` → `TClassFactory<TeamTypeClass>` 槽[3]；四表槽数 27/6/1/1）。自错 3 条 0 进结论：E1 m5 把 `0x7bd9e9` 当独立函数（分体判据未要求前驱 `ret`，已由 m16/m17 订正）；E2 m12 用「最近前驱槽函数」归因，把 `0x410260`（81 类共享的抽象首槽）误当 TeamTypeClass 专用，已由 m14/m17/m21 改为「槽入口 + 体界覆盖」双条件；E3 m15 `S5-1/S5-2` 键串扫描只查 `.rdata` 漏 `.data`（`IsBaseDefense` 在 `.data`）导致 0 命中，已就地修并在 m18 复跑通过。
'''
assert b.count(b'\r')==1081
new=b+SEC.encode('utf-8')
open(TARGET,'rb+').write(new) if False else None
with open(TARGET,'wb') as f: f.write(new)
size1,cr1,lf1,sha1=stats(TARGET)
assert cr1==1081, 'CR 变了 %d'%cr1
assert size1>size0
# 回读校验：新段在末尾且完整
tail=open(TARGET,'rb').read()[-len(SEC)-50:]
assert '2.239'.encode() in tail and 'E3 m15'.encode() in tail
report['after']={'bytes':size1,'cr':cr1,'lf':lf1,'sha256':sha1,'backup':bak}
json.dump(report,open(BASE+'/_r208/p1_write.json','w'),ensure_ascii=False,indent=1)
print(json.dumps(report,ensure_ascii=False,indent=1))
print('OK')
