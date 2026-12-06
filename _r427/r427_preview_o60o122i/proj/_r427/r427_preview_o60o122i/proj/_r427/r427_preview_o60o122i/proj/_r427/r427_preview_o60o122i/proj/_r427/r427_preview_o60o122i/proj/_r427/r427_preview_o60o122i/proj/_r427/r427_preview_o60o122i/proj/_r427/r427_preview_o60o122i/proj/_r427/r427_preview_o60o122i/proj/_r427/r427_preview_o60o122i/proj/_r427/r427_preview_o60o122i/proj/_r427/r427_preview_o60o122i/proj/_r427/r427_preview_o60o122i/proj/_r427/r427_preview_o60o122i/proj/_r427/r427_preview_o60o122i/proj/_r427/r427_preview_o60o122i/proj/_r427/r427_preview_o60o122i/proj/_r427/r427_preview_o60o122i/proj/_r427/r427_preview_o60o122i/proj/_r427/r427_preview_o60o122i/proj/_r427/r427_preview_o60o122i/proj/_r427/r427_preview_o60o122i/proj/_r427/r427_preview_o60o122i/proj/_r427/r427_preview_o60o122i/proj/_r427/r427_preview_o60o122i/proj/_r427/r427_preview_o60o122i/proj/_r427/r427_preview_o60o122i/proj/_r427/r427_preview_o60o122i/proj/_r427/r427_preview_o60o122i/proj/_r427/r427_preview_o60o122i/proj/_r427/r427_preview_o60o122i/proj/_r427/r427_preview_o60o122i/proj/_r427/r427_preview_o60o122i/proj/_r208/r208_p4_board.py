# -*- coding: utf-8 -*-
"""R208 p4：STATUS_BOARD 追加第 208 轮（CR 保持 0，总行数 <= 300；>=260 则先归档最早 2 段）"""
import hashlib, os, time
BASE='/home/t628/projects/ra2-campaign-forge'
RL=BASE+'/lead/next_re_20261117_r14'
def stats(x):
    b=open(x,'rb').read(); return len(b), b.count(b'\r'), b.count(b'\n'), hashlib.sha256(b).hexdigest()
p=RL+'/STATUS_BOARD.md'
s0,cr0,lf0,h0=stats(p)
assert cr0==0, 'BOARD CR %d'%cr0
print('开局行数',lf0,'字节',s0)
assert lf0<260, '需先归档（%d >= 260）'%lf0
d=RL+'/R17_LEAD_BASELINE'
out='%s/R208_board_%s.bak'%(d,time.strftime('%Y%m%d_%H%M%S'))
fd=os.open(out,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
with os.fdopen(fd,'wb') as f: f.write(open(p,'rb').read())
SEC='''
## 🟢 R17 第 208 轮（2026-11-29）· TeamTypeClass +0xf0..+0xf7 构造链闭合（+0xf2/+0xf3 双写站置 0）+ (f2<<8)|f3 = 0x402/0x404 拼键分派 + 0x408080 只清 +0xf3 的 11 条体 + 两处入口号订正

- **主攻（静态本体）**：`0x6f06e0` = TeamTypeClass 构造器，体 **124 条** `[0x6f06e0,0x6f08ec)` / `ret 4`。`+0xec=9`（体内 `, 9` 常量唯 1 处）、`+0xf0=al(=1)`、`+0xf1=bl(0)`、**`+0xf2=bl(0)@0x6f07d9`**、**`+0xf3=bl(0)@0x6f07df`**、`+0xf4=bl`、`+0xf5=al(=1)`、`+0xf6=bl`、`+0xf7=bl`（`bl` 由 `0x6f06fd xor ebx,ebx` 置 0 且此后未改写）；`0x6f070b` 起步长 6 连续 16 条把 `byte[+0xa4..+0xb3]` 清零；四表安装复现 `[esi]/+4/+8/+0xc` = `0x7f47d0/b4/ac/a4`。
- **RTTI**：四表名同 `.?AVTeamTypeClass@@`，mdisp **0/4/8/12**，槽数 **27/6/1/1**（负控 `0x12345678` 无 `.?AV` 名）。
- **拼键分派**：`0x7be670`（体 **106 条** `[0x7be670,0x7be82f)`）`mov ch,[+0xf2]` + `mov cl,[+0xf3]` ⇒ `ecx=(f2<<8)|f3`，`sub ecx,0x402`/`je` 与 `sub ecx,2`/`jne` 分派 ⇒ 键 **0x402=(4,2)**、**0x404=(4,4)**（与 R227 槽对键判据字节级一致）；同体重设 `+0x77c/+0x780/+0x784/+0x788` 四槽；两条 `idiv` 除数分别为 `+0xf2`/`+0xf3`，商写 `+0x6c4/+0x6c8`、积写 `+0x6cc`。
- **反证（同偏移跨类语义不同·第 2 条）**：`0x408080` 体 **11 条** `[0x408080,0x40809e)`，首 `56 8b f1`，前驱 `0x40807d..7f` = 3×`90`（真入口）；体内 `call 0x7c91d0`（strncpy 家族）+ `add esp,0xc` + **`0x408095 mov byte[+0xf3],0`**，对 `byte[+0xf2]` **零站点** ⇒ 只清 `+0xf3`、保留 `+0xf2`。三到达点 `0x72073e/0x752311/0x752afc` 归属 **UNRESOLVED（开放，不硬塞）**。
- **订正**：`0x6f108a`/`0x6f1357`/`0x6f1595` 均为体内偏移，槽入口实为 **`0x6f1090`（槽[25]，体 `[0x6f1090,0x6f1542)`）** 与 **`0x6f1550`（槽[26]，体 `[0x6f1550,0x6f1861)`）**；`0x7bd9e9` **非**函数入口（`jmp` 目标、前驱 `0x7bd9e6` 非 `ret`），宿主 `0x7bd6b0`（体 **709 条** 至 `0x7bdf72`）。
- **到达面**：`0x6f06e0` 直接 `call` 恰 3 处 `0x6c2551`（宿主 `0x6c2510` = `.?AV?$TClassFactory@VTeamTypeClass@@@@` 槽[3]）/`0x6f198a`/`0x6f1a70`。
- **判据**：`_r208/m18_final.py` **42 断言 0 FAIL**（S1 4 / S2 5 / S3 8 / S4 4 / S5 5 / S6 7 / S7 4 / S8 4，含 6 负控 2 正控）；INS=**1394186**，全程 `disasm_lite` 全段 + 命中单条 `disasm`，无整段 `detail=True`；m1..m21 取证脚本。
- **跨家族**：exec `#617`（hy4，`_r208/x1_exec.txt`，无 OVERTIME）T3 三结论独立一致（`+0xec` 立即数 9 唯 1 处 / `+0xf0..+0xf5` 各 1 站点 / `bl` 上下文 24 处），其 **T5 过滤写错**（漏 capstone 带空格 `[esi + 0xf3]` 形式，只报 1 条）⇒ 由 m2 订正为 25 条，**T5 不采纳**。审计 `#618`（deepseek，只读，无 OVERTIME）**12 TRUE / 2 FALSE**：两 FALSE 经 `m16` 复算均为**卡面措辞过宽**（A12 把 `0x7be6c3`（拼键）算进除数装载、A13「连续两次 imul」被按全体 6 条 imul 判定）⇒ **订正措辞、不订正数字**；Q1/Q2/Q3 与主会话一致。
- **自错 3 条 0 进结论**：E1 m5 把 `0x7bd9e9` 当独立函数（分体未要求前驱 `ret`）；E2 m12「最近前驱槽函数」把 `0x410260`（81 类共享抽象首槽）误当 TeamTypeClass 专用；E3 m15 键串只查 `.rdata` 漏 `.data`（`IsBaseDefense` 在 `.data`）致 0 命中。
- **落盘**：R14_COMMON §2.239 **CR 保持 1081**（2050153→2058501 B）；GOAL §1289 **CR 保持 337**（5543731→5546947 B，去重后）；LEAD_LOCK **QZG→QZH CR 保持 137**（1594460→1596062 B）；STATUS_BOARD 第 208 轮 **CR 保持 0**（开局 236 行 < 260 未触发归档，ARCH CR 保持 2952；追加后 **246 行** ≤ 300）。备份均在 `R17_LEAD_BASELINE/` 以 `wx` 独占创建。
- **门禁**：三段实跑 exit 0 —— `check_disc.py`（GATE_VER=R166）live checks **31** 全 PASS / C19 `91024a48/341650/R17_R131_FACTINDEX_V609` / C20 三路一致；`facts_floors.py` D0–D10 PASS（D10 `91024a48…` / 341650）；`gate_runner.py` G1=G2=G3=ok（G3a R166 三处一致 / G3e 228 节重算一致）。
- **下轮优先（业务）**：① `0x408080` 三到达点类归属换判据（`0x72047d`/`0x75230a`/`0x752af5` 候选）；② `0x7be670` 键 0x402/0x404 两分支完整落点与 `+0x6c4/+0x6c8/+0x6cc` 下游消费者；③ `0x7bd6b0`（709 条）`+0x774/+0x778` 尺寸链下游缓冲分配点。
'''
assert b'\r' not in SEC.encode()
b=open(p,'rb').read()
new=b+SEC.encode('utf-8')
open(p,'wb').write(new)
s1,cr1,lf1,h1=stats(p)
assert cr1==0, 'BOARD CR %d'%cr1
assert lf1<=300, 'BOARD 行数 %d'%lf1
print('after',s1,cr1,lf1,h1[:16])
print('backup',out)
