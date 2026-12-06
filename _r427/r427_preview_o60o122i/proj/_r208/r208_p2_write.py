# -*- coding: utf-8 -*-
"""R208 p2：R14 回读校验 + GOAL §1289 + LEAD_LOCK 新字母段 + STATUS_BOARD 第 208 轮
纪律：wx 独占备份 -> 断言旧 sha256/CR -> 一次性写入 -> 回读校验"""
import os, hashlib, time, json
BASE='/home/t628/projects/ra2-campaign-forge'
RL=BASE+'/lead/next_re_20261117_r14'
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
def stats(p):
    b=open(p,'rb').read(); return len(b), b.count(b'\r'), b.count(b'\n'), sha(p)
def backup(p,tag):
    d=RL+'/R17_LEAD_BASELINE'; os.makedirs(d,exist_ok=True)
    out='%s/R208_%s_%s.bak'%(d,tag,time.strftime('%Y%m%d_%H%M%S'))
    fd=os.open(out,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
    with os.fdopen(fd,'wb') as f: f.write(open(p,'rb').read())
    return out
R={}
# ---------- 1) R14_COMMON 回读校验 ----------
p=RL+'/R14_COMMON.md'
s,cr,lf,h=stats(p)
assert cr==1081 and b'## 2.239' in open(p,'rb').read()
R['R14_COMMON']={'bytes':s,'cr':cr,'lf':lf,'sha256':h,'ok':True}
print('R14_COMMON',R['R14_COMMON'])
# ---------- 2) GOAL §1289 ----------
p=BASE+'/lead/GOAL_THREE_TARGETS_20261018.md'
s0,cr0,lf0,h0=stats(p); assert cr0==337,'GOAL CR %d'%cr0
bak=backup(p,'GOAL')
SEC='''## §1289 · R208（2026-11-29）· TeamTypeClass +0xf0..+0xf7 八字节构造初始化链 + (f2<<8)|f3 = 0x402/0x404 拼键分派 + 0x408080 只清 +0xf3 的 11 条体 + 两处 R228 入口号订正

- **主攻（gamemd.exe 静态本体）**：① `0x6f06e0`（TeamTypeClass 构造器，体 `[0x6f06e0,0x6f08ec)` 124 条 / `ret 4`）区间 `+0xec..+0xf7` 全链实测：`+0xec=9`（体内容量常数 9 唯 1 处）、`+0xf0=al(1)`、`+0xf1=bl(0)`、**`+0xf2=bl(0)`@`0x6f07d9`**、**`+0xf3=bl(0)`@`0x6f07df`**、`+0xf4=bl`、`+0xf5=al(1)`、`+0xf6=bl`、`+0xf7=bl`；`bl` 来自 `0x6f06fd xor ebx,ebx` 且此后未改写 ⇒ 构造后 `+0xf2/+0xf3` 恒 0。② 同体 `0x6f070b` 起步长 6、连续 16 条把 `byte[+0xa4..+0xb3]` 清零。③ 四张 vftable 安装复现（`[esi]/[esi+4]/[esi+8]/[esi+0xc]` = `0x7f47d0/0x7f47b4/0x7f47ac/0x7f47a4`），RTTI 名同为 `.?AVTeamTypeClass@@`、mdisp 0/4/8/12、槽数 27/6/1/1。④ 到达面 3 处直接 `call`：`0x6c2551`（宿主 `0x6c2510` = `.?AV?$TClassFactory@VTeamTypeClass@@@@` 槽[3]，类工厂）/`0x6f198a`/`0x6f1a70`。
- **次攻（`+0xf2/+0xf3` 分派语义）**：`0x7be670`（体 106 条）用 `mov ch,[esi+0xf2]` + `mov cl,[esi+0xf3]` 拼出 `ecx=(f2<<8)|f3`，再 `sub ecx,0x402`/`je` 与 `sub ecx,2`/`jne` 分派 ⇒ 键 0x402 = (f2,f3)=(4,2)、键 0x404 = (4,4)，**与 R227「槽对键 0x402/0x404 = (BlockW,BlockH)」字节级一致**；同体重设 `+0x77c/+0x780/+0x784/+0x788` 四槽，并以 `+0xf2`、`+0xf3` 为两条 `idiv` 的除数，商写 `+0x6c4/+0x6c8`、积写 `+0x6cc`。
- **反证（同偏移跨类语义不同·第二条）**：`0x408080`（体 `[0x408080,0x40809e)` 11 条，首 `56 8b f1`，前驱 `0x40807d..7f` = 3×`90`）体内 `call 0x7c91d0`（strncpy 家族）+ `add esp,0xc` + **`0x408095 mov byte[+0xf3],0`**，对 `byte[+0xf2]` **零站点** ⇒ 该类只清 `+0xf3`、保留 `+0xf2`。三到达点 `0x72073e/0x752311/0x752afc` 在「槽入口 + 体界」口径下**归属 UNRESOLVED ⇒ 类归属开放，不硬塞**。
- **订正两处（R228 入口号）**：`0x6f108a`/`0x6f1357`/`0x6f1595` 三个数均为**体内偏移**，真实槽入口为 `0x6f1090`（`0x7f47d0` 槽[25]，体 `[0x6f1090,0x6f1542)`）与 `0x6f1550`（槽[26]，体 `[0x6f1550,0x6f1861)`）。另订正本会话 m5 的分体伪影：`0x7bd9e9` **不是**函数入口（`jmp` 目标、前驱 `0x7bd9e6` 非 `ret`），其宿主为 `0x7bd6b0`（体 `[0x7bd6b0,0x7bdf72)` 709 条）。
- **判据**：`_r208/m18_final.py` **42 断言 0 FAIL**（含 6 负控 2 正控）；INS=1394186，全段 `disasm_lite`，无整段 `detail=True`。exec `#617`（hy4）T3 三结论一致，T5 过滤写错已订正不采纳；审计 `#618`（deepseek）12 TRUE / 2 FALSE，两 FALSE 经 `m16` 复算为**卡面措辞过宽**（`0x7be6c3` 是拼键非除数、`imul` 全体 6 条而链上连续 2 条），订正措辞不订正数字。
- **下轮优先**：① `0x408080` 三个到达点所属类（`0x72047d`/`0x75230a`/`0x752af5` 候选，需换判据）；② `0x7be670` 分支 A/B（键 0x402/0x404）各自的完整落点与 `+0x6c4/+0x6c8/+0x6cc` 下游消费者；③ `0x7bd6b0`（709 条）内 `+0x774/+0x778` 尺寸链的下游缓冲分配点。
'''
assert b'\r' not in SEC.encode()
b=open(p,'rb').read(); assert b.count(b'\r')==337
open(p,'wb').write(b+SEC.encode('utf-8'))
s1,cr1,lf1,h1=stats(p); assert cr1==337 and s1>s0
R['GOAL']={'before':{'bytes':s0,'cr':cr0,'sha256':h0},'after':{'bytes':s1,'cr':cr1,'lf':lf1,'sha256':h1},'backup':bak}
print('GOAL',R['GOAL'])
# ---------- 3) LEAD_LOCK 新字母段 ----------
p=BASE+'/lead/LEAD_LOCK'
s0,cr0,lf0,h0=stats(p); assert cr0==137,'LOCK CR %d'%cr0
bak=backup(p,'LEAD_LOCK')
b=open(p,'rb').read()
import re
codes=re.findall(rb'^## ([A-Z]{2,3})\b',b,re.M)
last=codes[-1].decode() if codes else 'QJ'
def nxt(c):
    # 保持与历史同宽：首字母不变，末字母推进；末字母 Z 时进位到前一位
    c=list(c)
    i=len(c)-1
    while i>0:
        if c[i]!='Z': c[i]=chr(ord(c[i])+1); return ''.join(c)
        c[i]='A'; i-=1
    return ''.join(c)
NEW=nxt(last)
SEC='''## %s · R208（2026-11-29）· TeamTypeClass +0xf0..+0xf7 构造链 + (f2<<8)|f3=0x402/0x404 拼键 + 0x408080 只清 +0xf3 + 入口号两处订正

- **本轮范围**：gamemd.exe 静态本体（第一优先）。零动态取证、零 harness/re-tool 源码追查。
- **取得（字节级）**：① `0x6f06e0` 体 124 条 `[0x6f06e0,0x6f08ec)`，`+0xec=9`、`+0xf0=al(1)`、`+0xf1/+0xf2/+0xf3/+0xf4/+0xf6/+0xf7=bl(0)`、`+0xf5=al(1)`，两处 `+0xf2/+0xf3` 写站 `0x6f07d9`/`0x6f07df`；`byte[+0xa4..+0xb3]` 16 条清零（步长 6）。② 四表 RTTI 同 `.?AVTeamTypeClass@@`、mdisp 0/4/8/12、槽数 27/6/1/1。③ `0x7be670` 体 106 条拼键 `(f2<<8)|f3` 分派 0x402/0x404（=(4,2)/(4,4)），同体重设 `+0x77c/+0x780/+0x784/+0x788`，两条 `idiv` 除数为 `+0xf2`/`+0xf3`。④ `0x408080` 体 11 条只清 `+0xf3`（`0x408095`），对 `+0xf2` 零站点。
- **订正**：`0x6f108a`/`0x6f1357`/`0x6f1595` 是体内偏移，槽入口为 `0x6f1090`（槽[25]）/`0x6f1550`（槽[26]）；`0x7bd9e9` 非函数入口（`jmp` 目标、前驱非 `ret`），宿主 `0x7bd6b0`（709 条 / 至 `0x7bdf72`）。
- **开放项**：`0x408080` 三到达点 `0x72073e/0x752311/0x752afc` 类归属 UNRESOLVED（不硬塞）。
- **判据**：`_r208/m18_final.py` 42 断言 0 FAIL（6 负控 / 2 正控）；三门 exit 0（check_disc 31 项 / facts_floors D0–D10 / gate_runner G1 G2 G3a–G3f）。
- **下轮**：① `0x408080` 归属换判据（间接槽 / 结构体成员偏移）；② `0x7be670` 两分支落点与 `+0x6c4/+0x6c8/+0x6cc` 下游；③ `0x7bd6b0` 尺寸链下游分配点。
''' % NEW
assert b'\r' not in SEC.encode()
open(p,'wb').write(b+SEC.encode('utf-8'))
s1,cr1,lf1,h1=stats(p); assert cr1==137 and s1>s0
R['LEAD_LOCK']={'last_code':last,'new_code':NEW,'before':{'bytes':s0,'sha256':h0},'after':{'bytes':s1,'cr':cr1,'lf':lf1,'sha256':h1},'backup':bak}
print('LEAD_LOCK',R['LEAD_LOCK'])
json.dump(R,open(BASE+'/_r208/p2_write.json','w'),ensure_ascii=False,indent=1)
print('OK')
