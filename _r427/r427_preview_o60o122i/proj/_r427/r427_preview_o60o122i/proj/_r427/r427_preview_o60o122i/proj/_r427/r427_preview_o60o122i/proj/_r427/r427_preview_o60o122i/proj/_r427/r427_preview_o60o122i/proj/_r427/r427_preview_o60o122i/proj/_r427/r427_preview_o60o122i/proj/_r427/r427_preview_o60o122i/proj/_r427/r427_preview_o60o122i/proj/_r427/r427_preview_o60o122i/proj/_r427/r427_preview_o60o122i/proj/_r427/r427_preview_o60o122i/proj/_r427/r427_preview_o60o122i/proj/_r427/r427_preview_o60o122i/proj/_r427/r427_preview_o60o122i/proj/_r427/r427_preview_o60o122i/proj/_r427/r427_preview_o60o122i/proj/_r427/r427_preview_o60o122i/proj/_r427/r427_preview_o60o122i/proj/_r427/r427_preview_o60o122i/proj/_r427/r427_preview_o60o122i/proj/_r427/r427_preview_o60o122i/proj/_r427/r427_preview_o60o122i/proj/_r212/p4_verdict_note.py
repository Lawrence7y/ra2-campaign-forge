# -*- coding: utf-8 -*-
"""R212 p4：把跨家族审计 #681 的规则 D 复算结果补写进 R14 §2.258 的 K 段（尾部追加，CR 不变）"""
import os,hashlib
ROOT='/home/t628/projects/ra2-campaign-forge'
TIER=ROOT+'/lead/next_re_20261117_r14'; BASE=ROOT+'/lead/R17_LEAD_BASELINE'
P=TIER+'/R14_COMMON.md'
b=open(P,'rb').read(); sha=hashlib.sha256(b).hexdigest(); n=len(b)
assert b.count(b'\r')==1081
anchor='复算一致后写入 H/I 两段。'
assert b.decode('utf-8').count(anchor)==1
bak=BASE+'/R14_COMMON.md.before_r212_note_20261129.bak'
fd=os.open(bak,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644); os.write(fd,b); os.close(fd)
assert open(bak,'rb').read()==b
ADD=('\n   - **§2.12 规则 D 复算（`_r212/r41_xcheck.py`）**：审计 #681 的 C1–C14 共 **14 条逐条独立复算，14/14 与审计结论一致**'
     '（不是采信，而是各写一遍实现后比对：CP 五值+上界、flags、`0x7d3482` 143/429/1、movsd 3、`0x7d3679` 51/19/5、'
     '1394300/139 伪条目、18 项错误码表、`0x7d5f31` 339/100/1、`0x7cd917` 37/10/1 + `[0x87c2a0]=0x7cbded`、'
     'push 9 三站点、3945/1 与 x2 五值、WinMain 3773/13069/`0x7b8724`、`0x6be0cb` 零引用+前驱 `e8 75 8c d4 ff`、R6009 串）。'
     '复算脚本与逐条结论落 `_r212/r41_xcheck.py` / `_r212/r41_xcheck.json`。\n')
new=b.replace(anchor.encode('utf-8'), (anchor+ADD).encode('utf-8'))
assert len(new)==n+len(ADD.encode('utf-8'))
open(P+'.r212tmp','wb').write(new); os.replace(P+'.r212tmp',P)
r=open(P,'rb').read()
assert r==new and r.count(b'\r')==1081
print('R14 %d -> %d B (delta +%d) CR=%d sha %s -> %s'%(n,len(r),len(r)-n,r.count(b'\r'),sha[:16],hashlib.sha256(r).hexdigest()[:16]))
