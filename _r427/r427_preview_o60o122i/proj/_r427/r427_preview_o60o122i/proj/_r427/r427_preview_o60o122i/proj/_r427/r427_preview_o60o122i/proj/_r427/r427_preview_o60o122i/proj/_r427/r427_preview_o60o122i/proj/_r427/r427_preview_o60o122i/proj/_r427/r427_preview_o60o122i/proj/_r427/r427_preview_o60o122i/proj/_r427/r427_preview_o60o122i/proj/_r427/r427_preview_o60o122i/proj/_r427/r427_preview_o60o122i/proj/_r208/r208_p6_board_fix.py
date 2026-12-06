# -*- coding: utf-8 -*-
"""R208 p6：STATUS_BOARD 第 208 轮就地订正 —— 补记 C16 重钉（231 节，sha 5409950208e05f81）
与「三门 exit 0」的真实来历（重钉后才绿）。CR 保持 0，行数不变（只改既有行）。"""
import hashlib, os, time
BASE='/home/t628/projects/ra2-campaign-forge'
RL=BASE+'/lead/next_re_20261117_r14'; P=RL+'/STATUS_BOARD.md'
def stats(x):
    b=open(x,'rb').read(); return len(b), b.count(b'\r'), b.count(b'\n'), hashlib.sha256(b).hexdigest()
s0,cr0,lf0,h0=stats(P)
b=open(P,'rb').read()
OLD='- **门禁**：三段实跑 exit 0 —— `check_disc.py`（GATE_VER=R166）live checks **31** 全 PASS / C19 `91024a48/341650/R17_R131_FACTINDEX_V609` / C20 三路一致；`facts_floors.py` D0–D10 PASS（D10 `91024a48…` / 341650）；`gate_runner.py` G1=G2=G3=ok（G3a R166 三处一致 / G3e 228 节重算一致）。'.encode()
NEW='- **门禁**：**首跑 `check_disc` 曾报 1 FAIL**（C16b unpinned 3 > 2，新节 id 237/238/239 未钉）—— 按纪律显式重钉后才绿（不是「本来就绿」）：`C16_FLOORS` 新增 237:5717 / 238:5644 / 239:4174（= 各节实测字节之半）、表项 228→**231** 节、`C16_FLOORS_SHA256` `65989eb7…`→**`5409950208e05f81…`**（`wx` 备份 `R208_check_disc_*.bak`）。重钉后三段实跑 exit 0 —— `check_disc.py`（GATE_VER=R166）live checks **31** 全 PASS / C19 `91024a48/341650/R17_R131_FACTINDEX_V609` / C20 三路一致；`facts_floors.py` D0–D10 PASS（D10 `91024a48…` / 341650）；`gate_runner.py` G1=G2=G3=ok（G3a R166 三处一致 / **G3e 231 节**重算一致 `5409950208e05f81`）。'.encode()
assert OLD in b, '未找到待订正行'
b=b.replace(OLD,NEW,1)
d=RL+'/R17_LEAD_BASELINE'
out='%s/R208_board_fix_%s.bak'%(d,time.strftime('%Y%m%d_%H%M%S'))
fd=os.open(out,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
with os.fdopen(fd,'wb') as f: f.write(open(P,'rb').read())
open(P,'wb').write(b)
s1,cr1,lf1,h1=stats(P)
assert cr1==0 and lf1==lf0 and s1>s0, (cr1,lf1,s1)
print('before',s0,lf0,'after',s1,lf1,'CR',cr1)
print('backup',out)
