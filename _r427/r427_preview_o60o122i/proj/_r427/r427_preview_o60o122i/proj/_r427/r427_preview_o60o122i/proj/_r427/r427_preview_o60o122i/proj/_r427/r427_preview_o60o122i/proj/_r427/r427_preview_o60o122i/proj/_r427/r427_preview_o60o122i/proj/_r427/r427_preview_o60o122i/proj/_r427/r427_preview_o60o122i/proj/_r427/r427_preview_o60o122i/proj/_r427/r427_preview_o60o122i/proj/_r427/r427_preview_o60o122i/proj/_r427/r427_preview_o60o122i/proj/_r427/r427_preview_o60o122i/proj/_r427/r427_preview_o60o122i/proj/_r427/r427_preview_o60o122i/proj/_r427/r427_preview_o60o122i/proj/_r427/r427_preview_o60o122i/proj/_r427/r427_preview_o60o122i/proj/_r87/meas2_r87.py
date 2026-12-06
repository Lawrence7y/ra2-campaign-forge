#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R87 测量二：H_NEW 用「前一个存在的快照」定义窗口（而非数字 N-1），
看 R86 记的 4 张 delta 异常是否消失。只读。"""
import os, re, glob, datetime
from collections import Counter

ROOT='/home/t628/projects/ra2-campaign-forge'
R14=os.path.join(ROOT,'lead','next_re_20261117_r14')
BASE=os.path.join(R14,'R17_LEAD_BASELINE'); CARDS=os.path.join(R14,'_cards')
TZ=datetime.timezone(datetime.timedelta(hours=8)); DATE='2026-11-22'
def hhmmss(s): return datetime.datetime.strptime(DATE+s,'%Y-%m-%d%H%M%S').replace(tzinfo=TZ)

snap={}
for p in glob.glob(os.path.join(BASE,'STATUS_BOARD.before_r*_*.md')):
    m=re.match(r'^STATUS_BOARD\.before_r(\d+)(add\d*)?_(\d{6})\.md$',os.path.basename(p))
    if m and not m.group(2): snap[int(m.group(1))]=hhmmss(m.group(3))
R=sorted(snap)

# H_NEW 表：窗口[N] = [snap(prev_existing(N)), snap(N))；prev_existing = R 中 < N 的最大者
NEW={}
for i,N in enumerate(R):
    if i==0: continue                      # r35 无前驱 -> 不定义
    NEW[N]=(snap[R[i-1]], snap[N])

# H_OLD 表（现行）：窗口[N] = [snap(N), snap(next_existing(N)))
OLD={}
for i,N in enumerate(R):
    if i==len(R)-1: continue
    OLD[N]=(snap[N], snap[R[i+1]])

cards=[]
for p in glob.glob(os.path.join(CARDS,'*.md')):
    b=os.path.basename(p); ms=re.findall(r'R(\d+)',b)
    if not ms: continue
    cards.append((int(ms[-1]), b, datetime.datetime.fromtimestamp(os.path.getmtime(p),TZ)))

def attrib(tbl, t):
    hit=[N for N,(a,b) in tbl.items() if a<=t<b]
    return hit

for name,tbl in (('H_OLD(现行)',OLD),('H_NEW(前驱存在快照)',NEW)):
    inwin=[]; multi=0; out=[]
    for lab,b,t in cards:
        hits=attrib(tbl,t)
        if len(hits)>1: multi+=1
        if lab in tbl and any(h==lab for h in hits): inwin.append(lab)
        elif hits: out.append((lab,b,t.strftime('%H:%M:%S'),hits))
    det=sum(1 for lab,b,t in cards if lab in tbl and attrib(tbl,t))
    print('%-22s 可判定(有标签窗口且落入任一窗口)=%d  本标签命中=%d  多重归属=%d  错标签=%d'%(
        name,det,len(inwin),multi,len(out)))
    for o in out[:8]: print('    错标签卡 R%d %-30s %s -> 窗口 %s'%(o[0],o[1][:30],o[2],o[3]))
    print()

# 关键：R42 那 4 张
print('R42 四张卡在新旧两表下的归属:')
for lab,b,t in sorted([c for c in cards if c[0]==42],key=lambda x:x[2]):
    print('  %-30s %s  OLD命中=%s  NEW命中=%s'%(b[:30],t.strftime('%H:%M:%S'),
        attrib(OLD,t),attrib(NEW,t)))
print()
print('r41 缺失造成：OLD 的 r40 窗口 =', OLD.get(40), ' NEW 的 r42 窗口 =', NEW.get(42))
print('两者是否同一区间:', OLD.get(40)==NEW.get(42))
print('r35 在 NEW 中是否有窗口:', 35 in NEW)
