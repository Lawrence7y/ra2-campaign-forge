#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R87：内容级 join —— 卡面里指定的产物目录名，在看板/归档的哪一轮段里被提到。
只有当轮成员才会被同轮看板段提到，所以这给出「卡标签 <-> 看板段标签」的对应。
完全不看 mtime、不看快照文件名。只读。"""
import os, re, io, glob

ROOT='/home/t628/projects/ra2-campaign-forge'
R14=os.path.join(ROOT,'lead','next_re_20261117_r14')
CARDS=os.path.join(R14,'_cards')

# ---- 1. 从卡面抽「产物目录」----
DIRPAT=re.compile(r'R17_R\d{2,3}_[A-Z0-9_]+')
card_dir={}
for p in sorted(glob.glob(os.path.join(CARDS,'*.md'))):
    b=os.path.basename(p)
    ms=re.findall(r'R(\d+)',b)
    if not ms: continue
    lab=int(ms[-1])
    txt=io.open(p,encoding='utf-8',errors='replace').read()
    ds=set(DIRPAT.findall(txt))
    if ds: card_dir.setdefault(lab,set()).update(ds)
print('有产物目录声明的卡标签数 %d'%len(card_dir))

# ---- 2. 读看板+归档，切成「第 N 轮」段 ----
H=re.compile(r'(?m)^#{2,4}\s+.*?第\s*(\d+)\s*轮')
def sections(path):
    txt=io.open(path,encoding='utf-8',errors='replace').read()
    out=[]
    ms=list(H.finditer(txt))
    for i,m in enumerate(ms):
        end=ms[i+1].start() if i+1<len(ms) else len(txt)
        out.append((int(m.group(1)), txt[m.start():end]))
    return out

secs=[]
for f in ('STATUS_BOARD.md','BOARD_ARCHIVE.md'):
    p=os.path.join(R14,f)
    if os.path.exists(p):
        s=sections(p)
        print('%-18s 段数 %d  轮号 %s'%(f,len(s),sorted(set(x[0] for x in s))[:5]+['...']))
        secs+= [(r,body,f) for r,body in s]

# ---- 3. join ----
from collections import Counter
pairs=[]   # (card_lab, board_round, dir)
for N,ds in sorted(card_dir.items()):
    for d in ds:
        hits=[(r,f) for r,body,f in secs if d in body]
        rs=sorted(set(r for r,_ in hits))
        if rs: pairs.append((N,rs,d,f))
print('\n能 join 上的 (卡标签 -> 看板轮号) 对 = %d'%len(pairs))
c=Counter()
for N,rs,d,f in pairs:
    c[N-rs[0]]+=1
print('看板轮号 − 卡标签 分布:')
for k,v in sorted(c.items(),key=lambda x:-x[1]): print('   差 %+d : %d'%(k,v))
print('\n差 != 0 的逐条:')
for N,rs,d,f in pairs:
    if N-rs[0]!=0: print('   卡R%-3d -> 看板第%-3d轮  (差%+d)  %s  [%s]'%(N,rs[0],N-rs[0],d,f))
