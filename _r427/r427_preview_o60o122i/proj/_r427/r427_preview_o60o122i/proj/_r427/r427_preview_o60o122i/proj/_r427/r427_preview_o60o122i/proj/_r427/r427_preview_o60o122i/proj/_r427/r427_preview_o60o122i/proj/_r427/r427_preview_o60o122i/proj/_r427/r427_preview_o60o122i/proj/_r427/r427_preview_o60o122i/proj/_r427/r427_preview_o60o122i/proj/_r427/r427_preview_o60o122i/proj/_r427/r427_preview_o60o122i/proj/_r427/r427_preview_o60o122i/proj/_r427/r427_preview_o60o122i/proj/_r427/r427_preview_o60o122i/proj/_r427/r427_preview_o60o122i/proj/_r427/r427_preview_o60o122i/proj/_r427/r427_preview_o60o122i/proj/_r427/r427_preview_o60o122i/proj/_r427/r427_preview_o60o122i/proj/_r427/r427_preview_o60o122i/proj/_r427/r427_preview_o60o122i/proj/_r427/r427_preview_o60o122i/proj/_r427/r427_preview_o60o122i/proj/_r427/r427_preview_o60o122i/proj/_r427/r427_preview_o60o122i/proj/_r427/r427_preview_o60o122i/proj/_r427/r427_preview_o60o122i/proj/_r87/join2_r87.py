#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R87：内容级 join 收紧版 —— 取「产物目录**首次**被看板/归档提及的轮」。
同轮产物只会当轮首次出现（之后都是背景引用）。仍不看 mtime、不看快照文件名。只读。"""
import os, re, io, glob
from collections import Counter

ROOT='/home/t628/projects/ra2-campaign-forge'
R14=os.path.join(ROOT,'lead','next_re_20261117_r14')
CARDS=os.path.join(R14,'_cards')
DIRPAT=re.compile(r'R17_R\d{2,3}_[A-Z0-9_]+')

H=re.compile(r'(?m)^#{2,4}\s+.*?第\s*(\d+)\s*轮')
def sections(path):
    txt=io.open(path,encoding='utf-8',errors='replace').read()
    out=[]; ms=list(H.finditer(txt))
    for i,m in enumerate(ms):
        end=ms[i+1].start() if i+1<len(ms) else len(txt)
        out.append((int(m.group(1)), txt[m.start():end]))
    return out

secs=[]
for f in ('BOARD_ARCHIVE.md','STATUS_BOARD.md'):   # 归档在前：轮号连续
    p=os.path.join(R14,f)
    if os.path.exists(p):
        for r,body in sections(p): secs.append((r,body,f))

# 每个产物目录首次出现的看板轮号（若同一轮号在两文件都出现，取更早文件中的）
first={}
for r,body,f in secs:
    for d in DIRPAT.findall(body):
        if d not in first or r<first[d][0]: first[d]=(r,f)
print('被看板/归档提及过的 R17_R*_ 目录数 = %d'%len(set(DIRPAT.findall(''.join(b for _,b,_ in secs)))))

# 卡 -> 它声明的最小产物目录（若是 R17_R{N}_T* 形态，取指名的那一个）
pairs=[]
for p in sorted(glob.glob(os.path.join(CARDS,'*.md'))):
    b=os.path.basename(p); ms=re.findall(r'R(\d+)',b)
    if not ms: continue
    lab=int(ms[-1])
    txt=io.open(p,encoding='utf-8',errors='replace').read()
    ds=sorted(set(DIRPAT.findall(txt)))
    if not ds: continue
    hits=[(first[d][0],d,first[d][1]) for d in ds if d in first]
    if not hits: continue
    # 取「最早被提及」的那个目录作为该轮的真实产物
    hits.sort()
    pairs.append((lab,hits[0][0],hits[0][1],hits[0][2],b))

print('可判定卡 = %d'%len(pairs))
c=Counter(lab-r for lab,r,_,_,_ in pairs)
print('\n卡标签 − 首次提及轮 分布:')
for k,v in sorted(c.items(),key=lambda x:-x[1])[:10]: print('   %+d : %d'%(k,v))
print('\n偏移明细（|d|>=1）:')
n=0
for lab,r,d,f,b in sorted(pairs,key=lambda x:(x[0]-x[1])):
    if lab!=r:
        n+=1; print('   卡R%-3d 首次提及=第%-3d轮 (%+d) %-28s %s'%(lab,r,lab-r,d[:28],b[:30]))
print('偏移卡数 = %d / %d'%(n,len(pairs)))
