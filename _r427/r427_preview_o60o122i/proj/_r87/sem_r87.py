#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R87：用「快照自身内容」定死 before_rNN 的语义（不依赖文件名编号体系）。

判据：一个名为 before_rNN 的快照，若其正文里**已经出现**「第 NN 轮」段，
则它就不可能是「第 NN 轮开始之前」的板 —— 它只能是别的东西。
反向同理：若它从未出现第 NN 轮，则它是「第 NN 轮段被追加之前」的板 = 第 NN 轮工作的**封闭边界**。
本检查完全用正文标题做，不看 mtime、不看文件编号与他处编号的对应。只读。"""
import os, re, glob, io

ROOT='/home/t628/projects/ra2-campaign-forge'
BASE=os.path.join(ROOT,'lead','next_re_20261117_r14','R17_LEAD_BASELINE')
H=re.compile(r'(?m)^#{2,4}\s+.*?第\s*(\d+)\s*轮')

rows=[]
for p in sorted(glob.glob(os.path.join(BASE,'STATUS_BOARD.before_r*_*.md'))):
    b=os.path.basename(p)
    m=re.match(r'^STATUS_BOARD\.before_r(\d+)(add\d*)?_(\d{6})\.md$',b)
    if not m: continue
    N=int(m.group(1)); add=bool(m.group(2)); t=m.group(3)
    txt=io.open(p,encoding='utf-8',errors='replace').read()
    hs=sorted(set(int(x) for x in H.findall(txt)))
    rows.append((N,add,t,hs))

main=[r for r in rows if not r[1]]
print('主快照 %d 份'%len(main))
print()
print('判据 A：名为 before_rNN 的主快照，正文里是否已含「第 NN 轮」段')
viol=[r for r in main if r[0] in r[3]]
print('  含自身段的快照数 = %d / %d   %s'%(len(viol),len(main),
      '（0 即全部符合「不可能是本轮开始前的板」）' if not viol else ''))
for r in viol: print('    r%d %s 含自身段'%(r[0],r[2]))
print()
print('判据 B：正文最大轮号 vs 文件名轮号，逐条：')
for N,add,t,hs in main:
    mx=max(hs) if hs else None
    print('  before_r%-3d %s  headings=%-2d max=%-4s  mx==N-1? %-5s  contains N? %s'%(
        N,t,len(hs),mx,(mx==N-1), (N in hs)))
