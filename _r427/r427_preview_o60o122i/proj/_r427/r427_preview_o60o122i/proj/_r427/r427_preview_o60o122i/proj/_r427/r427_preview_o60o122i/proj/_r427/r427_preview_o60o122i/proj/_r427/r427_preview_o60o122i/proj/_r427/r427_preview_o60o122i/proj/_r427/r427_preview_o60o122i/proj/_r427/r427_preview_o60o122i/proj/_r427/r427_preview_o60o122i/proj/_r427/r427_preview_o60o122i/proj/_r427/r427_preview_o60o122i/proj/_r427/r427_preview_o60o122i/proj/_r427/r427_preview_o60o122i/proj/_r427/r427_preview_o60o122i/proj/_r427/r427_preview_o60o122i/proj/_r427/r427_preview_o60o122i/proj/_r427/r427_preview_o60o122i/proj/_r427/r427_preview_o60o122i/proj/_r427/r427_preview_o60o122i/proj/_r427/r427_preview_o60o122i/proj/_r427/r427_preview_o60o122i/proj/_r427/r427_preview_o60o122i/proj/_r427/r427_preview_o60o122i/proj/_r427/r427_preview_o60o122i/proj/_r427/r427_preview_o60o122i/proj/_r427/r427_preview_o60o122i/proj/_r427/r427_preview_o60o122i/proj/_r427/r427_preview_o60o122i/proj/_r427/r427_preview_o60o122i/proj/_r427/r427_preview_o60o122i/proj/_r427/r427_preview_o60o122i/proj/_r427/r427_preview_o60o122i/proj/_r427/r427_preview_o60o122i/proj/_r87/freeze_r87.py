#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R87：在任何派发之前冻结「卡语料」快照，防止本轮新卡污染测量。
写出 corpus_frozen_r87.tsv（卡名 + mtime + size + sha256 前16）。"""
import os, glob, io, hashlib, datetime
R14='/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14'
C=os.path.join(R14,'_cards')
out=os.path.join(os.path.dirname(os.path.abspath(__file__)),'corpus_frozen_r87.tsv')
rows=[]
for p in sorted(glob.glob(os.path.join(C,'*.md'))):
    b=os.path.basename(p)
    st=os.stat(p)
    h=hashlib.sha256(open(p,'rb').read()).hexdigest()[:16]
    rows.append((b,st.st_mtime,st.st_size,h))
with io.open(out,'w',encoding='utf-8',newline='\n') as f:
    f.write('card\tmtime\tbytes\tsha256_16\n')
    for b,m,s,h in rows:
        f.write('%s\t%.9f\t%d\t%s\n'%(b,m,s,h))
agg=hashlib.sha256('\n'.join('%s\t%.9f\t%d\t%s'%r for r in rows).encode()).hexdigest()
print('冻结 %d 张卡'%len(rows))
print('语料聚合 sha256 = %s'%agg)
print('落盘 %s (%d B)'%(out,os.path.getsize(out)))
