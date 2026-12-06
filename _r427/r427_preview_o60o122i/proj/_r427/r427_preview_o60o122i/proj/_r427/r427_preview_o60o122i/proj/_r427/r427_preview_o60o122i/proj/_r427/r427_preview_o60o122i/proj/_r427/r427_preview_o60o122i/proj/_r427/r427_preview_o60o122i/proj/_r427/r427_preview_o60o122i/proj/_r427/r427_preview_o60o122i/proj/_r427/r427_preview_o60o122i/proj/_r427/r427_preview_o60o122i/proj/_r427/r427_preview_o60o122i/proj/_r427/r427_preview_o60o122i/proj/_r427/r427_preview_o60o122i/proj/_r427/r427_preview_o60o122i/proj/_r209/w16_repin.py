# -*- coding: utf-8 -*-
"""指针与门禁常量重钉 -> V616（先写版本目录已由 w15 完成，本步只改指针/常量）。"""
import os,hashlib,time,re
ROOT='/home/t628/projects/ra2-campaign-forge'
D=ROOT+'/lead/next_re_20261117_r14'
NEW=D+'/R17_R131_FACTINDEX_V616/FACT_INDEX.tsv'
rb=open(NEW,'rb').read(); SHA=hashlib.sha256(rb).hexdigest(); BY=len(rb)
OLD_SHA='f2548953c9a5ffffdafe87f616818a579f5d78cd0b119fe616ad627cfb868914'; OLD_BY=366363
TS=time.strftime('%Y%m%d_%H%M%S')
def backup(p):
    b=ROOT+'/R17_LEAD_BASELINE/'+os.path.basename(p)+'.before_r209s11_repin_%s.bak'%TS
    with open(b,'xb') as f: f.write(open(p,'rb').read())
    return b
print('V616',BY,SHA)
# 1) 指针文件
P=D+'/FACT_INDEX_CURRENT.md'
dp=open(P,'rb').read().decode('utf-8')
assert 'R17_R131_FACTINDEX_V615' in dp and OLD_SHA in dp and '| 字节数 | %d |'%OLD_BY in dp
backup(P)
n=dp.replace('R17_R131_FACTINDEX_V615','R17_R131_FACTINDEX_V616')
n=n.replace(OLD_SHA,SHA)
n=n.replace('| 字节数 | %d |'%OLD_BY,'| 字节数 | %d |'%BY)
n=n.replace('| 声明轮次 | R209S10（V615） |','| 声明轮次 | R209S11（V616） |')
assert 'V616' in n and SHA in n and str(BY) in n and 'V615' not in n.split('声明依据')[0]
open(P,'wb').write(n.encode('utf-8'))
print('pointer ok; 声明轮次 in file:', 'R209S11（V616）' in n)
# 2) facts_floors.py
FF=ROOT+'/_r160/facts_floors.py'
s=open(FF,encoding='utf-8').read()
assert 'R17_R131_FACTINDEX_V615' in s and OLD_SHA in s
backup(FF)
s2=s.replace('R17_R131_FACTINDEX_V615','R17_R131_FACTINDEX_V616')
s2=re.sub(r"CUR_SHA256(\s*=\s*)'[0-9a-f]{64}'",r"CUR_SHA256\1'%s'"%SHA,s2)
s2=re.sub(r"TOTAL_BYTES(\s*=\s*)\d+",r"TOTAL_BYTES\1%d"%BY,s2)
open(FF,'w',encoding='utf-8').write(s2)
print('facts_floors:',re.search(r"R17_R131_FACTINDEX_V\d+",s2).group(0),
      re.search(r"CUR_SHA256\s*=\s*'([0-9a-f]{64})'",s2).group(1)[:16],
      re.search(r"TOTAL_BYTES\s*=\s*(\d+)",s2).group(1))
# 3) gate_runner.py LEDGER
GR=ROOT+'/_r161/gate_runner.py'
g=open(GR,encoding='utf-8').read()
assert 'R17_R131_FACTINDEX_V615' in g
backup(GR)
g2=g.replace('R17_R131_FACTINDEX_V615','R17_R131_FACTINDEX_V616')
open(GR,'w',encoding='utf-8').write(g2)
print('gate_runner LEDGER:',re.search(r"R17_R131_FACTINDEX_V\d+",g2).group(0))
# 4) MASTER_SHA256 由 gate_runner 的 facts_canon 复算：先跑 G3f 得期望值，再决定是否重钉
print('SHA',SHA,'BY',BY)
