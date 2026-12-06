# -*- coding: utf-8 -*-
"""重钉到新 V614（F01 补强版）：指针文件 + facts_floors（逐行）+ gate_runner LEDGER。"""
import os,hashlib,re,py_compile,tempfile
ROOT='/home/t628/projects/ra2-campaign-forge'
D=ROOT+'/lead/next_re_20261117_r14'
V614=D+'/R17_R131_FACTINDEX_V614/FACT_INDEX.tsv'
SHA=hashlib.sha256(open(V614,'rb').read()).hexdigest(); BY=os.path.getsize(V614)
print('V614',BY,SHA)
# 1) 指针
P=D+'/FACT_INDEX_CURRENT.md'
d=open(P,'rb').read().decode('utf-8')
os.system('cp -p %s %s.bak_r209s10b'%(P,P))
d=re.sub(r'\| sha256 \| [0-9a-f]{64} \|','| sha256 | %s |'%SHA,d)
d=re.sub(r'\| 字节数 \| \d+ \|','| 字节数 | %d |'%BY,d)
assert 'V614' in d and SHA in d
open(P,'wb').write(d.encode('utf-8'))
print('pointer sha updated:',SHA[:16] in d,'bytes',BY in d)
# 2) facts_floors 逐行
FF=ROOT+'/_r160/facts_floors.py'
os.system('cp -p %s %s.bak_r209s10b'%(FF,FF))
lines=open(FF,encoding='utf-8').read().split('\n'); hit=0
for i,l in enumerate(lines):
    if l.startswith('EXPECT_CUR = '): lines[i]=re.sub(r"V6\d\d","V614",l); hit+=1
    elif l.startswith('CUR_SHA256 = '): lines[i]="CUR_SHA256 = '%s'"%SHA; hit+=1
    elif l.startswith('TOTAL_BYTES = '): lines[i]='TOTAL_BYTES = %d'%BY; hit+=1
assert hit==3,hit
open(FF,'w',encoding='utf-8').write('\n'.join(lines))
py_compile.compile(FF,cfile=tempfile.mktemp(),doraise=True)
for l in open(FF,encoding='utf-8').read().split('\n'):
    if l.startswith(('EXPECT_CUR','CUR_SHA256','TOTAL_BYTES')): print(' ',l[:100])
# 3) gate_runner
GR=ROOT+'/_r161/gate_runner.py'
g=open(GR,encoding='utf-8').read()
assert 'R17_R131_FACTINDEX_V614' in g
open(GR,'w',encoding='utf-8').write(g)
print('gate_runner already V614')
