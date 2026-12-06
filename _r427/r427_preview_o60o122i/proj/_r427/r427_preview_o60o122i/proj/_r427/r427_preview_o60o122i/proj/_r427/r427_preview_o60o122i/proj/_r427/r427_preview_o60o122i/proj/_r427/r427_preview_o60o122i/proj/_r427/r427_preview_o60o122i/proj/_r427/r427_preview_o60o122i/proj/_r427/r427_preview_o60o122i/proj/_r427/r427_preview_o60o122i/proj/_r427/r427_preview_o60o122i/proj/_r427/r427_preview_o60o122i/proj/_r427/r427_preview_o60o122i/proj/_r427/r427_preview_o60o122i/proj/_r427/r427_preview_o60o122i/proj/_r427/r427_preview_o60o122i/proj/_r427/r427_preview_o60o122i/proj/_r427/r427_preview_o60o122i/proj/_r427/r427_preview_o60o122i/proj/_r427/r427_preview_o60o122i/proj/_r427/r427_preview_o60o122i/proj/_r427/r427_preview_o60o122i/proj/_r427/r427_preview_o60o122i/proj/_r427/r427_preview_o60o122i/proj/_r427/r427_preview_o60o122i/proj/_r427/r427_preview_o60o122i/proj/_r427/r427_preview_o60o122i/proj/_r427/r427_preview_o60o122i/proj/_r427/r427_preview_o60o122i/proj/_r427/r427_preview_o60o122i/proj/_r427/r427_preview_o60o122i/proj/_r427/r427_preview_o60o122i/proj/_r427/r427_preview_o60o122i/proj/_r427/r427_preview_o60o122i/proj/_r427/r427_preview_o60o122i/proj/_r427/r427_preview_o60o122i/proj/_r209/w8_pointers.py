# -*- coding: utf-8 -*-
"""R209-s10 指针与门禁常量重钉：FACT_INDEX_CURRENT.md -> V614；
   facts_floors.py 的 EXPECT_CUR/CUR_SHA256/TOTAL_BYTES；gate_runner.py 的 LEDGER；check_disc 的 C16_FLOORS。"""
import os,hashlib,time,re
ROOT='/home/t628/projects/ra2-campaign-forge'
D=ROOT+'/lead/next_re_20261117_r14'
V614=D+'/R17_R131_FACTINDEX_V614/FACT_INDEX.tsv'
rb=open(V614,'rb').read()
SHA=hashlib.sha256(rb).hexdigest(); BY=len(rb)
print('V614',BY,SHA)
ts=time.strftime('%Y%m%d_%H%M%S')
def backup(p):
    b=ROOT+'/R17_LEAD_BASELINE/'+os.path.basename(p)+'.before_r209s10_fi_%s.bak'%ts
    with open(b,'xb') as f: f.write(open(p,'rb').read())
    return b
# 1) 指针文件
P=D+'/FACT_INDEX_CURRENT.md'
dp=open(P,'rb').read().decode('utf-8')
assert 'R17_R131_FACTINDEX_V613' in dp and SHA not in dp
backup(P)
n=dp.replace('R17_R131_FACTINDEX_V613','R17_R131_FACTINDEX_V614')
n=n.replace('721da8011ef1d9ea2e586c9240b222448179adfd637591701f1ad00669036876',SHA)
n=n.replace('| 字节数 | 361409 |','| 字节数 | %d |'%BY)
n=n.replace('| 声明轮次 | R209S9（V613） |','| 声明轮次 | R209S10（V614） |')
assert 'V614' in n and SHA in n and str(BY) in n
open(P,'wb').write(n.encode('utf-8'))
print('pointer updated:', 'V613' not in n, 'sha',SHA[:16] in n)
# 2) facts_floors.py
FF=ROOT+'/_r160/facts_floors.py'
s=open(FF,encoding='utf-8').read()
assert 'R17_R131_FACTINDEX_V613' in s
backup(FF)
s2=s.replace("R17_R131_FACTINDEX_V613","R17_R131_FACTINDEX_V614")
old_sha=re.search(r"CUR_SHA256\s*=\s*'([0-9a-f]{64})'",s2)
print('old CUR_SHA256',old_sha.group(1)[:16] if old_sha else None)
s2=re.sub(r"CUR_SHA256(\s*=\s*)'[0-9a-f]{64}'",r"CUR_SHA256\1'%s'"%SHA,s2)
s2=re.sub(r"TOTAL_BYTES(\s*=\s*)\d+",r"TOTAL_BYTES\1%d"%BY,s2)
open(FF,'w',encoding='utf-8').write(s2)
print('facts_floors CUR_SHA256 ->',re.search(r"CUR_SHA256\s*=\s*'([0-9a-f]{64})'",s2).group(1)[:16],
      'TOTAL_BYTES ->',re.search(r"TOTAL_BYTES\s*=\s*(\d+)",s2).group(1))
# 3) gate_runner.py
GR=ROOT+'/_r161/gate_runner.py'
g=open(GR,encoding='utf-8').read()
assert 'R17_R131_FACTINDEX_V613' in g
backup(GR)
g2=g.replace('R17_R131_FACTINDEX_V613','R17_R131_FACTINDEX_V614')
open(GR,'w',encoding='utf-8').write(g2)
print('gate_runner LEDGER ->', 'V614' in g2 and 'V613' not in g2)
