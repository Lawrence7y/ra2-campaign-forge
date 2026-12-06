# -*- coding: utf-8 -*-
"""R209-s10 修复并完成 facts_floors.py 重钉（逐行精确替换，不跨行）。"""
import os,hashlib,re
ROOT='/home/t628/projects/ra2-campaign-forge'
FF=ROOT+'/_r160/facts_floors.py'
BAK=ROOT+'/R17_LEAD_BASELINE/facts_floors.py.before_r209s10_fi_20261129_080638.bak'
V614=ROOT+'/lead/next_re_20261117_r14/R17_R131_FACTINDEX_V614/FACT_INDEX.tsv'
SHA=hashlib.sha256(open(V614,'rb').read()).hexdigest()
BY=len(open(V614,'rb').read())
lines=open(BAK,encoding='utf-8').read().split('\n')
hit=0
for i,l in enumerate(lines):
    if l.startswith('EXPECT_CUR = '):
        lines[i]=l.replace('R17_R131_FACTINDEX_V613','R17_R131_FACTINDEX_V614'); hit+=1
    elif l.startswith('CUR_SHA256 = '):
        lines[i]="CUR_SHA256 = '%s'"%SHA; hit+=1
    elif l.startswith('TOTAL_BYTES = '):
        lines[i]='TOTAL_BYTES = %d'%BY; hit+=1
assert hit==3,hit
out='\n'.join(lines)
open(FF,'w',encoding='utf-8').write(out)
chk=open(FF,encoding='utf-8').read().split('\n')
for l in chk:
    if l.startswith(('EXPECT_CUR','CUR_SHA256','TOTAL_BYTES')): print(repr(l))
print('bytes',os.path.getsize(FF),'backup was',os.path.getsize(BAK))
# 语法检查
import py_compile,tempfile
py_compile.compile(FF,cfile=tempfile.mktemp(),doraise=True)
print('py_compile OK')
