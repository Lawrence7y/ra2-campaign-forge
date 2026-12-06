# -*- coding: utf-8 -*-
"""R209-s10 FACT_INDEX 升 V614：先写版本目录（wx），再改指针与门禁常量。"""
import os,hashlib,shutil,time,re
ROOT='/home/t628/projects/ra2-campaign-forge'
D=ROOT+'/lead/next_re_20261117_r14'
SRC=D+'/R17_R131_FACTINDEX_V613/FACT_INDEX.tsv'
NEW=D+'/R17_R131_FACTINDEX_V614/FACT_INDEX.tsv'
os.makedirs(os.path.dirname(NEW),exist_ok=True)
db=open(SRC,'rb').read()
print('src bytes',len(db),'sha',hashlib.sha256(db).hexdigest()[:16])
lines=db.split(b'\n')
print('rows',len(lines))
# 打印 F57/F58 行首以便定位插入点
for i,l in enumerate(lines):
    if l.startswith(b'F5') or l.startswith(b'F6'):
        print(i,l[:6],l[:160].decode('utf-8','replace'))
