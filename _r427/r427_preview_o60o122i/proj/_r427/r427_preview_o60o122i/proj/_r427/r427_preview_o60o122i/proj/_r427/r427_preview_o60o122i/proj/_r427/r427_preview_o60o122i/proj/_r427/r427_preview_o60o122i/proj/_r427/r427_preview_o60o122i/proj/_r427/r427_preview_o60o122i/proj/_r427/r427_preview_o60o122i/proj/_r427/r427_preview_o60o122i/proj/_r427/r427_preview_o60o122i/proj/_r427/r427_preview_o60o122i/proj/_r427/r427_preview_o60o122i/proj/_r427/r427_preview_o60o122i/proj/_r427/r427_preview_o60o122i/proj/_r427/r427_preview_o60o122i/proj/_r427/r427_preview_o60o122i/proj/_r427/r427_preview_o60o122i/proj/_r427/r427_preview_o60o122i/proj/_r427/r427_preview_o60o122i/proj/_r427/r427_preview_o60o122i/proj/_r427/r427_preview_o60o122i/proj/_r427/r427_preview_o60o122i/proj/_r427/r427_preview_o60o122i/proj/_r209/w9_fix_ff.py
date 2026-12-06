# -*- coding: utf-8 -*-
"""修复 facts_floors.py：从备份恢复，用精确行替换（不跨行正则）。"""
import os,hashlib,re,shutil
ROOT='/home/t628/projects/ra2-campaign-forge'
FF=ROOT+'/_r160/facts_floors.py'
BAK=ROOT+'/R17_LEAD_BASELINE/facts_floors.py.before_r209s10_fi_20261129_080638.bak'
db=open(BAK,'rb').read()
print('backup bytes',len(db),'sha',hashlib.sha256(db).hexdigest()[:16])
lines=db.decode('utf-8').split('\n')
for i,l in enumerate(lines):
    if l.startswith('EXPECT_CUR') or l.startswith('TOTAL_BYTES') or l.startswith('CUR_SHA256'):
        print(i+1,repr(l))
