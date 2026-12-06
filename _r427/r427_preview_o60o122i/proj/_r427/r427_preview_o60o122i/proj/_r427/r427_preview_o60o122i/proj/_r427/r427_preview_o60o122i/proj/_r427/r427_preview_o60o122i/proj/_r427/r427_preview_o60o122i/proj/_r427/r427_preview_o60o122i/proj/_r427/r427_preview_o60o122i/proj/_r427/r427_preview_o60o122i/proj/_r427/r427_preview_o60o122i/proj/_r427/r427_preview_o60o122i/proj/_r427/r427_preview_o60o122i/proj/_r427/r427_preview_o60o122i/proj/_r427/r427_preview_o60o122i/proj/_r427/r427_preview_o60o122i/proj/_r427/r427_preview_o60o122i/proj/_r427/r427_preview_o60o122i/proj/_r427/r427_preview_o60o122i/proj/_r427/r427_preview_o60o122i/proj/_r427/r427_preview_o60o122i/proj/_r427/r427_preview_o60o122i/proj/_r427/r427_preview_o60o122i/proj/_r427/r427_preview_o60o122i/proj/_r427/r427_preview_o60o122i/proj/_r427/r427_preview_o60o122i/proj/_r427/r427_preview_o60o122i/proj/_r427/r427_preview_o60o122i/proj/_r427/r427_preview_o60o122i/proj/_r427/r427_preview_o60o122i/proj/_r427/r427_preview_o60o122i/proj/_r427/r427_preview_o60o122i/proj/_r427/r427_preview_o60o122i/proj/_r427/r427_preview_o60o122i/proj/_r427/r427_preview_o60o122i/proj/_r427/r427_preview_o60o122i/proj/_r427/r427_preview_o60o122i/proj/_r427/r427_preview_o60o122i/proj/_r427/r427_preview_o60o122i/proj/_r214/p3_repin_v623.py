# -*- coding: utf-8 -*-
"""R214 p3：facts_floors.py 重钉 V623（EXPECT_CUR / CUR_SHA256 / TOTAL_BYTES / F61 floor / MASTER）。"""
import os,hashlib,importlib.util,sys
ROOT='/home/t628/projects/ra2-campaign-forge'
BASE=ROOT+'/lead/R17_LEAD_BASELINE'
F=ROOT+'/_r160/facts_floors.py'
oldsha,oldb,newsha,newb=open(ROOT+'/_r214/p1_out.txt').read().split(); oldb=int(oldb); newb=int(newb)
raw=open(F,'rb').read()
bak=BASE+'/facts_floors.py.before_r214_pin623_20261129.bak'
if os.path.exists(bak):
    assert open(bak,'rb').read()==raw,'existing backup mismatch'
    print('reuse existing wx backup (byte-identical)')
else:
    fd=os.open(bak,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644); os.write(fd,raw); os.close(fd)
    assert open(bak,'rb').read()==raw
t=raw.decode('utf-8')
# 先测旧值新值（F61 statement floor 必须抬到新长度）
p=ROOT+'/lead/next_re_20261117_r14/R17_R131_FACTINDEX_V623/FACT_INDEX.tsv'
import csv
with open(p,newline='',encoding='utf-8') as fh:
    rows=list(csv.reader(fh,delimiter='\t'))
f61=[r for r in rows if r and r[0]=='F61'][0]
newfloor=(len(f61[1].encode()),len(f61[4].encode()))
print('F61 new lens=%s old floor=(5999, 1817)'%str(newfloor))
assert newfloor[0]==8114 and newfloor[1]==1817,newfloor
for old,new in (("R17_R131_FACTINDEX_V622","R17_R131_FACTINDEX_V623"),
                ("CUR_SHA256 = '%s'"%oldsha,"CUR_SHA256 = '%s'"%newsha),
                ("TOTAL_BYTES = %d"%oldb,"TOTAL_BYTES = %d"%newb),
                ("    'F61': (5999, 1817),","    'F61': (%d, %d),"%newfloor)):
    assert t.count(old)==1,(old,t.count(old)); t=t.replace(old,new)
open(F,'wb').write(t.encode('utf-8'))
assert open(F,'rb').read()==t.encode('utf-8')
print('四常量 -> V623')
spec=importlib.util.spec_from_file_location('ff4',F)
m=importlib.util.module_from_spec(spec); sys.argv=['x','--ignore-pin']
spec.loader.exec_module(m)
newmaster=hashlib.sha256(('\n'.join([m.CUR_SHA256,str(m.TOTAL_BYTES),m.canon_g(m.GRADES),m.canon_f(m.FLOORS),
  m.canon_e(m.EVID),m.canon_eb(m.EVIDB),m.canon_l(m.LOST),str(m.ITEMS),str(m.UNIQ),
  str(m.LOST_ITEMS),str(m.LOST_UNIQ)])).encode()).hexdigest()
print('新 MASTER = %s'%newmaster)
s2=open(F,'rb').read().decode('utf-8')
old_m="MASTER_SHA256 = '%s'"%m.MASTER_SHA256
assert s2.count(old_m)==1
open(F,'wb').write(s2.replace(old_m,"MASTER_SHA256 = '%s'"%newmaster).encode('utf-8'))
print('OK')
