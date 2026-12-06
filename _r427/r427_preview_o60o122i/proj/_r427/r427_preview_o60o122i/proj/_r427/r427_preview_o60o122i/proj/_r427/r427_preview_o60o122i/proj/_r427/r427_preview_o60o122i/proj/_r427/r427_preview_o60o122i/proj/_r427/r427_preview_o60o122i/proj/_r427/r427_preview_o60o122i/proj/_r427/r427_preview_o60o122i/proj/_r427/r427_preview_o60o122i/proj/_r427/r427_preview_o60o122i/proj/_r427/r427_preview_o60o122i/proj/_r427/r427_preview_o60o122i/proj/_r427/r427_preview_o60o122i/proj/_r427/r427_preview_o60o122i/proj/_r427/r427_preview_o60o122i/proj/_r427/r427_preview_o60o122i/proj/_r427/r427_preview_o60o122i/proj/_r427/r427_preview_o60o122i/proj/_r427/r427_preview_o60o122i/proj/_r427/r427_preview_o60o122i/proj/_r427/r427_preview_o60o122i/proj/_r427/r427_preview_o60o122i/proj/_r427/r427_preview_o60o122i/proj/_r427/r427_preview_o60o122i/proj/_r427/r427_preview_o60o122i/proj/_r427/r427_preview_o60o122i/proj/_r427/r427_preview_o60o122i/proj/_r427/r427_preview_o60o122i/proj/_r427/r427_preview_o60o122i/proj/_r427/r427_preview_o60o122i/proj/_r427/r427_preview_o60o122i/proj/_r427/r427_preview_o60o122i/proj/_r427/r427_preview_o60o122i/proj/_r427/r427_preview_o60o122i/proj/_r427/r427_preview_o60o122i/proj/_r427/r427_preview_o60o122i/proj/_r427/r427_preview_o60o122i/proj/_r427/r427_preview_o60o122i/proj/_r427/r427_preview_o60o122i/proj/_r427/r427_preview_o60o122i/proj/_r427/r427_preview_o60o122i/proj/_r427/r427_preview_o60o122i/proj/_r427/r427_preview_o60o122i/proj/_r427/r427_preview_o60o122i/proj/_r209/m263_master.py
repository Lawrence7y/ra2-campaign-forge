# -*- coding: utf-8 -*-
"""R209S18 m263：重钉 MASTER_SHA256（用与 facts_floors 完全相同的规范化口径复算）"""
import os,re,hashlib,sys
ROOT='/home/t628/projects/ra2-campaign-forge'
P=os.path.join(ROOT,'_r160','facts_floors.py')
BK=os.path.join(ROOT,'lead','R17_LEAD_BASELINE','facts_floors.py.before_r209_s18_master.bak')
src=open(P,encoding='utf-8').read()
# 导入模块常量（exec 到独立命名空间，不跑门禁主体）
ns={}
head=src.split("fails = []")[0]
ns['__file__']=P
ns['__name__']='facts_floors_head'
exec(compile(head,'facts_floors.head','exec'),ns)
def canon_g(d):   return '\n'.join("    '%s': '%s'," % (k, d[k]) for k in sorted(d))
def canon_f(d):   return '\n'.join("    '%s': (%d, %d)," % (k, d[k][0], d[k][1]) for k in sorted(d))
def canon_e(d):   return '\n'.join("    '%s': [%s]," % (k, ', '.join("'%s'" % x for x in d[k])) for k in sorted(d))
def canon_eb(d):  return '\n'.join("    '%s': %d," % (k, d[k]) for k in sorted(d))
def canon_l(d):   return '\n'.join("    '%s': %d," % (k, d[k]) for k in sorted(d))
master=hashlib.sha256(('\n'.join([ns['CUR_SHA256'], str(ns['TOTAL_BYTES']), canon_g(ns['GRADES']), canon_f(ns['FLOORS']),
        canon_e(ns['EVID']), canon_eb(ns['EVIDB']), canon_l(ns['LOST']),
        str(ns['ITEMS']), str(ns['UNIQ']), str(ns['LOST_ITEMS']), str(ns['LOST_UNIQ'])])).encode()).hexdigest()
old=ns['MASTER_SHA256']
print('master 复算 = %s'%master)
print('现钉      = %s'%old)
assert master!=old
src2=src.replace("MASTER_SHA256 = '%s'"%old, "MASTER_SHA256 = '%s'"%master,1)
assert src2!=src
with open(BK,'xb') as f: f.write(src.encode())
with open(P,'w',encoding='utf-8',newline='') as f: f.write(src2)
assert open(P,encoding='utf-8').read()==src2
print('MASTER %s -> %s'%(old[:16],master[:16]))
