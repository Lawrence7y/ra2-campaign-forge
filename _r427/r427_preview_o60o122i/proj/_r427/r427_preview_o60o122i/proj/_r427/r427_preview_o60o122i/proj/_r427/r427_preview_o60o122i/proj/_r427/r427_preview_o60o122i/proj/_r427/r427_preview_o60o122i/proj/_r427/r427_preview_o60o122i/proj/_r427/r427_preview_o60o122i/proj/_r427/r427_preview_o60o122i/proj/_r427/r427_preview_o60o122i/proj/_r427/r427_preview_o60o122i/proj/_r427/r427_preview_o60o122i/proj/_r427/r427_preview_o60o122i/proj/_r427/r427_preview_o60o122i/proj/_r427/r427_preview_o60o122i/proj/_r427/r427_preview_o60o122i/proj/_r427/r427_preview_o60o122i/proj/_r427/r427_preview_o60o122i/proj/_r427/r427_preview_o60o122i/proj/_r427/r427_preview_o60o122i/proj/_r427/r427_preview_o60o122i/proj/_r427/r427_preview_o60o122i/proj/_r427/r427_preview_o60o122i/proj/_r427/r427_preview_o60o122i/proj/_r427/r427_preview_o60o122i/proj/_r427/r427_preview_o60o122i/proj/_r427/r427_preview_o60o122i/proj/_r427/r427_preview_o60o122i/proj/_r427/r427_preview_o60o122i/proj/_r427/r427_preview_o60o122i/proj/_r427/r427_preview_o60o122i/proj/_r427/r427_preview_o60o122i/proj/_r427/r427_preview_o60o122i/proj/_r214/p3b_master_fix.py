# -*- coding: utf-8 -*-
"""R214 p3b：facts_floors.py MASTER 重钉（p3 在 exec_module 阶段被 D9 的 sys.exit(1) 提前终止，
故 MASTER 未写；此处只改 MASTER 一行并断言其余常量已是 V623）。"""
import os,hashlib,importlib.util,sys,io,contextlib
ROOT='/home/t628/projects/ra2-campaign-forge'
F=ROOT+'/_r160/facts_floors.py'
raw=open(F,'rb').read(); t=raw.decode('utf-8')
assert t.count("R17_R131_FACTINDEX_V623")==1
assert t.count("'F61': (8114, 1817),")==1
assert t.count('TOTAL_BYTES = 401275')==1
# 用 ast 取常量，避免执行门禁主体
import ast
mod=ast.parse(t)
consts={}
for node in mod.body:
    if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name):
        try: consts[node.targets[0].id]=ast.literal_eval(node.value)
        except Exception: pass
G,F2,E,EB,L=consts['GRADES'],consts['FLOORS'],consts['EVID'],consts['EVIDB'],consts['LOST']
def canon_g(d): return '\n'.join("    '%s': '%s',"%(k,d[k]) for k in sorted(d))
def canon_f(d): return '\n'.join("    '%s': (%d, %d),"%(k,d[k][0],d[k][1]) for k in sorted(d))
def canon_e(d): return '\n'.join("    '%s': [%s],"%(k,', '.join("'%s'"%x for x in d[k])) for k in sorted(d))
def canon_eb(d): return '\n'.join("    '%s': %d,"%(k,d[k]) for k in sorted(d))
def canon_l(d): return '\n'.join("    '%s': %d,"%(k,d[k]) for k in sorted(d))
nm=hashlib.sha256(('\n'.join([consts['CUR_SHA256'],str(consts['TOTAL_BYTES']),canon_g(G),canon_f(F2),
  canon_e(E),canon_eb(EB),canon_l(L),str(consts['ITEMS']),str(consts['UNIQ']),
  str(consts['LOST_ITEMS']),str(consts['LOST_UNIQ'])])).encode()).hexdigest()
print('recomputed MASTER=%s  pinned=%s'%(nm,consts['MASTER_SHA256']))
old="MASTER_SHA256 = '%s'"%consts['MASTER_SHA256']
assert t.count(old)==1
open(F,'wb').write(t.replace(old,"MASTER_SHA256 = '%s'"%nm).encode('utf-8'))
print('OK')
