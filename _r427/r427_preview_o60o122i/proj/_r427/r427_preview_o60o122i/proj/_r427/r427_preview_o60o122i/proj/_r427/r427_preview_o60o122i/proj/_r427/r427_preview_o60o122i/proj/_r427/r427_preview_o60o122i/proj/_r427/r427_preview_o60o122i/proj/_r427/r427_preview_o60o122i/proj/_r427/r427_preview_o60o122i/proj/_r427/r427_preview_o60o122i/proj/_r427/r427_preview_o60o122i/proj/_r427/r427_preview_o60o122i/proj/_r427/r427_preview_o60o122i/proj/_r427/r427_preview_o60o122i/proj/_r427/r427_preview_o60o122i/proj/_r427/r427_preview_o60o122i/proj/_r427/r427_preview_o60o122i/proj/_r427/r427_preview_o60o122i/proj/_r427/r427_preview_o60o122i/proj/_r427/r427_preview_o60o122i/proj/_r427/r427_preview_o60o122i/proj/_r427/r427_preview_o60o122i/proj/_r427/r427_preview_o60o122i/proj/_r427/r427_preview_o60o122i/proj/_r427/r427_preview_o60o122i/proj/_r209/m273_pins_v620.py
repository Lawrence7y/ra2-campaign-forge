# -*- coding: utf-8 -*-
"""R209S18 m273：全部常量重钉到 V620（facts_floors / gate_runner / check_disc / 指针）"""
import os,re,hashlib
ROOT='/home/t628/projects/ra2-campaign-forge'
TIER=os.path.join(ROOT,'lead','next_re_20261117_r14')
BAS=os.path.join(ROOT,'lead','R17_LEAD_BASELINE')
vals=open('_r209/s18_v620.txt').read().split()
SHA,BYTES,ROWS,STMTB,LIMB=vals[0],int(vals[1]),int(vals[2]),int(vals[3]),int(vals[4])
print('V620 sha=%s bytes=%d rows=%d stmtB=%d limB=%d'%(SHA,BYTES,ROWS,STMTB,LIMB))
def bak(p,tag):
    b=os.path.join(BAS,'%s.before_r209_s18_%s_20261129.bak'%(os.path.basename(p),tag))
    if os.path.exists(b): raise SystemExit('backup exists '+b)
    with open(b,'xb') as f: f.write(open(p,'rb').read())
def w(p,s,tag):
    bak(p,tag)
    with open(p,'w',encoding='utf-8',newline='') as f: f.write(s)
    assert open(p,encoding='utf-8',newline='').fetch if False else open(p,encoding='utf-8',newline='').read()==s
# 1 facts_floors
FF=os.path.join(ROOT,'_r160','facts_floors.py')
s=open(FF,encoding='utf-8').read()
s=s.replace("R17_R131_FACTINDEX_V619","R17_R131_FACTINDEX_V620",1)
s=re.sub(r"CUR_SHA256 = '[0-9a-f]{64}'","CUR_SHA256 = '%s'"%SHA,s,count=1)
s=re.sub(r"TOTAL_BYTES = \d+","TOTAL_BYTES = %d"%BYTES,s,count=1)
s=s.replace("    'F59': (4231, 1318),","    'F59': (%d, %d),"%(STMTB,LIMB),1)
assert "'F59': (%d, %d)"%(STMTB,LIMB) in s
w(FF,s,'facts_floors2')
# 重算 MASTER
ns={}; ns['__file__']=FF; ns['__name__']='ffh'
src2=open(FF,encoding='utf-8').read()
exec(compile(src2.split("fails = []")[0],'ffh','exec'),ns)
def cg(d): return '\n'.join("    '%s': '%s'," % (k,d[k]) for k in sorted(d))
def cf(d): return '\n'.join("    '%s': (%d, %d)," % (k,d[k][0],d[k][1]) for k in sorted(d))
def ce(d): return '\n'.join("    '%s': [%s]," % (k,', '.join("'%s'"%x for x in d[k])) for k in sorted(d))
def ceb(d): return '\n'.join("    '%s': %d," % (k,d[k]) for k in sorted(d))
master=hashlib.sha256(('\n'.join([ns['CUR_SHA256'],str(ns['TOTAL_BYTES']),cg(ns['GRADES']),cf(ns['FLOORS']),
  ce(ns['EVID']),ceb(ns['EVIDB']),ceb(ns['LOST']),str(ns['ITEMS']),str(ns['UNIQ']),
  str(ns['LOST_ITEMS']),str(ns['LOST_UNIQ'])])).encode()).hexdigest()
old=ns['MASTER_SHA256']
if master!=old:
    s=src2.replace("MASTER_SHA256 = '%s'"%old,"MASTER_SHA256 = '%s'"%master,1)
    w(FF,s,'facts_floors_master2')
    print('MASTER %s -> %s'%(old[:16],master[:16]))
# 2 gate_runner
GR=os.path.join(ROOT,'_r161','gate_runner.py')
s=open(GR,encoding='utf-8').read()
assert s.count('R17_R131_FACTINDEX_V619')==1
w(GR,s.replace('R17_R131_FACTINDEX_V619','R17_R131_FACTINDEX_V620',1),'gate_runner2')
print('gate_runner V619 -> V620')
# 3 指针
PT=os.path.join(TIER,'FACT_INDEX_CURRENT.md')
s=open(PT,encoding='utf-8',newline='').read()
s=s.replace('R17_R131_FACTINDEX_V619','R17_R131_FACTINDEX_V620')
s=re.sub(r'\| sha256 \| [0-9a-f]{64} \|','| sha256 | %s |'%SHA,s,count=1)
s=re.sub(r'\| 字节数 \| \d+ \|','| 字节数 | %d |'%BYTES,s,count=1)
s=re.sub(r'\| 行数 \| \d+（1 表头 \+ \d+ 数据行） \|','| 行数 | %d（1 表头 + %d 数据行） |'%(ROWS+1,ROWS),s,count=1)
s=s.replace('| 声明轮次 | R209S18（V619） |','| 声明轮次 | R209S18 订正版（V620，采纳审计 #672） |',1)
w(PT,s,'pointer2')
print('指针 -> V620')
