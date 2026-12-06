# -*- coding: utf-8 -*-
"""R214 p4：gate_runner.LEDGER V622 -> V623；check_disc C16_FLOORS 纳入 §2.260。"""
import os,re,hashlib
ROOT='/home/t628/projects/ra2-campaign-forge'
TIER=ROOT+'/lead/next_re_20261117_r14'; BASE=ROOT+'/lead/R17_LEAD_BASELINE'
GR=ROOT+'/_r161/gate_runner.py'
b=open(GR,'rb').read()
bak=BASE+'/gate_runner.py.before_r214_ledger623_20261129.bak'
if os.path.exists(bak):
    print('reuse wx backup (LEDGER 已改于首个 run)' if open(bak,'rb').read()!=b else 'reuse wx backup')
else:
    fd=os.open(bak,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644); os.write(fd,b); os.close(fd); assert open(bak,'rb').read()==b
t=b.decode('utf-8')
if "'R17_R131_FACTINDEX_V623'" in t:
    print('gate_runner LEDGER 已是 V623（幂等跳过）')
else:
    old="'R17_R131_FACTINDEX_V622'"
    assert t.count(old)==1,t.count(old)
    t=t.replace(old,"'R17_R131_FACTINDEX_V623'")
    open(GR,'wb').write(t.encode('utf-8')); assert open(GR,'rb').read()==t.encode('utf-8')
    print('gate_runner LEDGER -> V623')
CD=TIER+'/check_disc.py'
# §2.260 由 p5 写入后再调用；此处只处理 C16（若尚未写入则跳过）
src=open(TIER+'/R14_COMMON.md','r',encoding='utf-8',errors='replace').read()
m=re.search(r"^## 2\.260 .*?(?=^## 2\.|\Z)",src,re.S|re.M)
if not m:
    print('SKIP C16: §2.260 尚未写入（先跑 p5）'); raise SystemExit(0)
n=len(m.group(0).encode('utf-8')); lo=int(n*0.75)
print('§2.260 bytes=%d floor=%d'%(n,lo))
ts=open(CD,'r',encoding='utf-8').read(); cb=open(CD,'rb').read()
bak2=BASE+'/check_disc.py.before_r214_c16_20261129.bak'
if os.path.exists(bak2): print('reuse wx backup2')
else:
    fd=os.open(bak2,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644); os.write(fd,cb); os.close(fd); assert open(bak2,'rb').read()==cb
blk=re.search(r'C16_FLOORS = \{\n(.*?)\n\}',ts,re.S).group(0)
pairs=re.findall(r'^    (\d+): (\d+),$',blk,re.M)
print('pins before:',len(pairs),'last:',pairs[-1])
assert not any(k=='260' for k,v in pairs)
nb=ts.replace(blk, blk.replace('\n}', '\n    260: %d,\n}'%lo))
assert nb!=ts
blk2=re.search(r'C16_FLOORS = \{\n(.*?)\n\}',nb,re.S).group(1)
pairs2=re.findall(r'^    (\d+): (\d+),$',blk2,re.M)
norm='\n'.join('%s:%s'%p for p in pairs2)
sha=hashlib.sha256(norm.encode()).hexdigest()
oldsha=re.search(r"C16_FLOORS_SHA256 = '([0-9a-f]{64})'",nb).group(1)
nb=nb.replace(oldsha,sha)
tmp=CD+'.r214tmp'; open(tmp,'w',encoding='utf-8').write(nb); os.replace(tmp,CD)
print('C16 pins=%d new sha=%s'%(len(pairs2),sha[:16]))
print('OK')
