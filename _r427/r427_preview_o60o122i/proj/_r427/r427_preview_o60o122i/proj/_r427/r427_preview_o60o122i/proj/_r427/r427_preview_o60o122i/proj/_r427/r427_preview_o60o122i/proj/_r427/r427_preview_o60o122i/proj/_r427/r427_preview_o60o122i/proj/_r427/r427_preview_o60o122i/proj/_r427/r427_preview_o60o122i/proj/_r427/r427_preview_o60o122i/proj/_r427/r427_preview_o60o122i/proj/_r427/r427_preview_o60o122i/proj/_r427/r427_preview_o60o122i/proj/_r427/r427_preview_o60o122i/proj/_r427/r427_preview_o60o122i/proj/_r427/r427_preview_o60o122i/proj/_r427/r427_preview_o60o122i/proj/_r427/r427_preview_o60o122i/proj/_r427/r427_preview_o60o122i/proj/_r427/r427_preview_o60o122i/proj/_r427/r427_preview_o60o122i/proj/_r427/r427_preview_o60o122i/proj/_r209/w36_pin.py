# -*- coding: utf-8 -*-
"""R209-s17 落盘 7/8：指针 V617->V618 + facts_floors 全表重钉 + gate_runner LEDGER 改 V618"""
import os,hashlib,re,time,shutil
ROOT='/home/t628/projects/ra2-campaign-forge'
D=ROOT+'/lead/next_re_20261117_r14'
BL=ROOT+'/R17_LEAD_BASELINE'
ts=time.strftime('%Y%m%d_%H%M%S')
NEW=D+'/R17_R131_FACTINDEX_V618/FACT_INDEX.tsv'
rb=open(NEW,'rb').read(); sha=hashlib.sha256(rb).hexdigest(); n=len(rb)
print('V618 sha=%s bytes=%d'%(sha,n))

# ---------- 1 指针文件 ----------
P=D+'/FACT_INDEX_CURRENT.md'
dp=open(P,'rb').read()
with open(BL+'/FACT_INDEX_CURRENT.md.before_r209s17_%s.bak'%ts,'xb') as f: f.write(dp)
assert dp.count(b'\r')==0
old=dp.decode('utf-8')
assert 'R17_R131_FACTINDEX_V617' in old
new=old.replace('R17_R131_FACTINDEX_V617','R17_R131_FACTINDEX_V618')
new=new.replace('5d98a176dff26618f769e19307084d0d9a898f7a51d13ee4a33c06de7826a3c4',sha)
new=new.replace('373930',str(n))
new=new.replace('行数 | 58（1 表头 + 57 数据行）','行数 | 59（1 表头 + 58 数据行）')
new=new.replace('声明轮次 | R209S16（V617）','声明轮次 | R209S17（V618）')
assert sha in new and str(n) in new
open(P,'wb').write(new.encode('utf-8'))
rp=open(P,'rb').read()
assert rp.count(b'\r')==0 and sha.encode() in rp
print('pointer OK: %d -> %d B sha=%s'%(len(dp),len(rp),hashlib.sha256(rp).hexdigest()[:16]))

# ---------- 2 facts_floors ----------
F=ROOT+'/_r160/facts_floors.py'
df=open(F,'rb').read()
with open(BL+'/facts_floors.py.before_r209s17_%s.bak'%ts,'xb') as f: f.write(df)
s=df.decode('utf-8')
assert "EXPECT_CUR = os.path.join(TIER, 'R17_R131_FACTINDEX_V617', 'FACT_INDEX.tsv')" in s
s=s.replace("R17_R131_FACTINDEX_V617","R17_R131_FACTINDEX_V618")
s=s.replace("CUR_SHA256 = '5d98a176dff26618f769e19307084d0d9a898f7a51d13ee4a33c06de7826a3c4'",
            "CUR_SHA256 = '%s'"%sha)
s=s.replace("TOTAL_BYTES = 373930","TOTAL_BYTES = %d"%n)
# GRADES 追加 F58
assert "    'F57': '[已证]',\n}" in s
s=s.replace("    'F57': '[已证]',\n}","    'F57': '[已证]',\n    'F58': '[已证]',\n}",1)
# FLOORS 追加
assert "    'F57': (984, 266),\n}" in s
st=rb.split(b'\n')[58].split(b'\t')
print('F58 col1=%d col4=%d'%(len(st[1]),len(st[4])))
s=s.replace("    'F57': (984, 266),\n}","    'F57': (984, 266),\n    'F58': (%d, %d),\n}"%(len(st[1]),len(st[4])),1)
open(F,'wb').write(s.encode('utf-8'))
rn=open(F,'rb').read()
print('facts_floors %d -> %d B'%(len(df),len(rn)))
