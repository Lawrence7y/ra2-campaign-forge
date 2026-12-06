#!/usr/bin/env python3
import io, os, hashlib, re, datetime, sys
ROOT='/home/t628/projects/ra2-campaign-forge'
R14=ROOT+'/lead/next_re_20261117_r14'
BK=ROOT+'/R17_LEAD_BASELINE'
R434=ROOT+'/_r434'
ts=datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
def rb(p): return io.open(p,'rb').read()
def cr(b): return b.count(b'\r')
def sha(b): return hashlib.sha256(b).hexdigest()
def bak(tag,p,b):
    fp=os.path.join(BK,'%s_R434%s_%s.bak'%(ts,tag,sha(b)[:12]))
    with io.open(fp,'xb') as f: f.write(b)
    assert rb(fp)==b
    print('BAK',os.path.basename(fp))
def append(tag,p,section_path,expect_cr):
    old=rb(p)
    assert cr(old)==expect_cr,(tag,'cr',cr(old))
    sec=rb(R434+'/'+section_path)
    assert b'\r' not in sec
    assert not old.endswith(b'\n\n'), tag
    new=old+sec
    bak(tag,p,old)
    with io.open(p,'wb') as f: f.write(new)
    assert rb(p)==new
    print('WRITE',tag,'cr',cr(new),'sha',sha(new)[:16])
# 1) R14 section (do first so we can measure C16 floor 722)
append('ADD_R14',R14+'/R14_COMMON.md','section_2.722.md',1081)
# 2) measure C16 floor 722: section bytes from header line to EOF, join with \n, UTF-8 bytes
r14txt=rb(R14+'/R14_COMMON.md').decode('utf-8')
i=r14txt.rfind('## 2.722')
assert i>=0
sec=r14txt[i:]
sec_lines=sec.rstrip('\n').split('\n')
floor722=len('\n'.join(sec_lines).encode('utf-8'))
print('FLOOR722',floor722)
# 3) re-pin check_disc.py: floor721 must reflect prior section 2.721 bytes; floor722 = new
# measure floor721 similarly
j=r14txt.find('## 2.721')
k=r14txt.find('## 2.722')
sec721=r14txt[j:k].rstrip('\n')
floor721=len(sec721.encode('utf-8'))
print('FLOOR721',floor721)
gp=R14+'/check_disc.py'
oldg=rb(gp)
bak('ADD_GATE',gp,oldg)
g=oldg.decode('utf-8')
# update floors 721 and 722
g2=re.sub(r'(\n    721:\s*)\d+(,?\n)',lambda m:m.group(1)+str(floor721)+m.group(2),g)
assert g2!=g
g3=re.sub(r'(\n    721:\s*'+str(floor721)+r',\n)(\})',lambda m:m.group(1)+'    722: '+str(floor722)+',\n'+m.group(2),g2)
assert g3!=g2
# recompute sha of normalized table
mm=re.search(r'C16_FLOORS = \{\n(.*?)\n\}',g3,re.S)
assert mm
tbl={}
for line in mm.group(1).split('\n'):
    m2=re.match(r'\s+(\d+):\s*(\d+),?',line)
    if m2: tbl[int(m2.group(1))]=int(m2.group(2))
norm='\n'.join('%d:%d'%(k,tbl[k]) for k in sorted(tbl))
newsha=hashlib.sha256(norm.encode('utf-8')).hexdigest()
print('NEWSHA',newsha)
g4=re.sub(r"C16_FLOORS_SHA256 = '[0-9a-f]{64}'",lambda m:"C16_FLOORS_SHA256 = '"+newsha+"'",g3)
assert g4!=g3
with io.open(gp,'wb') as f: f.write(g4.encode('utf-8'))
assert rb(gp)==g4.encode('utf-8')
print('WRITE GATE cr',cr(g4.encode()),'sha',sha(g4.encode())[:16])
# 4) other 3 invariant files
append('ADD_LED',R14+'/GOAL_THREE_TARGETS_20261018.md','section_ledger.md',337)
append('ADD_LOCK',ROOT+'/lead/LEAD_LOCK','section_lock.md',137)
append('ADD_BOARD',R14+'/STATUS_BOARD.md','section_board.md',0)
# verify CR invariants final
for p,e in [(R14+'/R14_COMMON.md',1081),(ROOT+'/lead/LEAD_LOCK',137),
            (R14+'/GOAL_THREE_TARGETS_20261018.md',337),(R14+'/STATUS_BOARD.md',0),
            (R14+'/BOARD_ARCHIVE.md',2952)]:
    d=rb(p)
    print('FINAL',os.path.basename(p),'cr',cr(d),'expect',e,'lines',len(d.split(b'\n'))-1)
    assert cr(d)==e
print('ALL DONE')
