#!/usr/bin/env python3
# R436 write discipline: wx backups + sha/CR assertions + one-shot writes + readback + C16 re-pin.
import io, os, hashlib, re, datetime, sys
ROOT='/home/t628/projects/ra2-campaign-forge'
R14=ROOT+'/lead/next_re_20261117_r14'
BK=ROOT+'/R17_LEAD_BASELINE'
R436=ROOT+'/_r436'
ts=datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
def rb(p): return io.open(p,'rb').read()
def cr(b): return b.count(b'\r')
def sha(b): return hashlib.sha256(b).hexdigest()
def bak(tag,p,b):
    fp=os.path.join(BK,'%s_R436%s_%s.bak'%(ts,tag,sha(b)[:12]))
    with io.open(fp,'xb') as f: f.write(b)
    assert rb(fp)==b
    print('BAK',os.path.basename(fp))
def append(tag,p,section_path,expect_cr):
    old=rb(p)
    assert cr(old)==expect_cr,(tag,'cr',cr(old))
    sec=rb(R436+'/'+section_path)
    assert b'\r' not in sec, tag
    assert not old.endswith(b'\n\n'), tag
    new=old+sec
    bak(tag,p,old)
    with io.open(p,'wb') as f: f.write(new)
    assert rb(p)==new
    print('WRITE',tag,'cr',cr(new),'sha',sha(new)[:16])
# 1) R14 section
append('ADD_R14',R14+'/R14_COMMON.md','section_2.724.md',1081)
# 2) C16 floor724 from previous 2.723 section (start of header to EOF before append)
r14=rb(R14+'/R14_COMMON.md').decode('utf-8')
j=r14.find('## 2.723'); assert j>=0
floor724=len(r14[j:].rstrip('\n').encode('utf-8'))
assert floor724==2688, floor724
print('FLOOR724',floor724)
# 3) gate re-pin: add floor724, recompute table sha
gp=R14+'/check_disc.py'
oldg=rb(gp); bak('ADD_GATE',gp,oldg)
g=oldg.decode('utf-8')
mm=re.search(r'C16_FLOORS = \{\n(.*?)\n\}',g,re.S); assert mm
tbl={}
for line in mm.group(1).split('\n'):
    m2=re.match(r'\s+(\d+):\s*(\d+),?',line)
    if m2: tbl[int(m2.group(1))]=int(m2.group(2))
assert len(tbl)==710 and 723 in tbl and 724 not in tbl, (len(tbl),723 in tbl,724 in tbl)
tbl[724]=floor724
assert len(tbl)==711
newtbl='\n'.join('    %d: %d,'%(k,tbl[k]) for k in sorted(tbl))
g2=g[:mm.start(1)]+newtbl+g[mm.end(1):]
assert g2.count('724:')>=1
norm='\n'.join('%d:%d'%(k,tbl[k]) for k in sorted(tbl))
newsha=hashlib.sha256(norm.encode('utf-8')).hexdigest()
g3=re.sub(r"C16_FLOORS_SHA256 = '[0-9a-f]{64}'",lambda m:"C16_FLOORS_SHA256 = '"+newsha+"'",g2)
assert g3!=g2
with io.open(gp,'wb') as f: f.write(g3.encode('utf-8'))
assert rb(gp)==g3.encode('utf-8')
print('GATE cr',cr(g3.encode()),'sha',sha(g3.encode())[:16],'NEWSHA',newsha)
# 4) other three invariant files
append('ADD_LED',ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md','section_ledger.md',337)
append('ADD_LOCK',ROOT+'/lead/LEAD_LOCK','section_lock.md',137)
append('ADD_BOARD',R14+'/STATUS_BOARD.md','section_board.md',0)
# 5) final CR/line assertions
for p,e in [(R14+'/R14_COMMON.md',1081),(ROOT+'/lead/LEAD_LOCK',137),
            (ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md',337),(R14+'/STATUS_BOARD.md',0),(R14+'/BOARD_ARCHIVE.md',2952)]:
    d=rb(p)
    assert cr(d)==e,(p,cr(d),e)
    print('FINAL',os.path.basename(p),'cr',cr(d),'expect',e,'lines',d.count(b'\n'))
assert rb(R14+'/STATUS_BOARD.md').count(b'\n')<=300
print('ALL DONE')
