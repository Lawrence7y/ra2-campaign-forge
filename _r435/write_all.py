#!/usr/bin/env python3
# R435 write discipline: wx backups + sha/CR assertions + one-shot writes + readback.
import io, os, hashlib, re, datetime, sys
ROOT='/home/t628/projects/ra2-campaign-forge'
R14=ROOT+'/lead/next_re_20261117_r14'
BK=ROOT+'/R17_LEAD_BASELINE'
R435=ROOT+'/_r435'
ts=datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
def rb(p): return io.open(p,'rb').read()
def cr(b): return b.count(b'\r')
def sha(b): return hashlib.sha256(b).hexdigest()
def bak(tag,p,b):
    fp=os.path.join(BK,'%s_R435%s_%s.bak'%(ts,tag,sha(b)[:12]))
    with io.open(fp,'xb') as f: f.write(b)
    assert rb(fp)==b
    print('BAK',os.path.basename(fp))
def append(tag,p,section_path,expect_cr):
    old=rb(p)
    assert cr(old)==expect_cr,(tag,'cr',cr(old))
    sec=rb(R435+'/'+section_path)
    assert b'\r' not in sec, tag
    assert not old.endswith(b'\n\n'), tag
    new=old+sec
    bak(tag,p,old)
    with io.open(p,'wb') as f: f.write(new)
    assert rb(p)==new
    print('WRITE',tag,'cr',cr(new),'sha',sha(new)[:16])
# 0) board archive first: move earliest two sections R384/R385 from board to archive.
bp=R14+'/STATUS_BOARD.md'; ap=R14+'/BOARD_ARCHIVE.md'
oldb=rb(bp); olda=rb(ap)
assert cr(oldb)==0 and cr(olda)==2952 and oldb.count(b'\n')==264
m1=re.search(rb'(?m)^## R384\b',oldb); m2=re.search(rb'(?m)^## R385\b',oldb); m3=re.search(rb'(?m)^## R386\b',oldb)
assert m1 and m2 and m3 and m1.start()==0
moved=oldb[m1.start():m3.start()]
rest=oldb[m3.start():]
assert moved.count(b'## R384')==1 and moved.count(b'## R385')==1
newa=olda+moved
newb=rest
assert cr(newa)==2952 and cr(newb)==0
bak('ARCHIVE_BOARD',bp,oldb); bak('ARCHIVE_ADD',ap,olda)
with io.open(ap,'wb') as f: f.write(newa)
assert rb(ap)==newa
with io.open(bp,'wb') as f: f.write(newb)
assert rb(bp)==newb
print('ARCHIVE movelines',moved.count(b'\n'),'board',newb.count(b'\n'),'archive',newa.count(b'\n'))
# 1) R14 section
append('ADD_R14',R14+'/R14_COMMON.md','section_2.723.md',1081)
# 2) measure C16 floor722 from prior 2.722 section (header to EOF before append)
r14=rb(R14+'/R14_COMMON.md').decode('utf-8')
j=r14.find('## 2.722'); assert j>=0
floor722=len(r14[j:].rstrip('\n').encode('utf-8'))
assert floor722==2254, floor722
print('FLOOR722',floor722)
# 3) gate re-pin: update floor722 and table sha only
gp=R14+'/check_disc.py'
oldg=rb(gp); bak('ADD_GATE',gp,oldg)
g=oldg.decode('utf-8')
g2=re.sub(r'(\n    722:\s*)\d+(,?\n)',lambda m:m.group(1)+str(floor722)+m.group(2),g)
assert g2!=g and g2.count('    722:')==1
mm=re.search(r'C16_FLOORS = \{\n(.*?)\n\}',g2,re.S); assert mm
tbl={}
for line in mm.group(1).split('\n'):
    m2=re.match(r'\s+(\d+):\s*(\d+),?',line)
    if m2: tbl[int(m2.group(1))]=int(m2.group(2))
assert len(tbl)==723 and tbl[722]==floor722, (len(tbl),tbl.get(722))
norm='\n'.join('%d:%d'%(k,tbl[k]) for k in sorted(tbl))
newsha=hashlib.sha256(norm.encode('utf-8')).hexdigest()
g3=re.sub(r"C16_FLOORS_SHA256 = '[0-9a-f]{64}'",lambda m:"C16_FLOORS_SHA256 = '"+newsha+"'",g2)
assert g3!=g2
with io.open(gp,'wb') as f: f.write(g3.encode('utf-8'))
assert rb(gp)==g3.encode('utf-8')
print('GATE cr',cr(g3.encode()),'sha',sha(g3.encode())[:16],'NEWSHA',newsha)
# 4) other three invariant files
append('ADD_LED',R14+'/GOAL_THREE_TARGETS_20261018.md','section_ledger.md',337)
append('ADD_LOCK',ROOT+'/lead/LEAD_LOCK','section_lock.md',137)
append('ADD_BOARD',bp,'section_board.md',0)
# 5) final CR/line assertions
for p,e in [(R14+'/R14_COMMON.md',1081),(ROOT+'/lead/LEAD_LOCK',137),
            (R14+'/GOAL_THREE_TARGETS_20261018.md',337),(bp,0),(ap,2952)]:
    d=rb(p)
    assert cr(d)==e,(p,cr(d),e)
    print('FINAL',os.path.basename(p),'cr',cr(d),'expect',e,'lines',d.count(b'\n'))
assert rb(bp).count(b'\n')<=300
print('ALL DONE')
