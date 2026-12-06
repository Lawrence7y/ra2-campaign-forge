#!/usr/bin/env python3
# R435 write recovery: finish remaining writes from partially applied state with wx backups.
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
# Verify partially applied state
r14p=R14+'/R14_COMMON.md'
r14=rb(r14p).decode('utf-8')
assert cr(r14.encode())==1081 and r14.count('## 2.723')==1
j=r14.find('## 2.722'); k=r14.find('## 2.723')
assert 0<=j<k
floor722=len(r14[j:k].rstrip('\n').encode('utf-8'))
assert floor722==2254, floor722
print('FLOOR722',floor722)
bp=R14+'/STATUS_BOARD.md'
assert rb(bp).count(b'\n')==249 and cr(rb(bp))==0
# gate re-pin
gp=R14+'/check_disc.py'
oldg=rb(gp)
# Only back up when a byte change will follow; computed below.
g=oldg.decode('utf-8')
g2=re.sub(r'(\n    722:\s*)\d+(,?\n)',lambda m:m.group(1)+str(floor722)+m.group(2),g)
assert g2.count('    722:')==1
mm=re.search(r'C16_FLOORS = \{\n(.*?)\n\}',g2,re.S); assert mm
tbl={}
for line in mm.group(1).split('\n'):
    m2=re.match(r'\s+(\d+):\s*(\d+),?',line)
    if m2: tbl[int(m2.group(1))]=int(m2.group(2))
assert len(tbl)==709 and tbl[722]==floor722, (len(tbl),tbl.get(722))
norm='\n'.join('%d:%d'%(k,tbl[k]) for k in sorted(tbl))
newsha=hashlib.sha256(norm.encode('utf-8')).hexdigest()
g3=re.sub(r"C16_FLOORS_SHA256 = '[0-9a-f]{64}'",lambda m:"C16_FLOORS_SHA256 = '"+newsha+"'",g2)
if g3==g2:
    print('GATE_SHA_ALREADY_OK', newsha)
else:
    with io.open(gp,'wb') as f: f.write(g3.encode('utf-8'))
assert rb(gp)==g3.encode('utf-8')
print('GATE cr',cr(rb(gp)),'sha',sha(rb(gp))[:16],'NEWSHA',newsha)
# remaining three files
append('ADD_LED',ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md','section_ledger.md',337)
append('ADD_LOCK',ROOT+'/lead/LEAD_LOCK','section_lock.md',137)
append('ADD_BOARD',bp,'section_board.md',0)
for p,e in [(r14p,1081),(ROOT+'/lead/LEAD_LOCK',137),
            (ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md',337),(bp,0),(R14+'/BOARD_ARCHIVE.md',2952)]:
    d=rb(p); assert cr(d)==e,(p,cr(d),e)
    print('FINAL',os.path.basename(p),'cr',cr(d),'expect',e,'lines',d.count(b'\n'))
assert rb(bp).count(b'\n')<=300
print('ALL DONE')
