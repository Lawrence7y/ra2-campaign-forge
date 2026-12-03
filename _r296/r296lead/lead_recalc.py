"""R296 lead independent recalculation: six Initializer vfuncs and 0x5d7590.
All numbers come from insn.tsv / symbols.json / PE raw bytes; no worker output used.
"""
import json, re, sys, hashlib, struct, os, time
ROOT='/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT+'/_r293')
from lib293 import Corpus, Strings, fbody
C=Corpus(); S=Strings()
EXE=ROOT+'/ra2bench/gamemd.exe'; TSV=ROOT+'/_r281_lead/insn.tsv'; SYM=ROOT+'/out/reverse/symbols.json'
def sha(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
        for b in iter(lambda:f.read(1<<20),b''): h.update(b)
    return h.hexdigest()
def hx(v):
    try: return int(str(v),16)
    except Exception: return None
sym=json.load(open(SYM)); classes=sym['classes']
VT=[0x7eeebc,0x7eeeb0,0x7eeea4,0x7eee98,0x7eee8c,0x7eee80]
print('SHA exe',sha(EXE),'tsv',sha(TSV),'sym',sha(SYM))
print('== six vtable classes ==')
rows=[]
for va in VT:
    hits=[(k,v) for k,v in classes.items() if hx(v.get('vtable_va'))==va]
    assert len(hits)==1,(hex(va),len(hits))
    k,v=hits[0]; vf=[int(x,16) for x in v['vfuncs']]
    assert len(vf)==2,(k,vf)
    rows.append((va,k,vf,v.get('bases')))
    print(hex(va),k,[hex(x) for x in vf],v.get('bases'))
assert len(set(r[2][1] for r in rows))==6
print('slot1 all distinct PASS')
print('== slot1 function bodies ==')
WR_RE=re.compile(r'^dword ptr \[([a-z]+)(?: \+ (0x[0-9a-f]+))?\],')
BW_RE=re.compile(r'^byte ptr \[([a-z]+)(?: \+ (0x[0-9a-f]+))?\],')
for va,k,vf,bases in rows:
    fb=fbody(C,vf[1]); calls=[int(x[3],16) for x in fb if x[2]=='call' and re.match(r'^0x[0-9a-f]+$',x[3])]
    ij=[(x[0],x[1],x[3]) for x in fb if x[2].startswith('call') and x[3].startswith('dword ptr')]
    jmps=set(int(x[3],16) for x in fb if x[2]=='jmp' and re.match(r'^0x[0-9a-f]+$',x[3]))
    rets=[x[0] for x in fb if x[2].startswith('ret')]
    writes=[]
    for a,bs,mn,op in fb:
        if mn!='mov': continue
        m=WR_RE.match(op) or BW_RE.match(op)
        if m: writes.append((hex(a),bs,m.group(1),m.group(2),op))
    print('SLOT1',hex(vf[1]),k.split('@V')[-1].split('@@')[0],'ins',len(fb),'rets',[hex(x) for x in rets],
          'calls',len(calls),'uniq_calls',len(set(calls)),'indirect',len(ij),'jmp_targets',[hex(x) for x in sorted(jmps)])
    print('  entry',[x[1] for x in fb if x[0]==vf[1]],'writes',len(writes),'offsets',sorted(set(w[3] for w in writes)))
    for w in writes[:20]: print('   W',w)
print('== 0x5d7590 body ==')
fb=fbody(C,0x5d7590)
print('ins',len(fb),'first',[(hex(x[0]),x[1],x[2],x[3]) for x in fb[:3]],'last',[(hex(x[0]),x[1],x[2],x[3]) for x in fb[-3:]])
dc=[(x[0],x[1],x[3]) for x in fb if x[2].startswith('call') and x[3].startswith('dword ptr')]
print('indirect calls',[(hex(a),bs,op) for a,bs,op in dc])
for a,bs,op in dc:
    i=C.a2i[a]; print(' ctx',[(hex(x[0]),x[2],x[3]) for x in C.ins[max(0,i-6):i+1]])
globals_=[0xabfda0,0xabfda4,0xabfda8,0xabfdac,0xabfdad,0xabfdb0,0xabfdb4,0xabfd70]
for g in globals_:
    hits=[(hex(x[0]),x[1],x[2],x[3]) for x in fb if re.search(r'\[0x%06x\]'%g,x[3])]
    print('GLOBAL',hex(g),'hits',len(hits),hits[:10])
callers=C.callers(0x5d7590)
print('callers of 0x5d7590',len(callers),[hex(x) for x in callers])
print('expected six',[hex(r[2][1]) for r in rows])
print('== raw byte check for indirect call 0x5d79d0 ==')
a=0x5d79d0; rec=C.at(a); print('TSV',rec)
o=S.off(a); print('fileoff',o,'raw',S.data[o:o+len(rec[1])].hex(),'match',S.data[o:o+len(rec[1])].hex()==rec[1].lower())
print('=== DONE ===')
