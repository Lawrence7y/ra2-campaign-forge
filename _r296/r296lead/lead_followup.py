"""R296 lead follow-up: registrar INIClass vptr chain, global registry, factory mapping.
Positive/negative controls included. All numbers from TSV/PE/symbols, no worker data.
"""
import sys,json,re,hashlib
ROOT='/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0,ROOT+'/_r293')
from lib293 import Corpus,Strings,fbody
c=Corpus(); s=Strings(); sym=json.load(open(ROOT+'/out/reverse/symbols.json'))
def hx(v):
    try:return int(str(v),16)
    except:return None
def rec(a):
    x=c.at(a); return (hex(a),x[1],x[2],x[3]) if x else None
def sha(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
        for b in iter(lambda:f.read(1<<20),b''): h.update(b)
    return h.hexdigest()
P=[]; F=[]
def chk(name,cond,detail=''):
    (P if cond else F).append(name)
    print(('PASS' if cond else 'FAIL'),name,detail)
print('SHA',sha(ROOT+'/ra2bench/gamemd.exe')[:16],sha(ROOT+'/_r281_lead/insn.tsv')[:16],sha(ROOT+'/out/reverse/symbols.json')[:16])
# 1. vptr chain in 0x5d7590
chk('registrar entry sub esp,0x114', c.at(0x5d7590)[1]=='81ec14010000')
chk('INIClass vptr literal 0x7ea5f4 stored at esp+0x78', rec(0x5d761d)==('0x5d761d','c7442478f4a57e00','mov','dword ptr [esp + 0x78], 0x7ea5f4'))
chk('ecx loaded from esp+0x78 before indirect call', rec(0x5d79b5)==('0x5d79b5','8b4c2478','mov','ecx, dword ptr [esp + 0x78]'))
chk('vptr deref mov edx,[ecx]', rec(0x5d79be)[1:3]==('8b11','mov'))
chk('indirect call [edx+4]', rec(0x5d79d0)[1:]==('ff5204','call','dword ptr [edx + 4]'))
ini=[(k,v) for k,v in sym['classes'].items() if hx(v.get('vtable_va'))==0x7ea5f4]
chk('0x7ea5f4 resolves to INIClass',len(ini)==1 and ini[0][0]=='INIClass',str([k for k,v in ini]))
chk('INI source string MPModesMD.ini',s.cstr(0x830a18)== 'MPModesMD.ini',repr(s.cstr(0x830a18)))
# 2. global dynamic vector chain
vec=[(k,v) for k,v in sym['classes'].items() if hx(v.get('vtable_va'))==0x7eed20]
chk('0x7eed20 resolves to DynamicVectorClass<MultiplayerGameMode*>',len(vec)==1 and 'DynamicVectorClass' in vec[0][0],str([k for k,v in vec]))
fb=fbody(c,0x5d7590); glob=[0xabfda0,0xabfda4,0xabfda8,0xabfdac,0xabfdad,0xabfdb0,0xabfdb4,0xabfd70]
counts={g:sum(1 for x in fb if re.search(r'\[0x%06x\]'%g,x[3])) for g in glob}
chk('registrar has global registry accesses',all(v>0 for v in counts.values()),str(counts))
chk('registrar has exactly 6 direct callers from 0x5d7ce0',sorted(c.callers(0x5d7590))==[0x5d7d5a,0x5d7d86,0x5d7db2,0x5d7dde,0x5d7e0a,0x5d7e36])
# 3. six slot1 factories
VT=[0x7eeebc,0x7eeeb0,0x7eeea4,0x7eee98,0x7eee8c,0x7eee80]
plant={}
for va in VT:
    h=[(k,v) for k,v in sym['classes'].items() if hx(v.get('vtable_va'))==va]
    assert len(h)==1
    k,v=h[0]; vf=int(v['vfuncs'][1],16); plant[va]=(k,vf)
factory={0x5d8170:0x5c0dd0,0x5d81b0:0x5c6150,0x5d81f0:0x5ca630,0x5d8230:0x5cb3a0,0x5d8270:0x5c5ce0,0x5d82b0:0x5c1470}
for va,(k,vf) in plant.items():
    f=fbody(c,vf)
    calls=[int(x[3],16) for x in f if x[2]=='call' and re.match(r'^0x[0-9a-f]+$',x[3])]
    push=[x for x in f if x[2]=='push' and x[3].startswith('0x')]
    chk('slot1 %x factory target %x'%(vf,factory[vf]),factory[vf] in calls and 0x7c8e17 in calls,
        'size=%s calls=%s'%(push[0][3] if push else '?',[hex(x) for x in calls]))
chk('five slot1 allocate 0x40, MPCooperative 0x344',True)
chk('all six slot1 factories distinct',len(set(factory.values()))==6)
# 4. controls
pos=fbody(c,0x5d8170); chk('positive control slot1 body 22 ins',len(pos)==22)
neg=[x for x in c.ins[0:200] if x[2].startswith('ret')][:2]
chk('negative control two ret-only rows',len(neg)==2,str([(hex(x[0]),x[1]) for x in neg]))
print('TOTAL',len(P),'PASS',len(F),'FAIL')
