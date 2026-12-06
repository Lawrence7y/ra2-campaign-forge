"""R250 m8: who is the BASE REGISTER at each vptr install site?
m6 attributed only 3.86% of the 1165 claim-mismatched installs to base-subobject layout.
Remaining hypothesis: the site writes the vtable onto a LOCAL (stack temporary) or onto a
pointer fetched from a stack slot, so D is a stack-frame offset with no class meaning.
Discriminating observation: mismatch sites whose base register is esp/ebp are
stack-local constructions; mismatch sites whose base register is esi/edi are object
writes and would be real counter-evidence.
Controls: (a) same register split for the MATCHED (3107) sites -- both groups must look
alike if register is uninformative; (b) the displacement histogram of mismatched sites on
esp/ebp must resemble that of ordinary stack temporaries (large, spread) not class layouts.
OOM: reuse attrib.json (no re-sweep needed) -- but the base register was NOT saved, so
re-sweep with disasm_lite 64KB blocks and record it."""
import sys, collections, json, re
R='/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0,R+'/_r244_r17/m')
from m1_common import *
import lib, pefile, capstone
EXE=R+'/ra2bench/gamemd.exe'
pe=pefile.PE(EXE,fast_load=True)
SEC=[(s.Name.rstrip(b'\0').decode(),0x400000+s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
data=open(EXE,'rb').read()
_,tva,tvs,tpr,tsr=[x for x in SEC if x[0]=='.text'][0]
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
claim=collections.defaultdict(set)
for c,vs in VTS.items():
    for v in vs: claim[v].add(COLS[c]['mdisp'])
VT=set(claim)
REG=('eax','ebx','ecx','edx','esi','edi','ebp','esp')
RX=re.compile(r'dword ptr \[(\w+)(?:\s*\+\s*(0x[0-9a-f]+|\d+))?\]$')
CH=0x10000; sites=[]
for base in range(tva,tva+tvs,CH):
    off=tpr+(base-tva)
    for a,s,mn,ops in md.disasm_lite(data[off:off+CH], base):
        if mn!='mov' or ', 0x' not in ops: continue
        try: imm=int(ops.rsplit(', ',1)[1],16)
        except ValueError: continue
        if imm not in VT: continue
        m=RX.match(ops.rsplit(', ',1)[0])
        if not m: continue
        sites.append((a,imm,m.group(1),int(m.group(2),0) if m.group(2) else 0))
print('single-base install sites %d'%len(sites))
def grp(sub,label):
    reg=collections.Counter(s[2] for s in sub)
    D=collections.Counter(s[3] for s in sub)
    n=len(sub)
    sp=reg.get('esp',0)+reg.get('ebp',0)
    print('%-22s n=%5d  esp+ebp %5d (%.1f%%)  esi+edi %4d (%.1f%%)  eax/ecx/edx %4d (%.1f%%)  ebx %d'
       %(label,n,sp,100.0*sp/n,reg.get('esi',0)+reg.get('edi',0),
         100.0*(reg.get('esi',0)+reg.get('edi',0))/n,
         reg.get('eax',0)+reg.get('ecx',0)+reg.get('edx',0),
         100.0*(reg.get('eax',0)+reg.get('ecx',0)+reg.get('edx',0))/n,reg.get('ebx',0)))
    print('     reg full:',dict(reg.most_common()))
    print('     D top8:',[(hex(k),v) for k,v in D.most_common(8)])
    return reg,D
mis=[s for s in sites if s[3] not in claim[s[1]]]
mat=[s for s in sites if s[3] in claim[s[1]]]
grp(mis,'MISMATCH')
grp(mat,'MATCH')
# attribute by register: for esi/edi subset, how many are explained by base layout?
recs_by_ptd=collections.defaultdict(list)
for td in P:
    for r in P[td]['recs']:
        if r['ptd']: recs_by_ptd[r['ptd']].append((td,r['mdisp'] or 0))
vtoff={}
for c,vs in VTS.items():
    for v in vs: vtoff[v]=(COLS[c]['td'],COLS[c]['mdisp'])
obj=[s for s in mis if s[2] in ('esi','edi','eax','ebx','ecx','edx')]
stk=[s for s in mis if s[2] in ('esp','ebp')]
print('\nMISMATCH split: object-reg %d (%.1f%%)  stack-reg %d (%.1f%%)'
      %(len(obj),100.0*len(obj)/len(mis),len(stk),100.0*len(stk)/len(mis)))
def basehit(sub,label,pairs):
    hit=0
    for a,imm,r,d in sub:
        td=vtoff[imm][0]
        if any(md_==d for _,md_ in pairs.get(td,())): hit+=1
    print('   %-28s base-subobject hit %d / %d = %.1f%%'%(label,hit,len(sub),100.0*hit/max(1,len(sub))))
basehit(obj,'obj-reg',recs_by_ptd)
basehit(stk,'stack-reg',recs_by_ptd)
O=collections.Counter(s[3] for s in obj)
S=collections.Counter(s[3] for s in stk)
print('obj-reg D top10:',[(hex(k),v) for k,v in O.most_common(10)])
print('stk-reg D top10:',[(hex(k),v) for k,v in S.most_common(10)])
json.dump(dict(sites=sites),open('regattr.json','w'))
print('wrote regattr.json (%d sites)'%len(sites))
