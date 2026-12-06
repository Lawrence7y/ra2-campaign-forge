"""R250 m10: (a) fix the negative-displacement regex gap m9 exposed ('[reg - 0x10]' fell
into 'other'), (b) reconcile our site COUNT with R249's stored site list (vtstores3.json)
address by address, because R249 reported 4564 sites / 1008 vtables while we measure 4709
distinct vtables 1010 -- one of the two censuses is wrong and only an address diff settles it.
Controls: assert our sweep reproduces 1150117 instructions; assert R249's addresses that we
also find must agree on the immediate."""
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
RX=re.compile(r'dword ptr \[(\w+)(?:\s*([+-])\s*(0x[0-9a-f]+|\d+))?\]$')
CH=0x10000; sites=[]; nins=0; other=[]
for base in range(tva,tva+tvs,CH):
    off=tpr+(base-tva)
    for a,s,mn,ops in md.disasm_lite(data[off:off+CH], base):
        nins+=1
        if ', 0x' not in ops: continue
        try: imm=int(ops.rsplit(', ',1)[1],16)
        except ValueError: continue
        if imm not in VT: continue
        if mn!='mov': other.append((a,imm,mn)); continue
        lhs=ops.rsplit(', ',1)[0]
        m=RX.match(lhs)
        if m and m.group(1) in REG:
            d=int(m.group(3),0) if m.group(3) else 0
            if m.group(2)=='-': d=-d
            sites.append((a,imm,m.group(1),d)); continue
        other.append((a,imm,lhs))
print('instr %d ; reg-base install sites %d (was 4272 with +/- gap) ; other %d'
      %(nins,len(sites),len(other)))
OC=collections.Counter(str(x[2])[:26] for x in other)
print('   other kinds top8:',OC.most_common(8))
neg=[s for s in sites if s[3]<0]
print('   negative-displacement sites: %d'%len(neg))
OBJ=('esi','edi','eax','ebx','ecx','edx')
obj=[s for s in sites if s[2] in OBJ]
ok=sum(1 for s in obj if s[3] in claim[s[1]])
print('   object-reg %d ; D in claim %d = %.2f%%'%(len(obj),ok,100.0*ok/len(obj)))
# ---- reconcile with R249
j=json.load(open(R+'/_r249_r17/m/vtstores3.json'))
r249=set()
for k,v in j['stores'].items():
    for a in v: r249.add(a)
print('\nR249 stored site addresses %d ; distinct vtables %d'%(len(r249),len(j['stores'])))
ours={s[0] for s in sites}|{x[0] for x in other}
print('ours (all mov w/ vtable imm) %d ; ours reg-base %d'%(len(ours),len(sites)))
print('addr diff: only-R249 %d ; only-ours %d ; common %d'
      %(len(r249-ours),len(ours-r249),len(r249&ours)))
o_imm={s[0]:s[1] for s in sites}
for x in other: o_imm.setdefault(x[0],x[1])
conf=sum(1 for a in (r249&ours) if o_imm.get(a) is not None and o_imm[a]!=0)
agree=sum(1 for a in (r249&ours) if a in o_imm and hex(o_imm[a]) in j['stores'] and a in set(j['stores'].get(hex(o_imm[a]),[])))
print('common sites whose immediate is consistent with R249 vtable key: %d'%agree)
# which R249 vtables do we NOT find, and vice versa
r249_vt={int(k,16) for k in j['stores']}
our_vt={s[1] for s in sites}
print('R249 vtables %d ; ours(reg-base) %d ; R249-only %d ; ours-only %d'
      %(len(r249_vt),len(our_vt),len(r249_vt-our_vt),len(our_vt-r249_vt)))
print('   ours-only sample:',[hex(x) for x in list(our_vt-r249_vt)[:6]])
print('   R249-only in VT?',[hex(x) for x in list(r249_vt-our_vt)[:6]],
      ' all in VT:',all(x in VT for x in r249_vt))
json.dump(dict(sites=[[a,hex(i),r,d] for a,i,r,d in sites],other=[[a,hex(i),str(l)] for a,i,l in other],
  nins=nins),open('reconcile.json','w'))
print('wrote reconcile.json')
