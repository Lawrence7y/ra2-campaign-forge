# R275 LAW-A precise scope: only "family install groups" (>=2 member vtables of one family stored
# within a 16-insn window), and register bias resolved through mov/lea/add.
import json,struct,re,collections,sys
sys.path.insert(0,'_r275')
from common import B,sec_of,dw,raw_span,TIVFT
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
name_re=re.compile(rb'^\.\?A[VU][A-Za-z0-9_@?$<>,\-]*\x00')
def tdname(td):
    nm,o=sec_of(td)
    if o is None or o+0xd0>len(B): return None
    if struct.unpack_from('<I',B,o)[0]!=TIVFT or not name_re.match(B[o+8:o+8+200]): return None
    return B[o+8:B.find(b'\0',o+8)].decode('ascii')
def core(n):
    n=n[4:] if n[:4] in ('.?AV','.?AU') else n
    return n[:-2] if n.endswith('@@') else n
cols={}
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for c in range(base,base+span-0x1c,4):
        if dw(c)!=0: continue
        td=dw(c+0xc)
        if td is None: continue
        n=tdname(td)
        if n: cols[c]=dict(name=core(n),off=dw(c+4))
vt={}
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for va in range(base,base+span-4,4):
        v0=dw(va)
        if v0 is None or sec_of(v0)[0]!='.text': continue
        p=dw(va-4)
        if p in cols: vt[va]=p
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=B[0x1000:0x1000+0x3df38d]
ins=[]
CH=64*1024
for off in range(0,len(code),CH):
    for t in md.disasm_lite(code[off:off+CH],0x401000+off): ins.append(t)
imms={'0x%x'%v:v for v in vt}
pat=re.compile(r'^dword ptr \[(\w+)(?: \+ (0x[0-9a-f]+))?\]$')
regs={'eax','ebx','ecx','edx','esi','edi','ebp','esp'}
stores=[]
for i,(a,sz,mn,op) in enumerate(ins):
    if mn!='mov' or ', ' not in op: continue
    pp=op.split(', ')
    if len(pp)!=2: continue
    v=imms.get(pp[1])
    if v is None: continue
    m=pat.match(pp[0])
    if not m: continue
    stores.append((i,a,m.group(1),int(m.group(2),16) if m.group(2) else 0,v))
print('total vtable dword stores',len(stores))

def bias_of(i,reg):
    """resolve reg's displacement relative to a base pointer within prior 10 insns"""
    for k in range(1,11):
        if i-k<0: return None
        a2,s2,mn2,op2=ins[i-k]
        if mn2=='lea' and op2.startswith(reg+', '):
            src=op2.split(', ')[1]
            m=re.match(r'^\[(\w+)(?: \+ (0x[0-9a-f]+))?\]$',src)
            if m and m.group(1)!=reg: return (m.group(1), int(m.group(2),16) if m.group(2) else 0)
        if mn2 in ('add','sub') and op2.startswith(reg+', '):
            arg=op2.split(', ')[1]
            try: imm=int(arg,16) if arg.startswith('0x') else int(arg)
            except: return None
            return ('<opaque>',(imm if mn2=='add' else -imm))
        if mn2=='mov' and op2.startswith(reg+', '):
            return ('<opaque>',0)
    return None

# group stores by 16-insn windows of same family
groups=0; lawok=0; lawbad=[]; checked_items=0; sizes=[]
byfam=collections.defaultdict(list)
for s in stores: byfam[cols[vt[s[4]]]['name']].append(s)
for famname,sl in byfam.items():
    sl=[x for x in sl if x[2] not in ('esp',)]
    sl.sort()
    if not sl: continue
    i=0
    while i<len(sl):
        grp=[sl[i]]
        j=i+1
        while j<len(sl) and sl[j][0]-grp[-1][0]<=16:
            grp.append(sl[j]); j+=1
        if len(grp)>=2:
            groups+=1
            # choose base register: the one whose stores match COL offsets best
            base_ok=None
            for cand in set(x[2] for x in grp):
                ok=0; tot=0
                for (ii,a,reg,disp,v) in grp:
                    eff=disp
                    if reg!=cand:
                        b=bias_of(ii,reg)
                        if b is None or b[0]!=cand: continue
                        eff=disp+b[1]
                    tot+=1
                    if eff==cols[vt[v]]['off']: ok+=1
                if tot and ok==tot: base_ok=cand; break
            if base_ok is None:
                famsize=len(set(x[4] for x in sl))
                lawbad.append((famname,[(hex(a),reg,disp,cols[vt[v]]['off']) for (ii,a,reg,disp,v) in grp],famsize))
            else:
                lawok+=1
                sizes.append(len(set(x[4] for x in sl)))
        i=j if j>i+1 else i+1
print('family install groups (>=2 members, <=16 insns apart):',groups)
print('groups fully satisfying disp(+bias) == COL offset field:',lawok)
print('violating groups:',len(lawbad))
for g in lawbad[:6]: print('   ',g[0],[(a,r,d,o) for a,r,d,o in g[1]])


print()
print('violating groups family-size histogram:',dict(collections.Counter(x[2] for x in lawbad)))
print('satisfying groups family-size histogram:',dict(collections.Counter(sizes)))
print('PREDICTION CHECK: all violations have family size 1 ->',
      all(x[2]==1 for x in lawbad) if lawbad else 'no violations')
