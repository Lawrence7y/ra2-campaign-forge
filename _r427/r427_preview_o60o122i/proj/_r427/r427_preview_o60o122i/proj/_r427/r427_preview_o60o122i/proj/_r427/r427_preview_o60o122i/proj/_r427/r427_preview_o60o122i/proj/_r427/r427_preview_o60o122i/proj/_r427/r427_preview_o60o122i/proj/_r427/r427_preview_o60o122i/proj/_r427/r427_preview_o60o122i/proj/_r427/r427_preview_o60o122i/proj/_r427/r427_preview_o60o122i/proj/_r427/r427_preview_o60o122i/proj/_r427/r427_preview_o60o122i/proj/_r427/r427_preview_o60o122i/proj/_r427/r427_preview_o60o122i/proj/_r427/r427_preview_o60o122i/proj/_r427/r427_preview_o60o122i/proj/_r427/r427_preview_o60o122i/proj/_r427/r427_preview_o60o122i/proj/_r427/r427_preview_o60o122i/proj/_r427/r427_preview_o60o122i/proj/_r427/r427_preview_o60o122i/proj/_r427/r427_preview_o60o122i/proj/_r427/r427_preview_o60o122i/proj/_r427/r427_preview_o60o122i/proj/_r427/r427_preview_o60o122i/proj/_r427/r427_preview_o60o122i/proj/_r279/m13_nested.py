# -*- coding: utf-8 -*-
"""R279 m13: m12 的两条违例是否可由「嵌套 thunk」解释，以及 159 张无 thunk 次视图的形态。
判据：若 0x7ea80c 的槽 3/4 thunk 是 sub 4 后 jmp 到另一个 sub 36 的 thunk，
则 4+36=40 == mdisp，违例消解为「链式 thunk」而非律错。
同时统计 159 张无 thunk 次视图的 mdisp 分布与它们的槽目标是否与主表共享（共享实现）。"""
import sys,struct,collections,re
sys.path.insert(0,'_r279')
from common import B,sec_of,dw,raw_span
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
OUT=[]
def p(*a):
    s=' '.join(str(x) for x in a); print(s,flush=True); OUT.append(s)
name_re=re.compile(rb'^\.\?A[VU][A-Za-z0-9_@?$<>,\-]*\x00')
TIVFT=0x7f9594
def tdname(td):
    nm,o=sec_of(td)
    if o is None or o+0xd0>len(B): return None
    if struct.unpack_from('<I',B,o)[0]!=TIVFT or not name_re.match(B[o+8:o+8+200]): return None
    return B[o+8:B.find(b'\0',o+8)].decode('ascii')
def core(n):
    n=n[4:] if n[:4] in ('.?AV','.?AU') else n
    return n[:-2] if n.endswith('@@') else n
COLS={};VTS={}
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for c in range(base,base+span-0x1c,4):
        if dw(c)!=0: continue
        td=dw(c+0xc)
        if td is None: continue
        n=tdname(td)
        if n: COLS[c]=dict(name=core(n),off=dw(c+4),td=td)
    for va in range(base,base+span-4,4):
        v0=dw(va)
        if v0 is None or sec_of(v0)[0]!='.text': continue
        q=dw(va-4)
        if q in COLS: VTS[va]=q
def runlen(vt,limit=4000):
    n=0
    while n<limit:
        v=dw(vt+4*n)
        if v is None or sec_of(v)[0]!='.text': break
        n+=1
    return n
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True; md.skipdata=True
def dis1(f):
    nm,o=sec_of(f)
    if o is None: return []
    return list(md.disasm(B[o:o+16],f))
p('N0 class of 0x7ea80c COL:',hex(dw(0x7ea80c-4)),COLS.get(dw(0x7ea80c-4),{}).get('name'),
  'mdisp',COLS.get(dw(0x7ea80c-4),{}).get('off'))
for slot in (3,4):
    f=dw(0x7ea80c+4*slot)
    p('N1 slot',slot,'target',hex(f))
    for i in dis1(f): p('    ',hex(i.address),i.mnemonic,i.op_str)
# follow jmp chain summing sub immediates
def chain(f,depth=0):
    tot=0; seq=[]
    while depth<4:
        ins=dis1(f)
        if not ins: break
        i0=ins[0]
        raw=B[sec_of(f)[1]:sec_of(f)[1]+12]
        if raw[0]==0x81 and raw[1]==0x6c and raw[2]==0x24:
            tot+=struct.unpack_from('<i',B,sec_of(f)[1]+4)[0]
            tgt=ins[2].address+ins[2].size if len(ins)>2 and ins[2].mnemonic=='jmp' else None
            seq.append((hex(f),'sub',struct.unpack_from('<i',B,sec_of(f)[1]+4)[0]))
            if len(ins)>2 and ins[2].mnemonic in ('jmp','ret'):
                if ins[2].mnemonic=='ret': break
                t=ins[2].operands[0]
                if t.type==2: f=t.imm; depth+=1; continue
            break
        elif raw[0]==0x83 and raw[1]==0x6c and raw[2]==0x24:
            tot+=struct.unpack_from('<b',B,sec_of(f)[1]+4)[0]
            seq.append((hex(f),'sub8',struct.unpack_from('<b',B,sec_of(f)[1]+4)[0]))
            if len(ins)>2 and ins[2].mnemonic=='jmp' and ins[2].operands[0].type==2:
                f=ins[2].operands[0].imm; depth+=1; continue
            break
        else:
            seq.append((hex(f),'real',None)); break
    return tot,seq
for slot in (3,4):
    f=dw(0x7ea80c+4*slot)
    p('N2 slot',slot,'thunk chain sum and seq:',chain(f))
# 159 no-thunk secondary views: mdisp distribution + whether their slots are shared with primary
FAM=collections.defaultdict(list)
for vt,q in VTS.items(): FAM[COLS[q]['name']].append(vt)
def thunk(f):
    nm,o=sec_of(f)
    if o is None: return None
    raw=B[o:o+6]
    if raw[0]==0x81 and raw[1]==0x6c and raw[2]==0x24: return struct.unpack_from('<i',B,o+4)[0]
    if raw[0]==0x83 and raw[1]==0x6c and raw[2]==0x24: return struct.unpack_from('<b',B,o+4)[0]
    if raw[0]==0x81 and raw[1]==0xe9: return struct.unpack_from('<i',B,o+2)[0]
    if raw[0]==0x83 and raw[1]==0xe9: return struct.unpack_from('<b',B,o+2)[0]
    return None
nothmd=collections.Counter(); shared=0; tot=0
for v in sorted(VTS):
    col=VTS[v]; mdisp=COLS[col]['off']
    if mdisp==0: continue
    n=runlen(v)
    sl=[dw(v+4*k) for k in range(n)]
    if any(thunk(x) for x in sl if x): continue
    nothmd[mdisp]+=1
    # primary table of the same class
    pv=[x for x in FAM[COLS[col]['name']] if COLS[VTS[x]]['off']==0]
    if pv:
        pn=runlen(pv[0]); ps=set(dw(pv[0]+4*k) for k in range(pn))
        tot+=1
        if set(sl)<=ps: shared+=1
p('N3 no-thunk secondary views by mdisp:',dict(sorted(nothmd.items())))
p('N4 of those, slots are a subset of the same class primary table:',shared,'/',tot)
open('_r279/m13.txt','w').write('\n'.join(OUT)+'\n')
