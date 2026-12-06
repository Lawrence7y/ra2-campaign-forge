#!/usr/bin/env python3
# R283 main m11: refined co-install block law.
# Refinement over m9: blocks are cut at ret/retn boundaries (a function may contain several
# inlined constructor variants back-to-back, which m9 merged into bogus "0,4,8,12,0,4,8,12" runs).
# Blocks are then classified:
#   REWRITE  : >=2 stores to the same normalised disp, same root, same class  -> dead/re-store
#   COINSTALL: >=2 stores, all distinct mdisp, same root, same class          -> the law target
# Laws for COINSTALL: (a) contiguous in instruction stream, (b) mdisp strictly ascending,
#                     (c) set(mdisp) == class's full view set.
# Controls: NEG1 reversed / NEG2 drop-last / NEG3 dup on a lawful block.
import sys, struct, collections, bisect
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from common import B, SECS, TIVFT, sec_of, dw, raw_span
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

TB,TVS=0x401000,0x3df38d
TOFF=sec_of(TB)[1]; TEXT=B[TOFF:TOFF+TVS]
def in_text(v): return v is not None and TB<=v<TB+TVS
def tdn(td):
    if td is None or dw(td)!=TIVFT: return None
    o=sec_of(td+8)[1]
    if o is None: return None
    r=B[o:o+96].split(b'\x00')[0]
    try: s=r.decode('ascii')
    except Exception: return None
    return s if '.?A' in s else None
COLS=[]
for sec in ('.rdata','.data'):
    b,sp=raw_span(sec)
    for va in range(b,b+sp-0x13,4):
        if dw(va)!=0: continue
        nm=tdn(dw(va+0xc))
        if nm: COLS.append((va,dw(va+4),nm,dw(va+0x10)))
CS={c[0] for c in COLS}
VT={}
for sec in ('.rdata','.data'):
    b,sp=raw_span(sec)
    for va in range(b,b+sp-4,4):
        v=dw(va)
        if v in CS:
            nv=dw(va+4)
            if in_text(nv): VT[va+4]=(v,dw(v+4),tdn(dw(v+0xc)))
CLSVIEW=collections.defaultdict(set)
for vt,(c,m,nm) in VT.items():
    if nm: CLSVIEW[nm].add(m)
print('== census == COL=%d vtable=%d classes_with_view=%d'%(len(COLS),len(VT),len(CLSVIEW)))

det=Cs(CS_ARCH_X86,CS_MODE_32); det.detail=True
lite=Cs(CS_ARCH_X86,CS_MODE_32)
CH=0x10000; pos=0; N=len(TEXT)
callset=set(); alias={}
stores=[]; rets=[]
while pos<N:
    blk=TEXT[pos:pos+CH]
    for addr,size,mnem,op in lite.disasm_lite(blk,TB+pos):
        if mnem=='call' and op.startswith('0x'):
            t=int(op,16)
            if in_text(t): callset.add(t)
    alias.clear()
    for ins in det.disasm(blk, TB+pos):
        m=ins.mnemonic; ops=ins.operands
        if m.startswith('ret'):
            rets.append(ins.address)
            alias.clear()      # conservative: crossing a ret resets pointer aliases
            continue
        if m=='lea' and len(ops)==2 and ops[0].type==X86_OP_REG and ops[1].type==X86_OP_MEM \
           and ops[1].mem.base!=0 and ops[1].mem.index==0:
            src=ins.reg_name(ops[1].mem.base); root,k=alias.get(src,(src,0))
            alias[ins.reg_name(ops[0].reg)]=(root,(k+(ops[1].mem.disp & 0xffffffff))&0xffffffff)
            continue
        if len(ops)==2 and ops[0].type==X86_OP_MEM and ops[1].type==X86_OP_IMM and ops[1].imm in VT \
           and ops[0].mem.base!=0 and ops[0].mem.index==0:
            bn=ins.reg_name(ops[0].mem.base); root,k=alias.get(bn,(bn,0))
            stores.append((ins.address, root, (k+(ops[0].mem.disp & 0xffffffff))&0xffffffff,
                           ops[1].imm, VT[ops[1].imm][2], VT[ops[1].imm][1]))
            continue
        if ops and ops[0].type==X86_OP_REG and m not in ('cmp','test','push'):
            alias.pop(ins.reg_name(ops[0].reg),None)
    pos+=CH
print('== pass == stores=%d  ret boundaries=%d' % (len(stores), len(rets)))

VS=set()
for vt in VT:
    for k in range(300):
        s=dw(vt+4*k)
        if not in_text(s): break
        VS.add(s)
ENTRIES=sorted(callset|VS|{TB})
def entry_of(a):
    k=bisect.bisect_right(ENTRIES,a)-1
    return ENTRIES[k] if k>=0 else TB
RETS=sorted(rets)
def seg_key(a):
    """segment id = (function entry, index of the last ret before a)"""
    return (entry_of(a), bisect.bisect_left(RETS,a))

segs=collections.defaultdict(list)
for t in sorted(stores): segs[seg_key(t[0])].append(t)

REWRITE=[]; CO=[]; SINGLE=0
for k,lst in segs.items():
    cur=[]
    runs=[]
    for t in lst:
        if cur and t[4]==cur[-1][4] and t[1]==cur[-1][1] and t[2]!=cur[-1][2]: cur.append(t)
        else:
            if cur: runs.append(cur)
            cur=[t]
    if cur: runs.append(cur)
    for r in runs:
        if len(r)==1: SINGLE+=1
        elif len({t[2] for t in r})<len(r): REWRITE.append(r)
        else: CO.append(r)
print('\n== segmentation ==  segments=%d  single-store runs=%d  REWRITE runs=%d  COINSTALL blocks=%d' %
      (len(segs), SINGLE, len(REWRITE), len(CO)))

stat=collections.Counter(); asc_v=[]; full_v=[]; lawful=[]
for blk in CO:
    cls=blk[0][4]; mds=[t[5] for t in blk]
    stat['n']+=1
    asc=(mds==sorted(mds) and len(set(mds))==len(mds))
    stat['asc_ok' if asc else 'asc_viol']+=1
    if not asc: asc_v.append((blk[0][0],blk[0][1],cls,mds,[hex(t[0]) for t in blk]))
    if cls is None: stat['noclass']+=1; continue
    full=(set(mds)==CLSVIEW[cls])
    stat['full_ok' if full else 'full_viol']+=1
    if not full: full_v.append((blk[0][0],blk[0][1],cls,mds,sorted(x for x in CLSVIEW[cls])))
    if asc and full: lawful.append(blk)

print('\n== COINSTALL law ==')
for k in sorted(stat): print('  %-10s %d'%(k,stat[k]))
print('\nASCENDING violations=%d'%len(asc_v))
for x in asc_v[:15]: print('   @0x%x root=%-4s cls=%s mds=%s'%(x[0],x[1],x[2],x[3]))
print('\nFULL-SET violations=%d'%len(full_v))
for x in full_v[:15]: print('   @0x%x root=%-4s cls=%s run=%s class=%s'%(x[0],x[1],x[2],x[3],x[4]))
print('\nLAWFUL (ascending AND complete)=%d'%len(lawful))

print('\n== REWRITE runs (same disp twice) : %d =='%len(REWRITE))
rw=collections.Counter((r[0][4], r[0][2]) for r in REWRITE)
for (cls,disp),c in rw.most_common(15):
    print('   cls=%-46s disp=0x%-5x  runs=%d' % (cls,disp,c))

print('\n== positive control: three AircraftClass install functions ==')
for f in (0x413d20,0x414080,0x41b430):
    for blk in CO:
        if blk[0][1] and entry_of(blk[0][0])==f:
            print('  func 0x%x root=%-4s cls=%-26s mds=%s sites=%s lawful=%s' %
                  (f,blk[0][1],blk[0][4],[t[5] for t in blk],[hex(t[0]) for t in blk],
                   (blk in lawful)))

print('\n== negative controls ==')
if lawful:
    blk=lawful[0]; cls=blk[0][4]
    def chk(seq):
        ms=[t[5] for t in seq]
        return dict(asc=(ms==sorted(ms) and len(set(ms))==len(ms)), full=set(ms)==CLSVIEW[cls])
    print('  base @0x%x root=%s cls=%s mds=%s'%(blk[0][0],blk[0][1],cls,[t[5] for t in blk]))
    print('  NEG1 reversed  ->', chk(list(reversed(blk))), '(asc must be False)')
    print('  NEG2 drop last ->', chk(blk[:-1]), '(full must be False)')
    print('  NEG3 dup first ->', chk([blk[0]]+blk), '(asc must be False)')
