#!/usr/bin/env python3
# R283 main m15: FULL sweep with skipdata=True (R278 discipline: skip synthetic data before touching
# operands, otherwise capstone raises CsError). Re-measures coverage vs the 5731 anchored census and
# re-runs the co-install law on the complete store set.
# Self-tests: (1) sweep must now find >= 5731 C7 sites (superset of the anchored set);
#             (2) the three AircraftClass functions must still be recovered with the same mdisp runs.
import sys, struct, collections, bisect
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from common import B, SECS, TIVFT, sec_of, dw, raw_span
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM

TB,TVS=0x401000,0x3df38d
TOFF=sec_of(TB)[1]; TEXT=B[TOFF:TOFF+TVS]
def in_text(v): return v is not None and TB<=v<TB+TVS
def read(va,n):
    o=sec_of(va)[1]
    return None if o is None else B[o:o+n]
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
print('== census == COL=%d vtable=%d classes=%d' % (len(COLS),len(VT),len(CLSVIEW)))

det=Cs(CS_ARCH_X86,CS_MODE_32); det.detail=True; det.skipdata=True
lite=Cs(CS_ARCH_X86,CS_MODE_32)
CH=0x10000; pos=0; n=len(TEXT)
callset=set(); alias={}; stores=[]; rets=[]; c7=[]; synthetic=0
while pos<n:
    blk=TEXT[pos:pos+CH]
    for addr,size,mnem,op in lite.disasm_lite(blk,TB+pos):
        if mnem=='call' and op.startswith('0x'):
            t=int(op,16)
            if in_text(t): callset.add(t)
    alias.clear()
    for ins in det.disasm(blk, TB+pos):
        m=ins.mnemonic
        if m.startswith('.') or ins.id==0:
            synthetic+=1
            continue                      # R278: never touch operands of synthetic data
        ops=ins.operands
        if m.startswith('ret'):
            rets.append(ins.address); alias.clear(); continue
        if m=='lea' and len(ops)==2 and ops[0].type==X86_OP_REG and ops[1].type==X86_OP_MEM \
           and ops[1].mem.base!=0 and ops[1].mem.index==0:
            src=ins.reg_name(ops[1].mem.base); root,k=alias.get(src,(src,0))
            alias[ins.reg_name(ops[0].reg)]=(root,(k+(ops[1].mem.disp & 0xffffffff))&0xffffffff)
            continue
        if len(ops)==2 and ops[0].type==X86_OP_MEM and ops[1].type==X86_OP_IMM and ops[1].imm in VT:
            if ins.bytes and ins.bytes[0]==0xc7: c7.append(ins.address)
            if ops[0].mem.base!=0 and ops[0].mem.index==0:
                bn=ins.reg_name(ops[0].mem.base); root,k=alias.get(bn,(bn,0))
                stores.append((ins.address, root, (k+(ops[0].mem.disp & 0xffffffff))&0xffffffff,
                               ops[1].imm, VT[ops[1].imm][2], VT[ops[1].imm][1], bn, bn in alias))
            continue
        if ops and ops[0].type==X86_OP_REG and m not in ('cmp','test','push'):
            alias.pop(ins.reg_name(ops[0].reg),None)
    pos+=CH
print('== complete sweep (skipdata=True) ==')
print('synthetic (data) insns skipped=%d' % synthetic)
print('C7 vptr sites=%d   (anchored census 5731)' % len(c7))
print('stores with object base, no index=%d' % len(stores))
print('SELFTEST coverage: %s' % ('OK superset' if len(c7)>=5731 else 'STILL SHORT'))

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
def seg(a): return (entry_of(a), bisect.bisect_left(RETS,a))
segs=collections.defaultdict(list)
for t in sorted(stores): segs[seg(t[0])].append(t)
CO=[]; RW=[]
for k,lst in segs.items():
    cur=[]; runs=[]
    for t in lst:
        if cur and t[4]==cur[-1][4] and t[1]==cur[-1][1] and t[2]!=cur[-1][2]: cur.append(t)
        else:
            if cur: runs.append(cur)
            cur=[t]
    if cur: runs.append(cur)
    for r in runs:
        if len(r)<2: continue
        (RW if len({t[2] for t in r})<len(r) else CO).append(r)
lawful=[]; degen=[]; real=[]
for b in CO:
    mds=[t[5] for t in b]
    if len(set(mds))<len(mds): degen.append(b)
    elif mds==sorted(mds): lawful.append(b)
    else: real.append(b)
print('\n== co-install law on the complete store set ==')
print('segments=%d  COINSTALL blocks=%d  REWRITE runs=%d' % (len(segs),len(CO),len(RW)))
print('  lawful (strictly ascending)      = %d' % len(lawful))
print('  DEGENERATE (duplicate mdisp)     = %d' % len(degen))
print('  REAL order violations            = %d' % len(real))
def fullset(b): return set(t[5] for t in b)==CLSVIEW[b[0][4]]
print('full-set law: lawful=%d/%d  degenerate=%d/%d  real=%d/%d'
      % (sum(1 for b in lawful if fullset(b)), len(lawful),
         sum(1 for b in degen if fullset(b)), len(degen),
         sum(1 for b in real if fullset(b)), len(real)))
print('\nREAL order violations (all):')
for b in real:
    print('   @0x%x root=%-4s cls=%-34s mds=%s folded=%s'
          % (b[0][0],b[0][1],b[0][4],[t[5] for t in b],[t[7] for t in b]))
print('\nDEGENERATE: all stores at mdisp 0? %s' % all(all(t[5]==0 for t in b) for b in degen))
print('DEGENERATE kinds (class, mdisp multiset) unique=%d' % len({(b[0][4],tuple(sorted(t[5] for t in b))) for b in degen}))
print('\n== self-test: three AircraftClass functions ==')
for f in (0x413d20,0x414080,0x41b430):
    for b in CO:
        if entry_of(b[0][0])==f:
            print('  func 0x%x root=%-4s mds=%s folded=%s sites=%s lawful=%s'
                  % (f,b[0][1],[t[5] for t in b],[t[7] for t in b],[hex(t[0]) for t in b], b in lawful))
print('\n== C3 re-test on complete data: mdisp=4 fold correlation ==')
w4l=[b for b in lawful if any(t[5]==4 for t in b)]
w4r=[b for b in real if any(t[5]==4 for t in b)]
print('lawful with 4-store=%d ; folded-4=%d' % (len(w4l), sum(1 for b in w4l if [t[7] for t in b if t[5]==4]==[True])))
print('real   with 4-store=%d ; folded-4=%d' % (len(w4r), sum(1 for b in w4r if [t[7] for t in b if t[5]==4]==[True])))
