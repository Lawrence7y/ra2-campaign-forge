#!/usr/bin/env python3
# R283 main m14: honest coverage reconciliation + corrected C3 control.
#  A for every raw-byte C7 site (5731), test ANCHORED decodability: does some back-off k in 0..15
#    make the linear decode land exactly on the site with a C7 /0 instruction whose imm is the
#    vtable VA we matched? Report anchored / unanchored, and how many the forward sweep found.
#  B C3 control with CORRECT operand-type constants (X86_OP_REG=1, X86_OP_IMM=2, X86_OP_MEM=3):
#    among lawful co-install blocks containing an mdisp=4 store, count how many fold that store
#    from a lea (prediction: 0), versus among order-violating blocks (prediction: all).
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
print('== census == COL=%d vtable=%d' % (len(COLS),len(VT)))

# raw census
raw={}
i=0; n=len(TEXT)
while True:
    i=TEXT.find(b'\xc7',i)
    if i<0: break
    if i+7<=n:
        modrm=TEXT[i+1]; mod=modrm>>6; reg=(modrm>>3)&7; rm=modrm&7
        if reg==0 and mod!=3:
            p=i+2
            if rm==4: p+=1
            if mod==0 and rm==5: p+=4
            elif mod==1: p+=1
            elif mod==2: p+=4
            if p+4<=n:
                imm=struct.unpack_from('<i',TEXT,p)[0]&0xffffffff
                if imm in VT: raw[TB+i]=imm
    i+=1
print('raw byte census: %d sites' % len(raw))

det=Cs(CS_ARCH_X86,CS_MODE_32); det.detail=True
def anchored(va, imm):
    """try back-off 0..15; return the instruction if decode lands on va with C7 imm==vtable VA"""
    for k in range(0,16):
        st=va-k
        if not in_text(st): continue
        b=read(st, k+16)
        if b is None: continue
        for ins in det.disasm(b, st):
            if ins.address==va:
                if ins.mnemonic=='mov' and len(ins.operands)==2 and ins.operands[0].type==X86_OP_MEM \
                   and ins.operands[1].type==X86_OP_IMM and ins.operands[1].imm==imm:
                    return ins
                break
            if ins.address>va: break
    return None

ANCH=0; UNANCH=[]
for va,imm in raw.items():
    ins=anchored(va,imm)
    if ins is not None: ANCH+=1
    else: UNANCH.append(va)
print('\n== A anchored decodability of the 5731 raw sites ==')
print('anchored  : %d' % ANCH)
print('unanchored: %d -> %s' % (len(UNANCH), [hex(x) for x in UNANCH[:10]]))
if UNANCH:
    x=UNANCH[0]; o=sec_of(x)[1]
    print('bytes before 0x%x: %s' % (x, B[o-8:o+10].hex(' ')))

# forward sweep for comparison
lite=Cs(CS_ARCH_X86,CS_MODE_32)
CH=0x10000; pos=0; alias={}; sweep=set(); callset=set(); stores=[]; rets=[]
while pos<n:
    blk=TEXT[pos:pos+CH]
    for addr,size,mnem,op in lite.disasm_lite(blk,TB+pos):
        if mnem=='call' and op.startswith('0x'):
            t=int(op,16)
            if in_text(t): callset.add(t)
    alias.clear()
    for ins in det.disasm(blk, TB+pos):
        m=ins.mnemonic; ops=ins.operands
        if m.startswith('ret'):
            rets.append(ins.address); alias.clear(); continue
        if m=='lea' and len(ops)==2 and ops[0].type==X86_OP_REG and ops[1].type==X86_OP_MEM \
           and ops[1].mem.base!=0 and ops[1].mem.index==0:
            src=ins.reg_name(ops[1].mem.base); root,k=alias.get(src,(src,0))
            alias[ins.reg_name(ops[0].reg)]=(root,(k+(ops[1].mem.disp & 0xffffffff))&0xffffffff)
            continue
        if len(ops)==2 and ops[0].type==X86_OP_MEM and ops[1].type==X86_OP_IMM and ops[1].imm in VT:
            if ins.bytes and ins.bytes[0]==0xc7: sweep.add(ins.address)
            if ops[0].mem.base!=0 and ops[0].mem.index==0:
                bn=ins.reg_name(ops[0].mem.base); root,k=alias.get(bn,(bn,0))
                stores.append((ins.address, root, (k+(ops[0].mem.disp & 0xffffffff))&0xffffffff,
                               ops[1].imm, VT[ops[1].imm][2], VT[ops[1].imm][1], bn, bn in alias))
            continue
        if ops and ops[0].type==X86_OP_REG and m not in ('cmp','test','push'):
            alias.pop(ins.reg_name(ops[0].reg),None)
    pos+=CH
print('\n== A coverage: forward 64KB sweep vs anchored ==')
print('sweep C7 sites=%d  anchored=%d  sweep MISSES %d of the anchored set (%.1f%% coverage)'
      % (len(sweep), ANCH, ANCH-len(sweep), 100.0*len(sweep)/max(1,ANCH)))
print('stores usable for block law (object base, no index)=%d' % len(stores))

# ---------- B corrected C3 control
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
CO=[]; RW=0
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
        if len({t[2] for t in r})<len(r): RW+=1
        else: CO.append(r)
lawful=[]; viol=[]
for b in CO:
    mds=[t[5] for t in b]
    (lawful if (mds==sorted(mds) and len(set(mds))==len(mds)) else viol).append(b)
print('\n== B corrected C3 control ==')
print('COINSTALL blocks=%d (REWRITE runs=%d)  lawful=%d  order-violating=%d' % (len(CO),RW,len(lawful),len(viol)))
def has_folded4(b):
    f=[t[7] for t in b if t[5]==4]
    return f==[True]
w4l=[b for b in lawful if any(t[5]==4 for t in b)]
w4v=[b for b in viol if any(t[5]==4 for t in b)]
print('lawful blocks containing an mdisp=4 store=%d ; with that store lea-folded=%d'
      % (len(w4l), sum(1 for b in w4l if has_folded4(b))))
print('violating blocks containing an mdisp=4 store=%d ; with that store lea-folded=%d'
      % (len(w4v), sum(1 for b in w4v if has_folded4(b))))
print('\nfull-set law: lawful violations=%d  order-violating violations=%d'
      % (len([b for b in lawful if set(t[5] for t in b)!=CLSVIEW[b[0][4]]]),
         len([b for b in viol if set(t[5] for t in b)!=CLSVIEW[b[0][4]]])))
print('\nall order-violating blocks (disp sequence + folded flags):')
for b in viol:
    print('   @0x%x root=%-4s cls=%-32s mds=%s folded=%s'
          % (b[0][0],b[0][1],b[0][4],[t[5] for t in b],[t[7] for t in b]))
