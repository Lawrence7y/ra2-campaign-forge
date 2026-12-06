#!/usr/bin/env python3
# R282 main: LAW V2, third revision. Self-caught defect #3: fn_start() looked for a >=6-nop gap and
# when it found none it returned the STORE ITSELF as the function start, so bias_at() decoded nothing
# and the bias was lost (0x413d8d reported as mismatch although ebp = esi+4 at 0x413d34 -> eff 4 ==
# mdisp 4). Fix: choose the window start by DECODE ALIGNMENT -- largest back-offset b<=0x180 such that
# linear decoding from a-b lands exactly on the store address a. Only computed for mdisp != 0 sites.
import sys, struct, collections
sys.path.insert(0,'_r279')
from common import B, TIVFT, sec_of, dw, raw_span
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_REG
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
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
    for va in range(b,b+sp-0x14+1,4):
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
            if nv is not None and 0x401000<=nv<0x401000+0x3df38d:
                VT[va+4]=(v,dw(v+4),tdn(dw(v+0xc)))
tb=sec_of(0x401000)[1]; text=B[tb:tb+0x3df38d]
raws=[]; i=0
while True:
    i=text.find(b'\xc7',i)
    if i<0: break
    if i+7<=len(text):
        modrm=text[i+1]; mod=modrm>>6; reg=(modrm>>3)&7; rm=modrm&7
        if reg==0 and mod!=3:
            p=i+2
            if rm==4: p+=1
            if mod==0 and rm==5: p+=4
            elif mod==1: p+=1
            elif mod==2: p+=4
            if p+4<=len(text):
                imm=struct.unpack_from('<i',text,p)[0]
                if imm in VT: raws.append((0x401000+i,i,mod,rm,imm))
    i+=1
def aligned_start(off, maxb=0x180):
    for b in range(maxb, 7, -1):
        st=off-b
        if st<0: continue
        ok=False; add=None
        try:
            for ins in md.disasm(text[st:off+16], 0x401000+st):
                if ins.address==0x401000+off: ok=True; break
                if ins.address>0x401000+off: break
        except Exception:
            ok=False
        if ok: return st
    return None
def bias_at(st, off):
    m={}
    for ins in md.disasm(text[st:off+8], 0x401000+st):
        if ins.address>=0x401000+off: break
        ops=ins.operands
        if ins.mnemonic in ('ret','retf'): m.clear(); continue
        if ins.mnemonic=='lea' and len(ops)==2 and ops[0].type==X86_OP_REG:
            src=ops[1]; d=ops[0].reg
            if src.type==X86_OP_REG: m[d]=m.get(src.reg)
            elif src.type==X86_OP_MEM and src.mem.index==0: m[d]=(src.mem.base, src.mem.disp)
            else: m.pop(d,None)
        elif ins.mnemonic=='mov' and len(ops)==2:
            if ops[0].type==X86_OP_REG:
                d=ops[0].reg
                if ops[1].type==X86_OP_REG and ops[1].reg in m: m[d]=m[ops[1].reg]
                elif ops[1].type==X86_OP_MEM and ops[1].mem.index==0 and ops[1].mem.base and ops[1].mem.disp==0: m[d]=('LOAD',0)
                else: m.pop(d,None)
            elif ops[0].type==X86_OP_MEM and ops[1].type==X86_OP_REG:
                m.pop(ops[1].reg,None)
        elif ins.mnemonic in ('xor','sub','add','inc','dec','and','or','movzx','movsx','shl','shr','neg','imul','div','mul','setne','sete'):
            pass
        elif ins.mnemonic in ('pop','xchg'):
            for o in ops:
                if o.type==X86_OP_REG: m.pop(o.reg,None)
    return m
stat=collections.Counter(); mism=[]; noalign=[]
for a,i,mod,rm,imm in raws:
    mdisp=VT[imm][1]
    if mod==0 and rm==5: stat['abs_base']+=1; continue
    if mod==2: q=2+(1 if rm==4 else 0); disp=struct.unpack_from('<i',text,i+q)[0]
    elif mod==1: q=2+(1 if rm==4 else 0); disp=struct.unpack_from('<b',text,i+q)[0]
    else: disp=0
    if mdisp==0: stat['mdisp0']+=1; continue
    ins=next(md.disasm(bytes(text[i:i+12]),a))
    mem=[o.mem for o in ins.operands if o.type==X86_OP_MEM][0]
    st=aligned_start(i)
    if st is None:
        stat['no_aligned_start']+=1; noalign.append(hex(a)); continue
    bm=bias_at(st,i)
    t=bm.get(mem.base)
    eff=disp + (t[1] if (t and t[0] not in ('LOAD',) and isinstance(t[1],int)) else 0)
    if t and t[0]!='LOAD': stat['bias_applied']+=1
    if eff==mdisp: stat['MATCH']+=1
    else:
        stat['MISMATCH']+=1
        if len(mism)<12: mism.append((hex(a),VT[imm][2],mdisp,disp,eff,ins.op_str))
print('candidates %d'%len(raws))
print('stat:',dict(stat))
den=stat['MATCH']+stat['MISMATCH']
print('LAW V2: mdisp!=0 => eff_disp==mdisp : %d/%d'%(stat['MATCH'],den))
print('MISMATCH %d'%stat['MISMATCH'])
for x in mism: print('   ',x)
print('NO_ALIGNED_START %d %s'%(len(noalign),noalign[:5]))
# ---- controls (recompute eff with mutations) ----
def rerun(shift=0, usebias=True, delta=0):
    ok=0; tot=0
    for a,i,mod,rm,imm in raws:
        mdisp=VT[imm][1]
        if mod==0 and rm==5: continue
        if mod==2: q=2+(1 if rm==4 else 0); disp=struct.unpack_from('<i',text,i+q)[0]
        elif mod==1: q=2+(1 if rm==4 else 0); disp=struct.unpack_from('<b',text,i+q)[0]
        else: disp=0
        if mdisp==0: continue
        ins=next(md.disasm(bytes(text[i:i+12]),a))
        mem=[o.mem for o in ins.operands if o.type==X86_OP_MEM][0]
        st=aligned_start(i)
        if st is None: continue
        bm=bias_at(st,i); t=bm.get(mem.base)
        eff=disp+(t[1] if (usebias and t and t[0]!='LOAD' and isinstance(t[1],int)) else 0)
        tot+=1
        if eff+delta==mdisp+shift: ok+=1
    return ok,tot
print('CTRL NEG1 law with eff+4 vs mdisp      : %d/%d (expect 0)'%rerun(delta=4))
print('CTRL NEG2 law with raw disp (no bias)  : %d/%d (expect 1066 -> shows 46 bias sites)'%rerun(usebias=False))
print('CTRL NEG3 law with mdisp+4             : %d/%d (expect 0)'%rerun(shift=4))
print('CTRL POS  bias applied on all 46 sites : %d/46'%stat['bias_applied'])
