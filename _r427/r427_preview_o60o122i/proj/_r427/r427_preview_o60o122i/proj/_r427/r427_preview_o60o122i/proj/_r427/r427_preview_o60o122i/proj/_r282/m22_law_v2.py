#!/usr/bin/env python3
# R282 main: LAW V2 (the round's main new law) -- with pre-biased base folded in.
# Formulation: for every store "mov dword ptr [BASE+disp], vt", resolve BASE to either an object
# base (esi/ebx/ecx/edi/ebp/eax used as this) or a PRE-BIASED base (a register previously assigned
# lea r,[obj+K] in the same basic block). Effective displacement D = disp + K.
# Law: the store's target view mdisp(VT) is either 0 (installing a main view into a subobject base,
# or into the object base when D==0) or equals D.  I.e. D == mdisp(VT) whenever mdisp(VT) != 0.
import sys, struct, collections, re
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
# ---- pass 1: locate candidate C7 stores, keep raw ---- 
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
                if imm in VT: raws.append((0x401000+i,i,mod,rm,imm,p))
    i+=1
print('candidate C7 vptr stores: %d'%len(raws))
# ---- pass 2: for each, disassemble a 24-insn window before it and resolve base bias ----
def bias_map(a):
    start=max(0x401000, a-0x180)
    o=sec_of(start)[1]
    m={}
    for ins in md.disasm(B[o:o+(a-start)+16], start):
        if ins.address>=a: break
        if ins.mnemonic=='lea' and len(ins.operands)==2 and ins.operands[0].type==X86_OP_REG:
            src=ins.operands[1]
            if src.type==X86_OP_REG:
                d=ins.operands[0].reg
                if src.reg in m: m[d]=m[src.reg]
                else: m.pop(d,None)
            elif src.type==X86_OP_MEM and src.mem.index==0:
                d=ins.operands[0].reg
                m[d]=(src.mem.base, src.mem.disp)
        elif ins.mnemonic in ('mov','xor','add','sub','pop') and ins.operands and ins.operands[0].type==X86_OP_REG:
            d=ins.operands[0].reg
            if ins.mnemonic=='mov' and len(ins.operands)==2:
                m.pop(d,None)
            elif ins.mnemonic=='xor' and len(ins.operands)==2 and ins.operands[1].type==X86_OP_REG and ins.operands[0].reg==ins.operands[1].reg:
                m.pop(d,None); m[d]=('ZERO',0)
    return m
stat=collections.Counter(); mism=[]; ex=[]
for a,i,mod,rm,imm,p in raws:
    m=VT[imm][1]
    if mod==0 and rm==5:
        stat['abs_disp32_base']+=1; continue
    if mod==2: q=2+(1 if rm==4 else 0); disp=struct.unpack_from('<i',text,i+q)[0]
    elif mod==1: q=2+(1 if rm==4 else 0); disp=struct.unpack_from('<b',text,i+q)[0]
    else: disp=0
    bm=bias_map(a)
    ins=next(md.disasm(bytes(text[i:i+12]),a))
    mem=[o.mem for o in ins.operands if o.type==X86_OP_MEM][0]
    reg=mem.base
    eff=disp
    if reg in bm:
        breg,k=bm[reg]
        if breg!='ZERO': eff=disp+k; stat['prebiased']+=1
        else: stat['zero_base']+=1
    else: stat['plain_base']+=1
    if m==0: stat['mdisp0']+=1
    elif eff==m: stat['MATCH']+=1
    else:
        stat['MISMATCH']+=1
        if len(mism)<15: mism.append((hex(a),VT[imm][2],m,disp,eff,ins.mnemonic+' '+ins.op_str))
print('stat:',dict(stat))
print('MISMATCH %d'%stat['MISMATCH'])
for x in mism: print('   ',x)
print('LAW: (mdisp!=0) => eff_disp==mdisp holds %d / %d = %.4f'%(
   stat['MATCH'], stat['MATCH']+stat['MISMATCH'], stat['MATCH']/max(1,stat['MATCH']+stat['MISMATCH'])))
