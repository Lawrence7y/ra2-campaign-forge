#!/usr/bin/env python3
# R282 main: LAW V2 with a CORRECT base-bias tracker (function-boundary aware).
# Defect in m22 (self-caught): bias window was a fixed 0x180 bytes back from the store, which
# (a) started in the middle of an instruction -> capstone desync, (b) crossed ret/nop boundaries
# into the PREVIOUS function -> wrong pre-bias. Fix: start at the enclosing function's first byte
# (scan back to a run of >=6 nops/int3), and drop all bias state at every ret.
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
def fn_start(va):
    """scan back for >=6 consecutive 0x90 or 0xCC bytes; return byte after them."""
    for back in range(6,0x600):
        o=sec_of(va-back-6)[1]
        if o is None: return va
        if text[o:o+6] in (b'\x90'*6, b'\xcc'*6):
            return va-back
    return va
def bias_at(sites_in_fn, target_off):
    """replay from function start; return dict reg->(baseReg, K) at the store."""
    m={}
    for ins in md.disasm(text[sites_in_fn:target_off+8], 0x401000+sites_in_fn):
        if ins.address>=0x401000+target_off: break
        if ins.mnemonic in ('ret','retf'): m.clear(); continue
        ops=ins.operands
        if ins.mnemonic=='lea' and len(ops)==2 and ops[0].type==X86_OP_REG:
            src=ops[1]; d=ops[0].reg
            if src.type==X86_OP_REG:
                m[d]=m.get(src.reg, ('REG',src.reg,0))
            elif src.type==X86_OP_MEM and src.mem.index==0:
                m[d]=('BIAS', src.mem.base, src.mem.disp)
            else: m.pop(d,None)
        elif ins.mnemonic=='mov' and len(ops)==2:
            if ops[0].type==X86_OP_REG:
                d=ops[0].reg
                if ops[1].type==X86_OP_REG and ops[1].reg in m: m[d]=m[ops[1].reg]
                elif ops[1].type==X86_OP_MEM and ops[1].mem.index==0 and ops[1].mem.base:
                    if ops[1].mem.disp==0: m[d]=('LOAD',ops[1].mem.base,0)
                    else: m.pop(d,None)
                else: m.pop(d,None)
        elif ins.mnemonic in ('xor','sub','add','inc','dec','and','or','movzx','movsx','shl','shr','neg','imul','div','mul','setne','sete','lea'):
            pass
        elif ins.mnemonic in ('pop','xchg'):
            if ops and ops[0].type==X86_OP_REG:
                d=ops[0].reg
                if ins.mnemonic=='xor' and len(ops)==2 and ops[1].type==X86_OP_REG and ops[0].reg==ops[1].reg:
                    m.pop(d,None)
                elif ins.mnemonic=='add' and len(ops)==2 and ops[1].type==2 and d in m:
                    t=m[d]
                    if t[0]=='BIAS': m[d]=('BIAS',t[1],t[2]+ops[1].imm)
                    else: m.pop(d,None)
                else: m.pop(d,None)
    return m
fncache={}
stat=collections.Counter(); mism=[]
for a,i,mod,rm,imm in raws:
    mdisp=VT[imm][1]
    if mod==0 and rm==5:
        stat['abs_base']+=1; continue
    if mod==2: q=2+(1 if rm==4 else 0); disp=struct.unpack_from('<i',text,i+q)[0]
    elif mod==1: q=2+(1 if rm==4 else 0); disp=struct.unpack_from('<b',text,i+q)[0]
    else: disp=0
    ins=next(md.disasm(bytes(text[i:i+12]),a))
    mem=[o.mem for o in ins.operands if o.type==X86_OP_MEM][0]
    reg=mem.base
    fs=fn_start(a-0x401000)
    key=(fs,a-0x401000)
    bm=bias_at(fs, a-0x401000)
    eff=disp
    t=bm.get(reg)
    if t and t[0]=='BIAS':
        eff=disp+t[2]; stat['base_bias_used']+=1
    if mdisp==0: stat['mdisp0_any']+=1
    elif eff==mdisp: stat['MATCH']+=1
    else:
        stat['MISMATCH']+=1
        if len(mism)<12: mism.append((hex(a),VT[imm][2],mdisp,disp,eff,ins.mnemonic+' '+ins.op_str,hex(fs)))
print('candidates %d'%len(raws))
print('stat:',dict(stat))
den=stat['MATCH']+stat['MISMATCH']
print('LAW V2: mdisp!=0 => effective_disp == mdisp : %d/%d'%(stat['MATCH'],den))
print('MISMATCH %d'%stat['MISMATCH'])
for x in mism: print('   ',x)
