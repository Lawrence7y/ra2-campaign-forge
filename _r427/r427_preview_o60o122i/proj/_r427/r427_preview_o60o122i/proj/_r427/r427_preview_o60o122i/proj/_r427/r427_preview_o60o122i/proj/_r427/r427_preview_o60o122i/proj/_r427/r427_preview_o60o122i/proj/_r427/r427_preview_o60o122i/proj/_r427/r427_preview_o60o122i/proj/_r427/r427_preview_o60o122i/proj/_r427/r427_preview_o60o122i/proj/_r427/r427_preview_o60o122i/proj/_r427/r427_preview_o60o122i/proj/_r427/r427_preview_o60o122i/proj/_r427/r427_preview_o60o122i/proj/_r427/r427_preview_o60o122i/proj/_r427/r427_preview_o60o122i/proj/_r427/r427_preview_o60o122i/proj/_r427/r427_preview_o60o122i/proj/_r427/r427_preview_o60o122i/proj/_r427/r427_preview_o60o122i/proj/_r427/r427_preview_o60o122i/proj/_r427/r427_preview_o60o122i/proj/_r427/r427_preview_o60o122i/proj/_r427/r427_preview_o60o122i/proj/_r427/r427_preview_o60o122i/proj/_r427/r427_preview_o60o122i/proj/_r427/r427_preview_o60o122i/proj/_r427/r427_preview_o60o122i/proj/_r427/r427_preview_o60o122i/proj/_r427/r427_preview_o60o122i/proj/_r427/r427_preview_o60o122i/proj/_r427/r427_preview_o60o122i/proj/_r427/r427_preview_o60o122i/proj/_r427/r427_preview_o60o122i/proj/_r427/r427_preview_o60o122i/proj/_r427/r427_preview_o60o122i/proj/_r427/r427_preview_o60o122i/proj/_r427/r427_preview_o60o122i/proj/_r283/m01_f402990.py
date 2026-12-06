# R283 m01: function 0x402990 body forensics + caller/writer census (R282 K-II leftover)
import sys,struct
sys.path.insert(0,'_r279')
from common import B,SECS,sec_of,dw
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86 import X86_OP_IMM,X86_OP_MEM,X86_REG_ESP,X86_REG_EBP
md=Cs(CS_ARCH_X86,CS_MODE_32)
md.detail=True
mds=Cs(CS_ARCH_X86,CS_MODE_32)   # lite
TEXT=('.text',0x401000,0x3df38d,0x1000,0x3e0000)
res=[]
def chk(n,c,d=''):
    res.append((n,bool(c))); print(("PASS " if c else "FAIL ")+n+("  "+str(d) if d!='' else ""))
def bytes_at(va,n):
    nm,o=sec_of(va)
    if o is None: return None
    return B[o:o+n]
def dis(va,n,detail=True):
    b=bytes_at(va,min(n,256))
    m=md if detail else mds
    return list(m.disasm(b,va))
ENT=0x402990
print("== T1 body boundary ==")
b=bytes_at(ENT,64); print("entry bytes:",b[:48].hex())
ins=dis(ENT,0x600,True)
# find first ret / jmp-out
end=None; rets=[]; calls=[]; jmps_out=[]
i=0
for x in ins:
    if x.mnemonic=='ret' or x.mnemonic.startswith('ret'):
        rets.append(x.address); end=x.address+x.size; break
    if x.mnemonic=='jmp' and x.operands and x.operands[0].type==X86_OP_IMM and not (ENT<=x.operands[0].imm<x.address):
        jmps_out.append((x.address,x.operands[0].imm))
print("first ret:",hex(rets[0]) if rets else None,"next-nonfill:", hex(rets[0]+1) if rets else None)
print("insn count to first ret:",len([x for x in ins if x.address<(rets[0]+1)]) if rets else 'NA')
print("all rets in window:",[hex(r) for r in rets])
print("jmp-out:",[(hex(a),hex(t)) for a,t in jmps_out])
L=[];C=[]
for x in ins:
    if x.address> (rets[0] if rets else ENT+0x300): break
    if x.mnemonic=='call':
        o=x.operands[0]
        if o.type==X86_OP_IMM: C.append((x.address,o.imm,'imm'))
        elif o.type==X86_OP_MEM: C.append((x.address,(o.mem.base,o.mem.index,o.mem.disp),'mem:'+x.op_str))
    if o_abs:=None: pass
print("\n== T2 calls in body ==", len(C))
for a,t,k in C: print("  %08x %s %s"%(a,k,hex(t) if isinstance(t,int) else str(t)))
print("\n== T3 absolute mem operands (mov/movzx/lea/push) ==")
ABS=[];FLD=[]
for x in ins:
    if x.address> (rets[0] if rets else ENT+0x300): break
    for o in x.operands:
        if o.type==X86_OP_MEM:
            if o.mem.base==0 and o.mem.index==0 and o.mem.disp:
                ABS.append((x.address,x.mnemonic,x.op_str,o.mem.disp,o.size))
            elif o.mem.base in (X86_REG_EBP,) or o.mem.base in (X86_REG_ESP,):
                continue
            else:
                FLD.append((x.address,x.mnemonic,x.op_str,o.mem.disp,o.size,o.mem.base))
        elif o.type==X86_OP_IMM and x.mnemonic=='push' and 0x800000<=o.imm<0xb80000:
            ABS.append((x.address,'push',x.op_str,o.imm,0))
print("abs count:",len(ABS))
for a,m,s,v,w in ABS: print("  %08x %-8s %-32s %08x w=%d"%(a,m,s,v,w))
print("\n== T4 [reg+disp] fields (non-esp/ebp), disp histogram ==")
import collections
h=collections.Counter(d for _,_,_,d,_,_ in FLD)
for d,c in sorted(h.items())[:24]: print("  disp 0x%x : %d"%(d&0xffffffff,c))
print("total fields:",len(FLD))
for a,m,s,d,w,r in FLD[:30]: print("  %08x %-6s %-28s disp=0x%x w=%d"%(a,m,s,d&0xffffffff,w))

print("\n== T5 image-wide callers of 0x402990 (lite scan) ==")
tb=bytes_at(0x401000,TEXT[2])
sites=[]
for i2 in range(len(tb)-5):
    if tb[i2]==0xe8:
        rel=struct.unpack_from('<i',tb,i2+1)[0]
        va=0x401000+i2
        if va+5+rel==ENT: sites.append(va)
print("call sites:",len(sites),[hex(s) for s in sites])

print("\n== T6 writers/readers of globals seen in body ==")
GLOB=sorted({v for _,_,_,v,_ in ABS if v>=0x800000})
print("globals in body:",[hex(g) for g in GLOB])
for g in GLOB:
    tgt=struct.pack('<I',g); rd=[];wr=[]
    for off in range(len(tb)-6):
        if tb[off:off+4]!=tgt and tb[off+1:off+5]!=tgt and tb[off+2:off+6]!=tgt: continue
        va=0x401000+off
        for start in (va-1,va-2,va-3,va):
            try:
                xs=dis(start,16,False)
            except Exception: continue
            if not xs or xs[0].address!=start: continue
            x=xs[0]
            if x.size<4 or any(o.type==X86_OP_MEM and o.mem.base==0 and o.mem.index==0 and o.mem.disp==g for o in md.disasm(bytes_at(start,x.size),start).__iter__().__next__().operands):
                pass
            break
    # simpler: textual scan of disasm_lite over whole text is too slow; use targeted disasm from candidate offsets
    print("  GLOBAL %08x : (targeted scan below)"%g)

print("\n== CTRL ==")
chk("P1 entry first byte a1 (mov eax,moffs32)", b[0]==0xa1, hex(b[0]))
chk("P2 first insn mnemonic mov imm-target 0x87de2c", ins[0].mnemonic=='mov' and ins[0].op_str.endswith('0x87de2c'), ins[0].op_str)
chk("P3 body has >=1 ret", len(rets)>=1, len(rets))
chk("P4 body insn count 40..120", 40<=len([x for x in ins if x.address<=(rets[0] if rets else 0)])<=120, len([x for x in ins if x.address<=(rets[0] if rets else 0)]))
chk("P5 caller count >=1", len(sites)>=1, len(sites))
chk("N1 wrong-entry 0x402991 must NOT decode a1", bytes_at(0x402991,1)[0]!=0xa1, hex(bytes_at(0x402991,1)[0]))
chk("N2 wrong-entry 0x40298f must not match P2", not (bytes_at(0x40298f,1)[0]==0xa1), hex(bytes_at(0x40298f,1)[0]))
chk("N3 field histogram must be non-empty", len(FLD)>0, len(FLD))
f=sum(1 for _,c in res if not c)
print("\nTOTAL %d PASS %d FAIL %d"%(len(res),len(res)-f,f))
