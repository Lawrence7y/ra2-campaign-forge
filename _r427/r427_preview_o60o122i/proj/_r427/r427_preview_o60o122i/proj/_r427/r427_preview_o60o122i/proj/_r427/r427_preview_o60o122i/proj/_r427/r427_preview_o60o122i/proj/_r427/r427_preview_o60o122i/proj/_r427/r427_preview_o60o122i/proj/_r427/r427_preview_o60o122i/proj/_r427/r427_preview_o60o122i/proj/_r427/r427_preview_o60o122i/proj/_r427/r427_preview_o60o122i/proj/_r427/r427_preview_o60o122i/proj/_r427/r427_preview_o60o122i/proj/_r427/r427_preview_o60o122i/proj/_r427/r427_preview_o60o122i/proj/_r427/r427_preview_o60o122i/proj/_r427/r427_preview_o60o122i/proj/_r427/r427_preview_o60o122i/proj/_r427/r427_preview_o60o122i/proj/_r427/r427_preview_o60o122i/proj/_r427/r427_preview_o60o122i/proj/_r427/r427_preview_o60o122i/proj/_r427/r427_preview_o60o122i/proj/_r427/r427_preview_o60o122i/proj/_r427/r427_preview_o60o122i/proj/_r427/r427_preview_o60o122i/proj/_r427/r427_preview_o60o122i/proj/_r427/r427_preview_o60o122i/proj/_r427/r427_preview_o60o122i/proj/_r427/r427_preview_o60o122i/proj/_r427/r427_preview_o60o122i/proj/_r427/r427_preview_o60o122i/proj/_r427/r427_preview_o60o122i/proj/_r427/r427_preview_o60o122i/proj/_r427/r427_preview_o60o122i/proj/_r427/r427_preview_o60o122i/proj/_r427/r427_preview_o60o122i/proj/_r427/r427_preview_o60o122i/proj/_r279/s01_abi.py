import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import *
M=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); M.detail=True
def analyze(fn, limit=400):
    b=rd(fn,limit)
    if b is None: return None
    ins=list(M.disasm(b,fn))
    rets=[]; iat=[]; fields=set(); calls=[]
    for i in ins:
        if i.mnemonic.startswith('ret'):
            rets.append((i.address,i.op_str or 'ret0'))
            if len(rets)>=1: pass
        if i.mnemonic in ('call','jmp') and i.operands:
            op=i.operands[0]
            if op.type==capstone.x86.X86_OP_MEM and op.mem.base==0 and op.mem.index==0:
                iat.append((i.address, op.mem.disp))
            elif op.type==capstone.x86.X86_OP_IMM:
                calls.append((i.address, op.imm))
        for op in i.operands:
            if op.type==capstone.x86.X86_OP_MEM and op.mem.base in (1,9,6,7,3):  # eax ecx esi edi ebx
                fields.add((op.mem.base, op.mem.disp))
    return rets, iat, fields, calls, len(ins)
slot27=[u32(0x7e2000+4*k) for k in range(27)]
slot24=[u32(0x7e1f50+4*k) for k in range(24)]
print("=== ATC 27 ===")
for k,fn in enumerate(slot27):
    r=analyze(fn)
    if not r: print(k,hex(fn),'NOREAD'); continue
    rets,iat,fields,calls,n=r
    print(f"k={k:2d} off={4*k:#04x} fn={fn:#x} ins={n:3d} rets={[hex(a)+':'+s for a,s in rets[:3]]} iat={[hex(d) for a,d in iat][:4]} fields={sorted(fields)[:6]}")
print("=== AC 24 ===")
for k,fn in enumerate(slot24):
    r=analyze(fn)
    if not r: print(k,hex(fn),'NOREAD'); continue
    rets,iat,fields,calls,n=r
    print(f"k={k:2d} off={4*k:#04x} fn={fn:#x} ins={n:3d} rets={[hex(a)+':'+s for a,s in rets[:3]]} iat={[hex(d) for a,d in iat][:4]} fields={sorted(fields)[:6]}")
