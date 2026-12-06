# R279 lead: authoritative MIX segment table for 0x530460 (independent of card B).
import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import *
M=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); M.detail=True
ins=[i for i in M.disasm(rd(0x530460,0x2000),0x530460) if 0x530460<=i.address<0x5312a0]
print('insns',len(ins))
def s_at(v):
    s=rd(v,48)
    return s.split(b'\0')[0].decode('latin1') if s else None
# find push str; then within next 0x40 insns find call 0x5b3c20 and the next global store
rows=[]
for idx,i in enumerate(ins):
    if i.mnemonic=='push' and i.operands and i.operands[0].type==capstone.x86.X86_OP_IMM:
        v=i.operands[0].imm; t=s_at(v)
        if not t or ('.MIX' not in t): continue
        win=ins[idx:idx+90]
        ctor=[w for w in win if w.mnemonic=='call' and w.operands and w.operands[0].type==capstone.x86.X86_OP_IMM and w.operands[0].imm==0x5b3c20]
        gstore=[]; gate=[]; sentinel=[]
        for w in win:
            if w.mnemonic=='mov' and w.operands and w.operands[0].type==capstone.x86.X86_OP_MEM and w.operands[0].mem.base==0 and 0x884000<=w.operands[0].mem.disp<0x886000:
                gstore.append((hex(w.address),hex(w.operands[0].mem.disp),w.op_str.split(', ')[-1]))
            if w.mnemonic in ('test','cmp') : gate.append((hex(w.address),w.mnemonic,w.op_str))
        rows.append((i.address,v,t,ctor[0].address if ctor else None,gstore[:2],gate[:2]))
print(f"{'push':>9} {'str':24s} {'ctor':>9}  target-global   gate")
for a,v,t,c,g,ga in rows:
    print(f"{a:#9x} {t:24s} {hex(c) if c else '-':>9}  {g}  {ga}")
print('\n=== count: MIX name pushes',len(rows),'; with ctor in window',sum(1 for r in rows if r[3]))
print('\n=== ret sites and which segments hard-return ===')
rets=[i.address for i in ins if i.mnemonic.startswith('ret')]
print(' rets',[hex(x) for x in rets], 'count',len(rets))
