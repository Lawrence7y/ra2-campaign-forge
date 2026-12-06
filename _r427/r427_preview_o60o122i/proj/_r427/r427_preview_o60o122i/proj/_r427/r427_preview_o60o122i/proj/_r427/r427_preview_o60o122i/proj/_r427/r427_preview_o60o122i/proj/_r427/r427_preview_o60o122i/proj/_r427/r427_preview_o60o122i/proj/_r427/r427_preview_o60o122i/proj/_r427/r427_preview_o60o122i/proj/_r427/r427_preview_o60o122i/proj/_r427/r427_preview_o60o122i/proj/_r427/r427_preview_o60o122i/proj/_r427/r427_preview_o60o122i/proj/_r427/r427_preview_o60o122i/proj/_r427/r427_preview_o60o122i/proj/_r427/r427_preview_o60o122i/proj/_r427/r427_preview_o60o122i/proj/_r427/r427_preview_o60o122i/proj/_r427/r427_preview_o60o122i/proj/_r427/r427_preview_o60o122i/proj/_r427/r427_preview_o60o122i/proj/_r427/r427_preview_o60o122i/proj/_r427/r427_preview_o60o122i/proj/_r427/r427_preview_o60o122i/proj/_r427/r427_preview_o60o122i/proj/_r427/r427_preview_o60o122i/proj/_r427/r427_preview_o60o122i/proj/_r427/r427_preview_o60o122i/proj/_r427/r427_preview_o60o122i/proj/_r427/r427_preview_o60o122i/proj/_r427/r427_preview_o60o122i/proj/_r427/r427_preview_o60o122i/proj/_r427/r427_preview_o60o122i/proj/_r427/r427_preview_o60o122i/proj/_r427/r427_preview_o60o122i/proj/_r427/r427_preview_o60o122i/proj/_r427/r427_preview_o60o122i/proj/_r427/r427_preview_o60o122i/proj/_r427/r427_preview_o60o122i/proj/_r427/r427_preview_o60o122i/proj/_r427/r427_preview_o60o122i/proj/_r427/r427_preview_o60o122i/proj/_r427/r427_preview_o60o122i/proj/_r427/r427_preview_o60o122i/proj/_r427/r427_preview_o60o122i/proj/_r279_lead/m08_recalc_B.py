# R279 lead: independent recalc of card B (MIX loader 0x530460) claims.
import sys, re, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import *
M=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); M.detail=True
print("=== 1) function end / rets (independent) ===")
ins=[]
for i in M.disasm(rd(0x530460,0x2000),0x530460):
    ins.append(i)
    if i.address>0x5312a0: break
inr=[i for i in ins if 0x530460<=i.address<0x5312a0]
rets=[(hex(i.address),i.op_str or 'c3') for i in inr if i.mnemonic.startswith('ret')]
print(' insn count in [0x530460,0x5312a0):',len(inr))
print(' rets:',rets)
print(' last insn:',hex(inr[-1].address),inr[-1].bytes.hex(),inr[-1].mnemonic)
nb=rd(0x531293,13); print(' padding 0x531293..:',nb.hex() if nb else None)
n1=M.disasm(rd(0x5312a0,8),0x5312a0); print(' next fn 0x5312a0:',[(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str) for i in n1])
print("\n=== 2) call 0x4739f0 sites inside ===")
c=[hex(i.address) for i in inr if i.mnemonic=='call' and i.operands and i.operands[0].type==capstone.x86.X86_OP_IMM and i.operands[0].imm==0x4739f0]
print(' count',len(c),c)
print("\n=== 3) push->12-insn window: does a cmp/test+jcc follow? ===")
for idx,i in enumerate(inr):
    if i.mnemonic=='push' and i.operands and i.operands[0].type==capstone.x86.X86_OP_IMM:
        v=i.operands[0].imm
        s=rd(v,40)
        if not (s and 0x20<=s[0]<0x7f): continue
        t=s.split(b'\0')[0].decode('latin1')
        if '.MIX' not in t and '%02d' not in t: continue
        win=inr[idx+1:idx+13]
        chk=[(hex(w.address),w.mnemonic,w.op_str) for w in win if w.mnemonic in ('cmp','test')]
        jc=[(hex(w.address),w.mnemonic,w.op_str) for w in win if w.mnemonic.startswith('j')]
        print(f"  push {v:#x} {t!r:22s} @{i.address:#x} cmp/test={chk[:2]} jcc={jc[:2]}")
print("\n=== 4) globals written with ebp(0)/immediate near those segments ===")
for i in inr:
    if i.mnemonic=='mov' and 'dword ptr [0x884' in i.op_str:
        print(f"  {i.address:#x} {i.op_str}")
print("\n=== 5) direct call targets (dedup) ===")
tg=sorted({i.operands[0].imm for i in inr if i.mnemonic=='call' and i.operands and i.operands[0].type==capstone.x86.X86_OP_IMM})
print(' ',len(tg),[hex(x) for x in tg])
print("\n=== 6) call [reg+disp] inside ===")
vc=[(hex(i.address),i.op_str) for i in inr if i.mnemonic=='call' and i.operands and i.operands[0].type==capstone.x86.X86_OP_MEM]
print(' count',len(vc)); print(' ',vc[:40])
