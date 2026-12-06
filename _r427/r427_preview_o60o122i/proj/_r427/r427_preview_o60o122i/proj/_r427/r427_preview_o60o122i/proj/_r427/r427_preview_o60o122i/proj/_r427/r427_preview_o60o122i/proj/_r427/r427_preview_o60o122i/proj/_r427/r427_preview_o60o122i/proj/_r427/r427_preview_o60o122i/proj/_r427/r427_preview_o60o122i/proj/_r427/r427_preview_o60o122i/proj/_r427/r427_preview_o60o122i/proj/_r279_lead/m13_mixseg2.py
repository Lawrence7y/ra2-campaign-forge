# R279 lead m13: per-ctor-callsite target global for 0x530460 (precise: 8 insns after call).
import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import *
M=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); M.detail=True
ins=[i for i in M.disasm(rd(0x530460,0x2000),0x530460) if 0x530460<=i.address<0x5312a0]
idx={i.address:k for k,i in enumerate(ins)}
print("=== every call 0x5b3c20 inside 0x530460: preceding push-string + following store ===")
for k,i in enumerate(ins):
    if i.mnemonic=='call' and i.operands and i.operands[0].type==capstone.x86.X86_OP_IMM and i.operands[0].imm==0x5b3c20:
        # search back for nearest push imm string
        t=None; pa=None
        for w in reversed(ins[max(0,k-8):k]):
            if w.mnemonic=='push' and w.operands and w.operands[0].type==capstone.x86.X86_OP_IMM:
                s=rd(w.operands[0].imm,48)
                if s:
                    cand=s.split(b'\0')[0].decode('latin1')
                    if cand and all(32<=ord(c)<127 for c in cand): t=cand; pa=w.address; break
        after=ins[k+1:k+9]
        store=[(hex(w.address),w.op_str) for w in after if w.mnemonic=='mov' and 'dword ptr [0x88' in w.op_str]
        chk=[(hex(w.address),w.mnemonic,w.op_str) for w in after if w.mnemonic in ('cmp','test')]
        jc=[(hex(w.address),w.mnemonic,w.op_str) for w in after if w.mnemonic.startswith('j')]
        print(f"  ctor@{i.address:#08x} <- push {t!r} @{hex(pa) if pa else '-'}")
        print(f"     after: store={store} cmp/test={chk[:1]} jcc={jc[:2]}")
print("\n=== feature-gate loads (mov bl / test bl) with their call 0x4739f0 ===")
for k,i in enumerate(ins):
    if i.mnemonic=='call' and i.operands and i.operands[0].type==capstone.x86.X86_OP_IMM and i.operands[0].imm==0x4739f0:
        nxt=[(hex(w.address),w.op_str) for w in ins[k+1:k+8] if w.mnemonic in ('mov','test','cmp')]
        print(f"  cfgobj@{i.address:#08x}: {nxt[:4]}")
