# -*- coding: utf-8 -*-
"""R279 m18: authoritative function-body recovery by CFG walk (no padding heuristic).
Body(fn) = set of instruction addresses reachable from fn by fall-through and
intra-function branches, stopping at ret and at any unconditional jmp to an
address outside .text. Calls are not followed. Hard caps prevent runaway."""
import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import *
MD=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); MD.detail=True
TEXT_LO,TEXT_HI=0x401000,0x401000+0x3df38d
def decode_window(lo,hi):
    d={}
    b=rd(lo,hi-lo)
    if b is None: return d
    for i in MD.disasm(b,lo):
        d[i.address]=i
    return d
def body(fn,maxn=6000,budget_bytes=0x1200):
    d=decode_window(fn,fn+budget_bytes)
    seen={}; work=[fn]; n=0
    while work and n<maxn:
        a=work.pop()
        while a in d and a not in seen:
            i=d[a]; seen[a]=i; n+=1
            mn=i.mnemonic
            if mn.startswith('ret'): break
            if mn=='jmp':
                tgt=None
                if i.operands and i.operands[0].type==capstone.x86.X86_OP_IMM: tgt=i.operands[0].imm
                if tgt is not None and TEXT_LO<=tgt<TEXT_HI: work.append(tgt)
                break
            if mn.startswith('j') and i.operands and i.operands[0].type==capstone.x86.X86_OP_IMM:
                t=i.operands[0].imm
                if TEXT_LO<=t<TEXT_HI: work.append(t)
            a=a+i.size
    return seen
def ncall(seen,t):
    return sum(1 for i in seen.values() if i.mnemonic=='call' and i.operands
               and i.operands[0].type==capstone.x86.X86_OP_IMM and i.operands[0].imm==t)
print("=== CFG bodies for the three interfaces + 13-family slots 25/26 ===")
for fn,label in ((0x410a60,'ATC s25'),(0x410b90,'ATC s26')):
    s=body(fn)
    print(f" {label} {fn:#x}: insns={len(s)} end={max(s):#x} +{max(s)+s[max(s)].size:#x} RS={ncall(s,0x528a10)} WS={ncall(s,0x528660)}")
print()
FAM=[('AbstractTypeClass',0x7e2000),('AITriggerTypeClass',0x7e2a50),('CampaignClass',0x7e4a28),
     ('HouseTypeClass',0x7eab58),('ScriptTypeClass',0x7f1008),('SideClass',0x7f2ec0),
     ('TagTypeClass',0x7f45c4),('TaskForceClass',0x7f4680),('TeamTypeClass',0x7f47d0),
     ('TiberiumClass',0x7f5728),('TriggerTypeClass',0x7f5904),('WarheadTypeClass',0x7f6b30),
     ('WeaponTypeClass',0x7f73b8)]
print(f"{'class':20s} {'s25':>9} {'n':>4} {'RS':>3} {'WS':>3} | {'s26':>9} {'n':>4} {'RS':>3} {'WS':>3}")
bad=[]
for cls,T in FAM:
    f25,f26=u32(T+4*25),u32(T+4*26)
    a=body(f25); b=body(f26)
    print(f"{cls:20s} {f25:#09x} {len(a):4d} {ncall(a,0x528a10):3d} {ncall(a,0x528660):3d} | "
          f"{f26:#09x} {len(b):4d} {ncall(b,0x528a10):3d} {ncall(b,0x528660):3d}")
    if ncall(a,0x528660)!=0 or ncall(b,0x528a10)!=0 or ncall(a,0x528a10)==0 or ncall(b,0x528660)==0:
        bad.append(cls)
print(' direction-law violations:',bad)
