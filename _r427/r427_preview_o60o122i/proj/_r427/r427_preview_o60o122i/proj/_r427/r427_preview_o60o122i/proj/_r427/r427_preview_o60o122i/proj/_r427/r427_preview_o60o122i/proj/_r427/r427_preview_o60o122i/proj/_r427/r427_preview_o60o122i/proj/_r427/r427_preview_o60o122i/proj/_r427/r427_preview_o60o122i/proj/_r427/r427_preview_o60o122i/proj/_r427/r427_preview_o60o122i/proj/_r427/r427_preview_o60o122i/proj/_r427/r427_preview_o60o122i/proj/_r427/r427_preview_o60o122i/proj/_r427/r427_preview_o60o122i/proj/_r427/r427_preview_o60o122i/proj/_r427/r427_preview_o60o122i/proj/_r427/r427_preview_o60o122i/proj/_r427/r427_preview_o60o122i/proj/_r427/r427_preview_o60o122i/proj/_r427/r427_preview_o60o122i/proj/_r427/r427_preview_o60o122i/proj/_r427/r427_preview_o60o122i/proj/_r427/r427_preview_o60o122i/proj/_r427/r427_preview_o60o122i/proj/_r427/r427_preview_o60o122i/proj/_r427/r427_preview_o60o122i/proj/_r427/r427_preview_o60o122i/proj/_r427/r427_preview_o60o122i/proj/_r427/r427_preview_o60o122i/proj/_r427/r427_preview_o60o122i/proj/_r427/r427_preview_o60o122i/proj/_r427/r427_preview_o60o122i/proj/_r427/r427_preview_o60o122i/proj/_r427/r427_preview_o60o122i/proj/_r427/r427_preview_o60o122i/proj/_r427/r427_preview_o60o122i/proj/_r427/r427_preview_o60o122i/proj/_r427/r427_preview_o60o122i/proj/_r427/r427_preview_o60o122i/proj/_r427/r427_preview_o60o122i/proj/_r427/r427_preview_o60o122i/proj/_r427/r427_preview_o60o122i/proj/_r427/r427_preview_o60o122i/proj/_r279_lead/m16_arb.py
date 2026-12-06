# R279 lead m16: arbitrate audit P3 refutation — bounded vs fixed-window counting.
import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import *
M=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); M.detail=True
FAM=[('AbstractTypeClass',0x7e2000),('AITriggerTypeClass',0x7e2a50),('CampaignClass',0x7e4a28),
     ('HouseTypeClass',0x7eab58),('ScriptTypeClass',0x7f1008),('SideClass',0x7f2ec0),
     ('TagTypeClass',0x7f45c4),('TaskForceClass',0x7f4680),('TeamTypeClass',0x7f47d0),
     ('TiberiumClass',0x7f5728),('TriggerTypeClass',0x7f5904),('WarheadTypeClass',0x7f6b30),
     ('WeaponTypeClass',0x7f73b8)]
def bounded(fn):
    ins=[]
    for i in M.disasm(rd(fn,0x800),fn):
        ins.append(i)
        if i.mnemonic.startswith('ret'): break
    return ins
def fixed(fn,n=0x500):
    return list(M.disasm(rd(fn,n),fn))
def cnt(ins,t):
    return sum(1 for i in ins if i.mnemonic=='call' and i.operands and i.operands[0].type==capstone.x86.X86_OP_IMM and i.operands[0].imm==t)
print(f"{'class':22s} {'fn':>9} {'end':>9} {'bdRS':>4} {'bdWS':>4} {'fxRS':>4} {'fxWS':>4}  fn+size next-entry")
for cls,T in FAM:
    for slot in (25,26):
        fn=u32(T+4*slot)
        b=bounded(fn); f=fixed(fn)
        end=b[-1].address+b[-1].size
        print(f"{cls:18s} s{slot} {fn:#09x} {end:#09x} {cnt(b,0x528a10):4d} {cnt(b,0x528660):4d} {cnt(f,0x528a10):4d} {cnt(f,0x528660):4d}  body={len(b)} fx={len(f)}")
print("\n=== does the fixed 0x500 window overlap the next function entry? (show next entry guess) ===")
print("WeaponTypeClass s25 0x772080 + 0x500 = ",hex(0x772080+0x500))
for fn in (0x772080,0x6918a0,0x6f1090,0x511850):
    b=bounded(fn)
    print(f" {fn:#x} bounded end {b[-1].address+b[-1].size:#x} ; first insn after end: {rd(b[-1].address+b[-1].size,8).hex()}")
