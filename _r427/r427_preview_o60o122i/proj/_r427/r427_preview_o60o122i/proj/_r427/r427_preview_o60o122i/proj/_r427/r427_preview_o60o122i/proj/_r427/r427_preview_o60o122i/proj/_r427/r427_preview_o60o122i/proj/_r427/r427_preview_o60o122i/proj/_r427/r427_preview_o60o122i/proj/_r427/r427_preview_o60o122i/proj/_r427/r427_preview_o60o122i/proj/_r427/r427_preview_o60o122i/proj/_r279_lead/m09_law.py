# R279 lead: cross-class law for slots 25/26 (INI read/write) + per-class override table.
import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import *
from n_util import _data
M=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); M.detail=True
FAM=[('AbstractTypeClass',0x7e2000),('AITriggerTypeClass',0x7e2a50),('CampaignClass',0x7e4a28),
     ('HouseTypeClass',0x7eab58),('ScriptTypeClass',0x7f1008),('SideClass',0x7f2ec0),
     ('TagTypeClass',0x7f45c4),('TaskForceClass',0x7f4680),('TeamTypeClass',0x7f47d0),
     ('TiberiumClass',0x7f5728),('TriggerTypeClass',0x7f5904),('WarheadTypeClass',0x7f6b30),
     ('WeaponTypeClass',0x7f73b8)]
def calls(fn,maxn=0x500):
    c=collections.Counter(); n=0
    for i in M.disasm(rd(fn,maxn),fn):
        n+=1
        if i.mnemonic=='call' and i.operands and i.operands[0].type==capstone.x86.X86_OP_IMM:
            c[i.operands[0].imm]+=1
        if i.mnemonic.startswith('ret'): break
    return c,n
print("=== law: slot25 must call ReadString(0x528a10), never WriteString(0x528660); slot26 the reverse ===")
print(f"{'class':22s} {'slot25 fn':>10s} {'RS':>3s} {'WS':>3s} {'slot26 fn':>10s} {'RS':>3s} {'WS':>3s}  verdict")
bad=[]
for cls,T in FAM:
    f25=u32(T+4*25); f26=u32(T+4*26)
    c25,n25=calls(f25); c26,n26=calls(f26)
    ok=(c25[0x528a10]>0 and c25[0x528660]==0 and c26[0x528660]>0 and c26[0x528a10]==0)
    if not ok: bad.append(cls)
    print(f"{cls:22s} {f25:#010x} {c25[0x528a10]:3d} {c25[0x528660]:3d} {f26:#010x} {c26[0x528a10]:3d} {c26[0x528660]:3d}  {'OK' if ok else 'VIOLATION'}")
print(' violations:',bad)
print("\n=== per-class slot11 (type id) / slot12 (object size) / slot17 (IsDead?) / slot20/21 ===")
print(f"{'class':22s} {'s11 fn':>9s} {'val':>7s} {'s12 fn':>9s} {'val':>7s} {'s3/5/6/11/12 stubs':>20s} {'overridden slots':>40s}")
base=[u32(0x7e2000+4*k) for k in range(27)]
for cls,T in FAM:
    cur=[u32(T+4*k) for k in range(27)]
    over=[k for k in range(27) if cur[k]!=base[k]]
    f11,f12=cur[11],cur[12]
    def imm(fn):
        for i in M.disasm(rd(fn,0x10),fn):
            if i.mnemonic=='mov' and i.op_str.startswith('eax, 0x'): return i.op_str.split(', ')[1]
            if i.mnemonic.startswith('ret'): break
        return '-'
    stubs=[k for k in (3,5,6,11,12) if cur[k]==0x4c9150]
    print(f"{cls:22s} {f11:#09x} {imm(f11):>7s} {f12:#09x} {imm(f12):>7s} {str(stubs):>20s} {str(over)[:40]:>40s}")
