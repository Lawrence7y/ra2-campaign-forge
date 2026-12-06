# R279 lead: independent recalc of card A claims (slot 11/12 GetTypeID/GetObjectSize).
import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import *
M=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); M.detail=True
def small(fn,maxn=0x40):
    out=[]
    for i in M.disasm(rd(fn,maxn),fn):
        out.append((i.address,i.bytes.hex(),i.mnemonic,i.op_str))
        if i.mnemonic.startswith('ret'): break
    return out
CASES=[('WarheadTypeClass',0x7f6b30),('WeaponTypeClass',0x7f73b8),('TeamTypeClass',0x7f47d0),
       ('TaskForceClass',0x7f4680),('TagTypeClass',0x7f45c4),('TiberiumClass',0x7f5728),
       ('ScriptTypeClass',0x7f1008),('SideClass',0x7f2ec0),('AITriggerTypeClass',0x7e2a50),
       ('AbstractTypeClass',0x7e2000)]
print(f"{'class':22s} {'slot0x2c fn':>11s} {'ret':>5s} {'slot0x30 fn':>11s} {'ret':>5s}  values")
for cls,T in CASES:
    f11=u32(T+4*11); f12=u32(T+4*12)
    a=small(f11); b=small(f12)
    def val(ins):
        # find mov eax,imm
        for ad,bh,mn,ops in ins:
            if mn=='mov' and ops.startswith('eax, 0x'): return ops.split(', ')[1]
        return '-'
    print(f"{cls:22s} {f11:#011x} {(a[-1][3] or '0'):>5s} {f12:#011x} {(b[-1][3] or '0'):>5s}  {val(a)} / {val(b)}")
print("\n=== bodies of WarheadTypeClass slot11/12 ===")
for f in [u32(0x7f6b30+44),u32(0x7f6b30+48)]:
    print(f' {f:#x}')
    for ad,bh,mn,ops in small(f,0x20): print('   ',hex(ad),bh,mn,ops)
print("\n=== 0x4c9150 reuse slots ===")
for base,label in ((0x7e2000,'ATC27'),(0x7e1f50,'AC24')):
    n=27 if '27' in label else 24
    r=[k for k in range(n) if u32(base+4*k)==0x4c9150]
    print(' ',label,r)
print("\n=== inherited prefix diff (0..22) ===")
print(' ',[k for k in range(23) if u32(0x7e2000+4*k)!=u32(0x7e1f50+4*k)])
