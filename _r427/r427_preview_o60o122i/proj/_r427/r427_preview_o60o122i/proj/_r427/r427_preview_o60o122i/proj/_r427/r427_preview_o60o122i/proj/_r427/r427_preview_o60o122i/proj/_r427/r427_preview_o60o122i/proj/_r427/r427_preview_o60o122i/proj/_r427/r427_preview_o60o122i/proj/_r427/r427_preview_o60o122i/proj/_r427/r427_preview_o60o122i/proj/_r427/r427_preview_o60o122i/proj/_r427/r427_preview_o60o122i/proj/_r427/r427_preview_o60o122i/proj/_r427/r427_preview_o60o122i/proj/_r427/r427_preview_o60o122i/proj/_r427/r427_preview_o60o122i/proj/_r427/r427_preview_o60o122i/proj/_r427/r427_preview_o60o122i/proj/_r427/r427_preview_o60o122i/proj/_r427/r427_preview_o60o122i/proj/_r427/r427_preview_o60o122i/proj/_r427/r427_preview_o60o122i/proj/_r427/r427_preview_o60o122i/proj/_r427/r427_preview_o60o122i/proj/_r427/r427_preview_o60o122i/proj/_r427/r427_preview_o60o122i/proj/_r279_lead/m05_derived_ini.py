import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import *
M=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); M.detail=True
# derived slot25 (LoadFromINI) / slot26 (SaveToINI) overrides
CASES=[('TaskForceClass',0x6e8420,0x6e8510),('TeamTypeClass',0x6f1090,0x6f1550),
       ('TriggerTypeClass',0x727240,0x7276a0),('TagTypeClass',0x6e6080,0x6e6160),
       ('ScriptTypeClass',0x6918a0,0x6917f0),('AITriggerTypeClass',0x41f580,0x41fb10),
       ('CampaignClass',0x46ccd0,0x410b90),('HouseTypeClass',0x511850,0x410b90)]
for cls,loadfn,savefn in CASES:
    for tag,fn in (('slot25',loadfn),('slot26',savefn)):
        calls=[]; strs=[]; n=0
        for i in M.disasm(rd(fn,0x400),fn):
            n+=1
            if i.mnemonic=='call':
                for op in i.operands:
                    if op.type==capstone.x86.X86_OP_IMM:
                        calls.append(op.imm)
                        if op.imm in (0x528a10,0x528660,0x5283d0,0x529160,0x526810):
                            pass
            if i.mnemonic=='push' and i.operands and i.operands[0].type==capstone.x86.X86_OP_IMM:
                v=i.operands[0].imm
                s=rd(v,32)
                if s and 0x20<=s[0]<0x7f:
                    strs.append((i.address,v,s.split(b'\0')[0].decode('latin1')))
            if i.mnemonic.startswith('ret'):
                break
        ini=[hex(c) for c in calls if c in (0x528a10,0x528660,0x5283d0,0x529160,0x526b00,0x526810,0x5257c0,0x52b390)]
        print(f"{cls:18s} {tag} {fn:#x} n={n:3d} ini_calls={ini} strings={[t for _,_,t in strs][:8]}")
