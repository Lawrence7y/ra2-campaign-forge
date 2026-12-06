import sys; sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import rd,u32,sec_of
import capstone
MD=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
TEXT_HI=0x401000+0x3df38d
def fn(f,cap=0x1000):
    b=rd(f,min(cap,TEXT_HI-f)); out=[];e=f
    for i in MD.disasm(b,f):
        out.append(i); e=i.address+i.size
        if i.mnemonic.startswith('ret'):
            n=rd(e,4)
            if n is None or n[:1] in (b'\x90',b'\xcc',b''): return out,e
    return out,e
def cnt(f,t): return sum(1 for i in fn(f)[0] if i.mnemonic=='call' and i.op_str=='0x%x'%t)
CLS=[("AbstractTypeClass",0x7e2000),("AITriggerTypeClass",0x7e2a50),("CampaignClass",0x7e4a28),
     ("HouseTypeClass",0x7eab58),("ScriptTypeClass",0x7f1008),("SideClass",0x7f2ec0),
     ("TagTypeClass",0x7f45c4),("TaskForceClass",0x7f4680),("TeamTypeClass",0x7f47d0),
     ("TiberiumClass",0x7f5728),("TriggerTypeClass",0x7f5904),("WarheadTypeClass",0x7f6b30),
     ("WeaponTypeClass",0x7f73b8)]
print("%-18s | %-8s %-6s %-22s %s | %-8s %-6s %-22s %s"%("class","s25","n","last-insn","R/W","s26","n","last-insn","R/W"))
for nm,A in CLS:
    for sl in (0x64,0x68):
        f=u32(A+sl); I,e=fn(f); last=I[-1]
        r,w=cnt(f,0x528a10),cnt(f,0x528660)
        if sl==0x64: row="  %-18s| 0x%06x %-6d %-22s R%d/W%d"%(nm,f,len(I),last.mnemonic+' '+last.op_str,r,w)
        else: print(row+" | 0x%06x %-6d %-22s R%d/W%d"%(f,len(I),last.mnemonic+' '+last.op_str,r,w))
print("\n# growth of WriteString counts when subclass chains to base SaveToINI 0x410b90:")
for nm,A in CLS:
    f=u32(A+0x68)
    chained=any(i.mnemonic=='call' and i.op_str=='0x410b90' for i in fn(f)[0])
    print("  %-18s s26=0x%06x chains_base_0x410b90=%s W=%d R=%d"%(nm,f,chained,cnt(f,0x528660),cnt(f,0x528a10)))
