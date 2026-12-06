import sys; sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import rd,u32,sec_of,SECS
import capstone
MD=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
def fn(fn,cap=0x800):
    b=rd(fn,min(cap,0x401000+0x3df38d-fn)); out=[];e=fn
    for i in MD.disasm(b,fn):
        out.append(i); e=i.address+i.size
        if i.mnemonic.startswith('ret'):
            n=rd(e,4)
            if n is None or n[:1] in (b'\x90',b'\xcc',b''): return out,e
    return out,e
def cts(f): return [hex(int(i.op_str,16)) for i in fn(f)[0] if i.mnemonic=='call' and i.op_str.startswith('0x')]
print("### BSS check 0x887680/0x887684/0x887688 (None=not in raw => zero-init):",
      rd(0x887680,4), rd(0x887684,4), rd(0x887688,4), " sec=",sec_of(0x887680)[0])
print("### .data raw VA range: 0x%x..0x%x"%(0x812000,0x812000+0x6c000))
print("\n### 0x526b00 (called first in P1 slot25) ---")
for i in fn(0x526b00,0x120)[0]:
    print("  %x: %-20s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print("\n### per-class slot25/slot26 call TARGET ORDER (direction proof)")
CLS=[("AbstractTypeClass",0x7e2000),("AITriggerTypeClass",0x7e2a50),("CampaignClass",0x7e4a28),
     ("HouseTypeClass",0x7eab58),("ScriptTypeClass",0x7f1008),("SideClass",0x7f2ec0),
     ("TagTypeClass",0x7f45c4),("TaskForceClass",0x7f4680),("TeamTypeClass",0x7f47d0),
     ("TiberiumClass",0x7f5728),("TriggerTypeClass",0x7f5904),("WarheadTypeClass",0x7f6b30),
     ("WeaponTypeClass",0x7f73b8)]
for nm,A in CLS:
    s25,s26=u32(A+0x64),u32(A+0x68)
    print("  %-18s s25=0x%06x %s"%(nm,s25,cts(s25)))
    print("  %-18s s26=0x%06x %s"%("",s26,cts(s26)))
