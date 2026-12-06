import struct
from lib import *
def rd32(va):
    b=rd(va,4); return struct.unpack("<I",b)[0] if len(b)==4 else None
# instruction-boundary check: decode from candidate; entry valid if decodes at exactly that address
def entry_ok(va):
    b=rd(va,16)
    if not b: return False
    ins=list(MD.disasm_lite(b,va))
    return bool(ins) and ins[0][0]==va
TARGETS={
 "CreateTeam":0x535cc0,"SetInfantryTab":0x535f10,"SetUnitTab":0x535fa0,"SetDefenseTab":0x535e50,
 "SetStructureTab":0x535d90,"SidebarDown":0x537240,"SidebarUp":0x5371b0,"View1":0x537350,
 "SetView1":0x537710,"Follow":0x537910,"MultiplayerSync":0x537af0,"MultiplayerDebug":0x537a90,
 "SelectTeam":0x536080,"Taunt":0x536350,"ScreenCapture":0x537bc0,"Delete":0x537f90,
 "Options":0x5372d0,"PlanningMode":0x536750,
}
print("== entry boundary + first 6 insns ==")
for n,va in TARGETS.items():
    ok=entry_ok(va)
    line=[]
    for a,sz,mn,op in list(dis(va,32))[:6]:
        line.append("%s %s"%(mn,op))
    print("%-16s %08x ok=%s | %s"%(n,va,ok," ; ".join(line)))
