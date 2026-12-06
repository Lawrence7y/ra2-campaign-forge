import pefile, capstone, struct, gc
from collections import defaultdict
PE='ra2bench/gamemd.exe'
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),base+s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
data=open(PE,'rb').read()
def sec_of(va):
    for t in secs:
        if t[1]<=va<t[1]+t[2]: return t
def va2off(va):
    t=sec_of(va); return t[3]+(va-t[1])
TEXT=0x401000; TEXTEND=0x7e1000; TOFF=va2off(TEXT)
TG={0xb0cb78:'slot_map',0xb0c1c0:'slot_array',0xb0cbdc:'slot_map_end',0xb0cb20:'slot_array_end',
    0xb0cc1c:'bind_PlanningMode',0xb0cd24:'bind_AttackMove',0xb0cb3c:'bind_Beacon',0xb0c1b8:'bind_Cheer',
    0xb0cb68:'bind_Guard',0xb0cb6c:'bind_Stop',0xb0cc20:'bind_Team01',0xb0cc28:'bind_Team02',
    0xb0cd28:'bind_Team03',0xb0cb38:'bind_TypeSelect',0x8427d0:'cmd_name_table',0x8427fc:'cmd_name_end',
    0xac4cf4:'notify_flag',0xac4b80:'sink_ptr',0xac4bf4:'cnt_array',0xb0cb70:'slot_map+?0xb0cb70'}
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True; md.skipdata=True
CAS=capstone.CS_AC_WRITE
hits=defaultdict(list); nins=0
CH=0x10000
a=TEXT
while a<TEXTEND:
    end=min(a+CH,TEXTEND)
    blob=data[va2off(a):va2off(a)+CH+16]
    for ins in md.disasm(blob,a):
        if ins.address>=end: break
        nins+=1
        if ins.id==0: continue
        for i,op in enumerate(ins.operands):
            if op.type==capstone.x86.X86_OP_MEM:
                d=op.mem.disp
                if d in TG:
                    k='W' if (op.access&CAS) else 'R'
                    hits[d].append((ins.address,ins.mnemonic,ins.op_str,k,i))
            elif op.type==capstone.x86.X86_OP_IMM:
                v=op.imm&0xffffffff
                if v in TG:
                    hits[v].append((ins.address,ins.mnemonic,ins.op_str,'I',i))
    a=end; gc.collect()
print('instructions=%d'%nins)
for d in TG:
    h=hits.get(d,[])
    agg=defaultdict(int)
    for x in h: agg[x[3]]+=1
    print('### %-20s %08x n=%d %s'%(TG[d],d,len(h),dict(agg)))
    for x in h: print('     %s %08x %-8s %-44s op%d'%(x[3],x[0],x[1],x[2],x[4]))
