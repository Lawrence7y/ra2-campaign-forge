# -*- coding: utf-8 -*-
"""R211 m1：IAT 全表解析（独立复算基线）"""
import struct,sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185'); import pe185 as P
RAW=P.RAW; r2o=P.r2o; dw=P.dw
pe=struct.unpack_from('<I',RAW,0x3c)[0]
NSEC=struct.unpack_from('<H',RAW,pe+6)[0]; OPTSZ=struct.unpack_from('<H',RAW,pe+20)[0]
IB=struct.unpack_from('<I',RAW,pe+24+28)[0]
opt=pe+24
DD=opt+96
def dd(i): return struct.unpack_from('<II',RAW,DD+8*i)
imp_rva,imp_sz=dd(1)
print('ImportDir rva=0x%x size=0x%x'%(imp_rva,imp_sz))
o=r2o(IB+imp_rva); IAT={}; dlls=[]; ordinal=0
while True:
    oft,ts,fc,nm,ft=struct.unpack_from('<IIIII',RAW,o)
    if oft==0 and nm==0 and ft==0: break
    name=RAW[r2o(IB+nm):RAW.find(b'\0',r2o(IB+nm))].decode('latin1')
    t=r2o(IB+(oft or ft)); slot=IB+ft; n=0
    while True:
        v=struct.unpack_from('<I',RAW,t)[0]
        if v==0: break
        if v&0x80000000:
            IAT[slot]=('%s.#%d'%(name,v&0x7fffffff)); ordinal+=1
        else:
            ho=r2o(IB+v); e=RAW.find(b'\0',ho+2)
            IAT[slot]='%s.%s'%(name,RAW[ho+2:e].decode('latin1'))
        slot+=4; t+=4; n+=1
    dlls.append((name,n)); o+=20
print('DLLs=%d total_slots=%d ordinal_slots=%d'%(len(dlls),len(IAT),ordinal))
for nm,n in dlls: print('   %-24s %4d'%(nm,n))
for a in (0x7e1144,0x7e11c8,0x7e11cc,0x7e15d8,0x7e1288,0x7e1240,0x7e1384,0x7e11e0,0x7e1280):
    print('  slot 0x%08x -> %s'%(a,IAT.get(a)))
print('  反控 0x7e0000 ->',IAT.get(0x7e0000))
# 正控断言
ok=True
for a,exp in [(0x7e15d8,'CoRegisterClassObject'),(0x7e1240,'GetModuleHandleA'),(0x7e11c8,'InterlockedIncrement')]:
    v=IAT.get(a,'')
    r= v.endswith(exp); ok = ok and r
    print('  正控 %s %s %s'%('PASS' if r else 'FAIL',hex(a),v))
print('  反控 %s'%('PASS' if IAT.get(0x7e0000) is None else 'FAIL'))
