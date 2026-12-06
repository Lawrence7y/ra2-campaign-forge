# -*- coding: utf-8 -*-
"""R208 第三段 A：IAT 全量命名（PE 导入表解析）+ 关键槽定位。"""
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
RAW=P.RAW
pe=struct.unpack_from('<I',RAW,0x3c)[0]
NSEC=struct.unpack_from('<H',RAW,pe+6)[0]
OPTSZ=struct.unpack_from('<H',RAW,pe+20)[0]
IB=struct.unpack_from('<I',RAW,pe+24+28)[0]
# 数据目录项 1 = import
ddoff=pe+24+96
imp_rva,imp_sz=struct.unpack_from('<II',RAW,ddoff+8)
print('Import dir RVA=%#x size=%#x'%(imp_rva,imp_sz))
def o(rva): 
    for s in P.SECS:
        if s['lo']<=IB+rva<s['hi_file']: return s['rawptr']+(IB+rva-s['lo'])
    return None
MAP={}
desc=o(imp_rva); n=0
while True:
    ilt,ts,fc,nm,iat=struct.unpack_from('<IIIII',RAW,desc)
    if nm==0 and iat==0: break
    dll=P.RAW[o(nm):P.RAW.find(b'\0',o(nm))].decode('latin1')
    t=o(ilt or iat); k=0
    while True:
        e=struct.unpack_from('<I',RAW,t+4*k)[0]
        if e==0: break
        if e&0x80000000: nmv='#%d'%(e&0xffff)
        else:
            oo=o(e); nmv=RAW[oo+2:RAW.find(b'\0',oo+2)].decode('latin1')
        MAP[IB+iat+4*k]=dll+'!'+nmv; k+=1; n+=1
    desc+=20
print('IAT 槽数 =',n,'  映射条目 =',len(MAP))
import json
json.dump({('%x'%k):v for k,v in sorted(MAP.items())},open('/home/t628/projects/ra2-campaign-forge/_r208/iat_map.json','w'),indent=0)
lo=min(MAP); hi=max(MAP)
print('IAT VA 范围 %#x..%#x（连续=%s）'%(lo,hi+4,hi+4-lo==4*len(MAP)))
for a in (0x7e1494,0x7e14b0,0x7e11d4,0x7e11d8,0x7e1530,0x7e14a4):
    print('  %#x -> %s'%(a,MAP.get(a,'<非 IAT>')))
dlls={}
for v in MAP.values(): dlls[v.split('!')[0]]=dlls.get(v.split('!')[0],0)+1
print('DLL 分布:',dlls)
