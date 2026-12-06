# -*- coding: utf-8 -*-
"""26 个 0x510f60 调用点与 21 个 0x510ed0 调用点的配对关系（每个 0x510ed0 调用点之前是否紧跟 0x510f60）。"""
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
S=[x for x in P.SECS if x['name']=='.text'][0]
lo=S['lo']; raw=P.RAW[S['rawptr']:S['rawptr']+S['rawsize']]
def calls(t):
    out=[]
    for i in range(len(raw)-5):
        if raw[i]==0xE8 and lo+i+5+struct.unpack_from('<i',raw,i+1)[0]==t: out.append(lo+i)
    return out
v=calls(0x510f60); k=calls(0x510ed0)
print('validity(0x510f60)=%d idx(0x510ed0)=%d'%(len(v),len(k)))
paired=0
for c in k:
    near=[x for x in v if 0<c-x<=0x20]
    print('  0x%x  prev-validity=%s'%(c,[hex(x) for x in near]))
    if near: paired+=1
print('paired=%d/%d'%(paired,len(k)))
print('validity sites without idx follow-up:',[hex(x) for x in v if not any(0<y-x<=0x20 for y in k)])
print('CONTROLS')
print('  [C1] v set contains 0x6f10e5 ->',0x6f10e5 in v)
print('  [C2] v set contains 0x6f1586 ->',0x6f1586 in v)
print('  [C3] v set contains 0x6f2083 ->',0x6f2083 in v)
print('  [C4] k set contains 0x6e0ad1 ->',0x6e0ad1 in k)
