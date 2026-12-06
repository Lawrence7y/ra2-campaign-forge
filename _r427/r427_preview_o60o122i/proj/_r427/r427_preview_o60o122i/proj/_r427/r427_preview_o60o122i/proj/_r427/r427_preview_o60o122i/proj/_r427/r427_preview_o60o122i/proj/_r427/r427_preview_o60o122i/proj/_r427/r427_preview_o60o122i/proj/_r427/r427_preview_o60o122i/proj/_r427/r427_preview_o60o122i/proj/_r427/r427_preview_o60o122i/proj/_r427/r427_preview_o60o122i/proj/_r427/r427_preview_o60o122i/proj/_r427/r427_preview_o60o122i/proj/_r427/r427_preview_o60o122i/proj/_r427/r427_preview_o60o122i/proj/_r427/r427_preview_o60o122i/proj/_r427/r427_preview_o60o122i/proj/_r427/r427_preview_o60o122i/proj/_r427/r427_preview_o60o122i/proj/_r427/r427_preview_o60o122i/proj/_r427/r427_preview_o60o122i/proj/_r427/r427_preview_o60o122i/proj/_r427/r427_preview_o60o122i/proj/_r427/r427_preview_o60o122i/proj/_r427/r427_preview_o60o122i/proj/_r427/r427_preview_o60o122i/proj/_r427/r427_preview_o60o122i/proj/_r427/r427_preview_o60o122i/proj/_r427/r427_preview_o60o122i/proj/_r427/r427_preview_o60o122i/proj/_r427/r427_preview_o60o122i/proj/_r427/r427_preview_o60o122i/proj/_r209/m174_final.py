# -*- coding: utf-8 -*-
"""R209-s16 m174（主会话复算·定稿）：B_lim 口径下的 Q 族唯一例外 + 10 个未定界样本取证"""
import sys,json,bisect
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW; r2o=P.r2o
MD=Cs(CS_ARCH_X86,CS_MODE_32)
d=json.load(open('_r209/m173.json'))
det={int(k,16):v for k,v in d['detail'].items()}
QB=[f for f,v in det.items() if v[1]=='Q']
noHR=[f for f in QB if not det[f][7]]
print('B_lim Q 族=%d ；其中体内无 HRESULT 的=%d : %s'%(len(QB),len(noHR),[hex(x) for x in noHR]))
X=[f for f,v in det.items() if v[1].startswith('X')]
print('\nB_lim 未定界样本=%d'%len(X))
for f in sorted(X):
    o=r2o(f); b=RAW[o:o+12]
    print('  %08x bytes=%s tail_mn=%s detailA=%s/%dB'%(f,b.hex(),det[f][1],det[f][0],det[f][4]))
print('\n0x414290 定稿：A=%s/%dB → B=%s/%dB'%(det[0x414290][0],det[0x414290][4],det[0x414290][1],det[0x414290][5]))
# 逐字节确认 0x414290 的 0x5e 长度与末尾 padding
o=r2o(0x414290)
print('0x414290..0x4142f0 bytes =',RAW[o:o+0x60].hex())
# 73B 峰值：B 口径体长分布再确认（含 386/392 差异的 6 例）
n73A=[f for f,v in det.items() if v[4]==73]
print('\nA 口径 73B 样本=%d ；其 B 口径体长=%s'%(len(n73A),sorted(set(det[f][5] for f in n73A))))
five=[f for f in n73A if det[f][5]!=73]
print('A=73B 但 B!=73B 的样本=%d : %s'%(len(five),[(hex(f),det[f][5]) for f in sorted(five)]))
for f in sorted(five)[:6]:
    o2=r2o(f); print('   %08x B体=%dB 末指令=%s %s'%(f,det[f][5],'ret',det[f][1]))
