# -*- coding: utf-8 -*-
import sys,json,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW;md=Cs(CS_ARCH_X86,CS_MODE_32)
def bd(va,lim=3000):
    ins=[];cur=va
    while cur<va+lim:
        o=P.r2o(cur)
        if o is None: break
        g=list(md.disasm(RAW[o:o+15],cur,count=1))
        if not g: break
        i=g[0];ins.append(i);cur=i.address+i.size
        if i.mnemonic in('ret','retn'): break
    return ins
def txt(va): return ['%s %s'%(i.mnemonic,i.op_str) for i in bd(va)]
def vt(vf,mx=400):
    s=[];c=vf
    while len(s)<=mx:
        v=P.dw(c)
        if v is None or P.where(v)!='.text': break
        s.append(v);c+=4
    return s
R={}
R['vc_slot1']=txt(vt(0x7eac28)[1])
R['tl_slot1']=txt(vt(0x7e4dd8)[1])
R['vc_slot6']=txt(vt(0x7eac28)[6])
R['tl_slot6']=txt(vt(0x7e4dd8)[6])
R['tl_slot5']=txt(vt(0x7e4dd8)[5])
R['vc_slot5']=txt(vt(0x7eac28)[5])
R['vc_slot0']=txt(vt(0x7eac28)[0])
R['nf_58a470']=txt(0x58a470)   # VC SubzoneTrackingStruct slot0 58
R['nf_58a5b0']=txt(0x58a5b0)   # DVC SubzoneTrackingStruct slot0 45
R['nf_69d4b0']=txt(0x69d4b0)   # VC Wstring slot0 43
R['nf_765c20']=txt(0x765c20)   # DVC rc_ptr slot0 26
json.dump(R,open('_r209/n9_slot1.json','w'),indent=1)
for k in ('vc_slot0','vc_slot1','tl_slot1','vc_slot5','tl_slot5','vc_slot6','tl_slot6','nf_58a470','nf_58a5b0','nf_69d4b0','nf_765c20'):
    print('=== %s (%d) ==='%(k,len(R[k]))); print('\n'.join(R[k]))
