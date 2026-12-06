# -*- coding: utf-8 -*-
import sys,json,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW;md=Cs(CS_ARCH_X86,CS_MODE_32)
def ext(va,limit=0x800):
    seen=set();todo=[va];ins=[]
    while todo:
        a=todo.pop()
        if a in seen: continue
        cur=a
        while cur<va+limit:
            if cur in seen: break
            seen.add(cur)
            o=P.r2o(cur)
            if o is None: break
            g=list(md.disasm(RAW[o:o+15],cur,count=1))
            if not g: break
            i=g[0];ins.append(i);cur=i.address+i.size
            if i.mnemonic in('ret','retn'): break
            if i.mnemonic.startswith('j') and i.op_str.startswith('0x'):
                t=int(i.op_str,16)
                if t>=cur and t not in seen: todo.append(t)
    ins.sort(key=lambda x:x.address);return ins
TARGETS={'vc0':0x512ae0,'vc1':0x512c40,'vc2':0x512c80,'vc3':0x512d30,'vc4':0x512d60,'vc5':0x512da0,'vc6':0x5128f0,
         'tl0':0x477990,'tl1':0x477c30,'tl2':0x477e10,'tl3':0x477840,'tl4':0x477f10,'tl5':0x477870,'tl6':0x477890,
         'dvc_int_slot2':0x47a000}
R={}
for k,v in TARGETS.items():
    ins=ext(v)
    R[k]={'va':'0x%06x'%v,'n':len(ins),'text':['0x%06x %s %s'%(i.address,i.mnemonic,i.op_str) for i in ins]}
    # this-relative 字段访问：仅 ecx / (esi,edi 在 mov X,ecx 之后)
    thisr={'ecx','esi','edi'}
    fs=set()
    for i in ins:
        for m in re.finditer(r'\[(e[a-z]{2}|esp)\s*\+\s*(0x[0-9a-f]+)\]',i.op_str):
            if m.group(1) in thisr and i.op_str.split(',')[0].strip().startswith(('mov','movzx','movsx')) or True:
                fs.add(int(m.group(2),16))
    R[k]['offsets_all_this_regs']=sorted(fs)
json.dump(R,open('_r209/n15_text.json','w'),indent=1)
for k in ('vc2','tl2'):
    print('===== %s n=%d ====='%(k,R[k]['n'])); print('\n'.join(R[k]['text']))
