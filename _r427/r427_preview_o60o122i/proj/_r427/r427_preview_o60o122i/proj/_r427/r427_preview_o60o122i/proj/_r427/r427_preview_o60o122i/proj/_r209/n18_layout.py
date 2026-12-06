# -*- coding: utf-8 -*-
"""三模板对象字段布局归属：构造器写集 + 七槽逐槽字段访问方向（读/写）"""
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
def lin(va,lim=3000):
    ins=[];cur=va
    while cur<va+lim:
        o=P.r2o(cur)
        if o is None: break
        g=list(md.disasm(RAW[o:o+15],cur,count=1))
        if not g: break
        i=g[0];ins.append(i);cur=i.address+i.size
        if i.mnemonic in('ret','retn'): break
    return ins
def vt(vf,mx=400):
    s=[];c=vf
    while len(s)<=mx:
        v=P.dw(c)
        if v is None or P.where(v)!='.text': break
        s.append(v);c+=4
    return s
DISP=re.compile(r'\[(esi|edi|ecx)\s*\+\s*(0x[0-9a-f]+)\]')
def rw(ins0):
    """返回 {off: {'r':[addr],'w':[addr]}}，仅 this 寄存器 esi/edi/ecx"""
    out={}
    for i in ins0:
        m=DISP.search(i.op_str)
        if not m: continue
        off=int(m.group(2),16)
        first=i.op_str.split(',')[0]
        is_w = '[' in first
        d=out.setdefault(off,{'r':[],'w':[]})
        (d['w'] if is_w else d['r']).append('0x%06x'%i.address)
    return out
R={}
# 构造器：VC 版 0x5138f0 / DVC 版 0x512dc0（QZN1 已定）
for nm,va in (('VC_ctor_0x5138f0',0x5138f0),('DVC_ctor_0x512dc0',0x512dc0),
              ('VC_ctor_0x513940',0x513940),('DVC_ctor_0x513190',0x513190)):
    E=ext(va);L=lin(va)
    R[nm]={'lin_n':len(L),'ext_n':len(E),'ret':[i.op_str for i in E if i.mnemonic in('ret','retn')],
           'rw':rw(E),'vtables_installed':[('0x%06x'%i.address,i.op_str) for i in E if re.search(r'mov dword ptr \[e[a-z]{2}\], 0x7[0-9a-f]{5}',i.op_str)]}
# 七槽读写面
for nm,vf in (('VC',0x7eac28),('DVC',0x7eac88),('TL',0x7eac08)):
    R[nm]={}
    for k,v in enumerate(vt(vf)):
        E=ext(v)
        R[nm][k]={'va':'0x%06x'%v,'lin_n':len(lin(v)),'ext_n':len(E),'rw':rw(E),
                  'calls':['0x%06x %s'%(i.address,i.op_str) for i in E if i.mnemonic=='call']}
json.dump(R,open('_r209/n18_layout.json','w'),indent=1)
for nm in ('VC_ctor_0x5138f0','DVC_ctor_0x512dc0','VC_ctor_0x513940','DVC_ctor_0x513190'):
    d=R[nm];print('==',nm,'lin',d['lin_n'],'ext',d['ext_n'],d['ret'])
    print('   write offs',sorted(k for k,v in d['rw'].items() if v['w']))
    print('   read  offs',sorted(k for k,v in d['rw'].items() if v['r']))
    print('   vtables',[x[1] for x in d['vtables_installed']])
for nm in ('VC','DVC','TL'):
    print('=====',nm)
    for k in range(7):
        d=R[nm][k]
        print('  slot%d %s lin=%d ext=%d W=%s R=%s'%(k,d['va'],d['lin_n'],d['ext_n'],
              sorted(x for x,v in d['rw'].items() if v['w']),
              sorted(x for x,v in d['rw'].items() if v['r'])))
