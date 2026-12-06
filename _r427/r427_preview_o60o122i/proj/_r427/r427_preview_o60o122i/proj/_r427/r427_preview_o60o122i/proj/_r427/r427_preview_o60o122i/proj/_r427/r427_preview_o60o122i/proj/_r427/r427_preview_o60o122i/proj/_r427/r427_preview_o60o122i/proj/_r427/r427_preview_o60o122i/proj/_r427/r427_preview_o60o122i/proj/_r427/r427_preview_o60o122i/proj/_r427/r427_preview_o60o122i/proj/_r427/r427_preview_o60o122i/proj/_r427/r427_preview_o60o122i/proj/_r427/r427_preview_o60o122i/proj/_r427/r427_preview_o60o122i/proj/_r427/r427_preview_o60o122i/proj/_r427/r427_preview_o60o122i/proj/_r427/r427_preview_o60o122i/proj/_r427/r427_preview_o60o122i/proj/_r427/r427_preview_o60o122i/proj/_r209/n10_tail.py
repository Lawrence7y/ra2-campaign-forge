# -*- coding: utf-8 -*-
"""检测「早退 + 前向跳转越过 ret」导致的线性定体截断（QZP2 七槽语义）"""
import sys,json,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW;md=Cs(CS_ARCH_X86,CS_MODE_32)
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
def fwd(va):
    ins=lin(va); end=ins[-1].address+ins[-1].size
    tg=[]
    for i in ins:
        if i.mnemonic.startswith('j') and i.op_str.startswith('0x'):
            t=int(i.op_str,16)
            if t>=end: tg.append((i.address,i.mnemonic,t))
    return ins,end,tg
def ext_body(va,limit=0x400):
    """从入口做 CFG 覆盖：线性段 + 越界前向跳转目标继续线性展开"""
    seen=set();todo=[va];ins=[]
    while todo:
        a=todo.pop()
        if a in seen: continue
        seen.add(a)
        cur=a
        while cur<va+limit:
            if cur in seen and cur!=a: break
            seen.add(cur)
            o=P.r2o(cur)
            if o is None: break
            g=list(md.disasm(RAW[o:o+15],cur,count=1))
            if not g: break
            i=g[0];ins.append(i);cur=i.address+i.size
            if i.mnemonic in('ret','retn'): break
            if i.mnemonic.startswith('j'):
                if i.op_str.startswith('0x'):
                    t=int(i.op_str,16)
                    if t>=a+i.size and t not in seen: todo.append(t)
    ins.sort(key=lambda x:x.address)
    return ins
R={}
for name,base in (('VC 0x7eac28',0x7eac28),('TL 0x7e4dd8',0x7e4dd8)):
    s=vt(base); R[name]={}
    for k,v in enumerate(s):
        ins,end,tg=fwd(v)
        e=ext_body(v)
        R[name][k]={'va':'0x%06x'%v,'lin_n':len(ins),'lin_span':end-v,
          'fwd_targets':[('0x%06x'%a,m,'0x%06x'%t) for a,m,t in tg],
          'ext_n':len(e),'ext_lo':'0x%06x'%e[0].address,'ext_hi':'0x%06x'%(e[-1].address+e[-1].size),
          'ext_span':e[-1].address+e[-1].size-e[0].address,
          'gaps':['0x%06x..0x%06x'%(a,b) for a,b in zip([x.address+x.size for x in ins],[y.address for y in ins[1:]]) if b>a] }
# VC slot4 的隐藏段逐条
ins,end,tg=fwd(vt(0x7eac28)[4])
R['vc_slot4_lin']=['%s %s'%(i.mnemonic,i.op_str) for i in ins]
hid=list(md.disasm(RAW[P.r2o(end):P.r2o(end)+0x40],end))
R['vc_slot4_hidden']=['0x%06x: %s %s'%(i.address,i.mnemonic,i.op_str) for i in hid]
R['vc_slot5_va']='0x%06x'%vt(0x7eac28)[5]
json.dump(R,open('_r209/n10_tail.json','w'),indent=1)
for name in ('VC 0x7eac28','TL 0x7e4dd8'):
    print('==',name)
    for k in range(7):
        d=R[name][k]
        print('  slot%d %s lin=%d/%dB ext=%d span=%d fwd=%s gaps=%s'%(k,d['va'],d['lin_n'],d['lin_span'],d['ext_n'],d['ext_span'],d['fwd_targets'],d['gaps']))
print('--- vc slot4 lin ---'); print('\n'.join(R['vc_slot4_lin']))
print('--- vc slot4 hidden (0x40) ---'); print('\n'.join(R['vc_slot4_hidden']))
print('vc slot5 va',R['vc_slot5_va'])
