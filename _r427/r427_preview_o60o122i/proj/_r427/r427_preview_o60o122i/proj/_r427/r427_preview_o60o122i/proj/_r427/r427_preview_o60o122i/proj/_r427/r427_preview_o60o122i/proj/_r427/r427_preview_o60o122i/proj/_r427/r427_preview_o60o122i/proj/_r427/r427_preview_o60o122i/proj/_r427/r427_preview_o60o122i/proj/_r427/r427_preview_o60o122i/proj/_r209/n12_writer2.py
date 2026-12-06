# -*- coding: utf-8 -*-
"""写回器 0x6f1550 取值源定稿 v2：实参压栈序为 push 值 -> push 键 -> push this(edi) -> call 写出器。
故在 call 处回看最近 3 条 push：p1=this, p2=键, p3=取值。"""
import sys,re,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
FAM={'eax':('eax','ax','al','ah'),'ebx':('ebx','bx','bl','bh'),'ecx':('ecx','cx','cl','ch'),
     'edx':('edx','dx','dl','dh'),'esi':('esi','si'),'edi':('edi','di'),'ebp':('ebp','bp')}
OWN={m:f for f,ms in FAM.items() for m in ms}
MEM=re.compile(r'^(?:(byte|word|dword) ptr )?(?:\[(esi) \+ (0x[0-9a-f]+)\]|\[(eax|ecx|edx|edi) \+ (0x[0-9a-f]+)\])$')
ST={0x529560:'bool',0x5275c0:'int',0x528660:'id',0x763610:'wp',0x475610:'house'}
a=0x6f1550
ins=list(md.disasm(P.RAW[P.r2o(a):P.r2o(a)+0x1800],a)); B=[]
for k,i in enumerate(ins):
    B.append(i)
    if i.mnemonic.startswith('ret'):
        n=ins[k+1] if k+1<len(ins) else None
        if n is None or n.mnemonic in ('nop','int3'): break
defs={}; rec=[]; rows=[]
for i in B:
    mn=i.mnemonic
    if mn=='mov' and ',' in i.op_str:
        d,src=[x.strip() for x in i.op_str.split(',',1)]
        f=OWN.get(d)
        if f:
            m=MEM.match(src)
            if m:
                if m.group(2): defs[f]=(int(m.group(3),16),'[esi]',i.address)
                else: defs[f]=(int(m.group(5),16),'[%s]'%m.group(4),i.address)
            elif re.match(r'^0x[0-9a-f]+$',src): defs[f]=(int(src,16),'imm',i.address)
            else: defs.pop(f,None)
    elif mn=='add' and ',' in i.op_str:
        d,v=[x.strip() for x in i.op_str.split(',',1)]
        f=OWN.get(d)
        if f and f in defs and re.match(r'^0x[0-9a-f]+$',v):
            o,h,p=defs[f]; defs[f]=(o+int(v,16),h+'+0x%x'%int(v,16),p)
    elif mn=='push':
        v=i.op_str.strip(); rec.append((i.address,v))
    elif mn=='call' and re.match(r'^0x[0-9a-f]+$',i.op_str):
        t=int(i.op_str,16)
        if t==0x763610:
            e=defs.get('ecx')
            if e: defs['eax']=(e[0],'enc(ecx='+e[1]+')',e[2])
        elif t in ST:
            p=rec[-3:]
            key=None; val=None
            for pc,v in p:
                if re.match(r'^0x8[0-9a-f]{5}$',v):
                    vv=int(v,16); s=P.cstr(vv)
                    if s and P.where(vv) in ('.data','.rdata'): key=(s.decode('latin1'),vv,pc)
                elif OWN.get(v) and v!='edi':
                    e=defs.get(OWN[v])
                    if e: val=(e[0],e[1],e[2],v)
            rows.append(dict(key=(key[0] if key else None),keypc=(key[2] if key else None),
                             kind=ST[t],storepc=i.address,target=t,
                             srcoff=(val[0] if val else None),srchow=(val[1] if val else None),
                             srcpc=(val[2] if val else None),srcreg=(val[3] if val else None),
                             pushes=[(hex(x),y) for x,y in p]))
            rec=[]
        else: rec=[]
print('WRITER 0x6f1550 ins=%d rows=%d'%(len(B),len(rows)))
for r in rows:
    print('  W %-26s %-5s src=%-6s %-14s @%-8s reg=%-3s store@%x pushes=%s'%(r['key'],r['kind'],
      ('+0x%02x'%r['srcoff']) if r['srcoff'] is not None else 'NONE',r['srchow'],
      hex(r['srcpc']) if r['srcpc'] else '-',r['srcreg'] or '-',r['storepc'],r['pushes']))
json.dump(rows,open('_r209/n12_writer2.json','w'),indent=1)
