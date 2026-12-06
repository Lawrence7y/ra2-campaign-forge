# -*- coding: utf-8 -*-
"""R209 T1 定稿：TeamTypeClass vtable 0x7f47d0 slot[25]=0x6f1090 (ReadINI) 与 slot[26]=0x6f1550 (写回)
的 键<->对象偏移 双向对称表。33 键全表，两臂独立解码，逐键比对。
关键修正（相对 n11/n12）：
  (a) 取值寄存器必须在 push 时刻冻结快照，不能在 call 时刻重读（其间常有 mov ecx,ebx 覆盖）；
  (b) add reg,0x24 是对象指针解引用后的名字字段偏移，不得折叠进对象偏移。
"""
import sys,re,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
FAM={'eax':('eax','ax','al','ah'),'ebx':('ebx','bx','bl','bh'),'ecx':('ecx','cx','cl','ch'),
     'edx':('edx','dx','dl','dh'),'esi':('esi','si'),'edi':('edi','di'),'ebp':('ebp','bp')}
OWN={m:f for f,ms in FAM.items() for m in ms}
MEM=re.compile(r'^(?:(byte|word|dword) ptr )?(?:\[(esi) \+ (0x[0-9a-f]+)\]|\[(eax|ecx|edx|edi|ebx) \+ (0x[0-9a-f]+)\])$')
def body(a,cap=0x1800):
    ins=list(md.disasm(P.RAW[P.r2o(a):P.r2o(a)+cap],a)); out=[]
    for k,i in enumerate(ins):
        out.append(i)
        if i.mnemonic.startswith('ret'):
            n=ins[k+1] if k+1<len(ins) else None
            if n is None or n.mnemonic in ('nop','int3'): break
    return out
RD={0x5295f0:'bool',0x5276d0:'int',0x528a10:'sid',0x475540:'house'}
ST={0x529560:'bool',0x5275c0:'int',0x528660:'sid',0x763610:'wp',0x475610:'house'}
HELP={0x6e6310:'',0x763690:'dec',0x691c00:'',0x6e85f0:''}
def loader(a=0x6f1090):
    B=body(a); rows=[]; key=None
    for i in B:
        v=i.op_str.strip() if i.mnemonic=='push' else ''
        if i.mnemonic=='push' and re.match(r'^0x8[0-9a-f]{5}$',v):
            vv=int(v,16)
            if P.where(vv) in ('.data','.rdata'):
                s=P.cstr(vv)
                if s: key=(s.decode('latin1'),vv,i.address); continue
        if i.mnemonic=='call' and re.match(r'^0x[0-9a-f]+$',i.op_str):
            t=int(i.op_str,16)
            if t in RD and key:
                rows.append(dict(key=key[0],keypc=key[2],kind=RD[t],rdpc=i.address,rdtarget=t,
                                 helper=None,size=None,off=None,storepc=None,bytes=None)); key=None
            elif t in HELP and rows and rows[-1]['off'] is None and rows[-1]['storepc'] is None:
                rows[-1]['helper']=HELP[t] or 'conv'
        if i.mnemonic=='mov' and ',' in i.op_str and rows and rows[-1]['off'] is None:
            d,src=[x.strip() for x in i.op_str.split(',',1)]
            m=MEM.match(d)
            if m and m.group(2):
                rows[-1].update(size=m.group(1),off=int(m.group(3),16),storepc=i.address,bytes=i.bytes.hex())
    return B,rows
def writer(a=0x6f1550):
    B=body(a); rows=[]; defs={}; rec=[]
    for i in B:
        mn=i.mnemonic
        if mn=='mov' and ',' in i.op_str:
            d,src=[x.strip() for x in i.op_str.split(',',1)]
            f=OWN.get(d)
            if f:
                m=MEM.match(src)
                if m and m.group(2): defs[f]=(int(m.group(3),16),'[esi]','direct',i.address)
                elif m: defs[f]=(int(m.group(5),16),'[%s]'%m.group(4),'derived',i.address)
                elif re.match(r'^0x[0-9a-f]+$',src): defs[f]=(int(src,16),'imm','imm',i.address)
                else: defs.pop(f,None)
        elif mn=='add' and ',' in i.op_str:
            d,v=[x.strip() for x in i.op_str.split(',',1)]
            f=OWN.get(d)
            if f and f in defs and re.match(r'^0x[0-9a-f]+$',v):
                o,h,w,p=defs[f]; defs[f]=(o,h+'+0x%x(deref)'%int(v,16),w,p)
        elif mn=='push':
            v=i.op_str.strip(); f=OWN.get(v)
            if f: rec.append(('reg',i.address,f,defs.get(f)))
            else: rec.append(('imm',i.address,v,None))
        elif mn=='call' and re.match(r'^0x[0-9a-f]+$',i.op_str):
            t=int(i.op_str,16)
            if t==0x763610:
                e=defs.get('ecx')
                if e: defs['eax']=(e[0],'enc('+e[1]+')','enc',e[3])
            elif t in ST:
                key=None; val=None
                for kind,pc,v,e in rec[-3:]:
                    if kind=='imm' and re.match(r'^0x8[0-9a-f]{5}$',v):
                        vv=int(v,16); s=P.cstr(vv)
                        if s and P.where(vv) in ('.data','.rdata'): key=(s.decode('latin1'),vv,pc)
                    elif kind=='reg' and v!='edi' and e: val=e
                rows.append(dict(key=(key[0] if key else None),keypc=(key[2] if key else None),
                                 kind=ST[t],storepc=i.address,srcoff=(val[0] if val else None),
                                 srchow=(val[1] if val else None),srcpc=(val[3] if val else None)))
                rec=[]
            else: rec=[]
    return B,rows
LB,L=loader(); WB,W=writer()
print('LOADER 0x6f1090 ins=%d [0x%x,0x%x) rets=%s rows=%d'%(len(LB),LB[0].address,LB[-1].address+LB[-1].size,[(hex(i.address),i.op_str) for i in LB if i.mnemonic.startswith('ret')],len(L)))
for r in L: print('  L %-26s %-5s off=%-6s sz=%-5s key@%x rd@%x help=%-5s store@%s %s'%(r['key'],r['kind'],
   ('+0x%02x'%r['off']) if r['off'] is not None else 'NONE',r['size'],r['keypc'],r['rdpc'],r['helper'] or '-',
   hex(r['storepc']) if r['storepc'] else '-',r['bytes']))
print('WRITER 0x6f1550 ins=%d [0x%x,0x%x) rets=%s rows=%d'%(len(WB),WB[0].address,WB[-1].address+WB[-1].size,[(hex(i.address),i.op_str) for i in WB if i.mnemonic.startswith('ret')],len(W)))
for r in W: print('  W %-26s %-5s off=%-6s src=%-18s @%-8s store@%x'%(r['key'],r['kind'],
   ('+0x%02x'%r['srcoff']) if r['srcoff'] is not None else 'NONE',r['srchow'] or '-',
   hex(r['srcpc']) if r['srcpc'] else '-',r['storepc']))
Lm={r['key']:r for r in L}; Wm={r['key']:r for r in W}
print('\n=== 双向键集 ===\nL=%d W=%d same=%s  onlyL=%s onlyW=%s'%(len(Lm),len(Wm),set(Lm)==set(Wm),sorted(set(Lm)-set(Wm)),sorted(set(Wm)-set(Lm))))
ok=[];bad=[]
for k in sorted(set(Lm)&set(Wm)):
    lo=Lm[k]['off']; wo=Wm[k]['srcoff']
    (ok if (lo is not None and wo==lo) else bad).append((k,lo,wo))
print('对称一致 %d / %d 键:'%(len(ok),len(set(Lm)&set(Wm))))
for k,lo,wo in ok: print('   %-26s +0x%02x  (L kind=%s / W kind=%s)'%(k,lo,Lm[k]['kind'],Wm[k]['kind']))
if bad:
    print('不一致 %d:'%len(bad))
    for k,lo,wo in bad: print('   %-26s L=%s W=%s'%(k,('+0x%02x'%lo) if lo is not None else 'NONE',('+0x%02x'%wo) if wo is not None else 'NONE'))
json.dump(dict(loader=L,writer=W),open('_r209/n13_final.json','w'),indent=1)
