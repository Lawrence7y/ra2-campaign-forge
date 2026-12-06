# -*- coding: utf-8 -*-
"""R209 T1 定稿：TeamTypeClass INI 读/写双向表。
LOADER 0x6f1090（读 INI -> 写对象），WRITER 0x6f1550（读对象 -> 写 INI）。
规则（可复算、不回溯猜测）：
 L: push imm(.data cstr)=键；紧随其后的 call=读入器；读入器之后到下一个 call 之前首条 mov [esi+off],reg = 落点。
    特例：id 类键读入字符串缓冲后经 helper(0x6e6310/0x763690/0x691c00/0x6e85f0) 转换，落点在 helper 后首条 [esi+off] 写。
 W: 键 push 的前一条 push 即取值；取值寄存器若来自 mov reg,[esi+off] 记 off，若来自 call 0x763610 则回溯其 ecx=[esi+off]。
"""
import sys,re,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def body(a,cap=0x1800):
    ins=list(md.disasm(P.RAW[P.r2o(a):P.r2o(a)+cap],a)); out=[]
    for k,i in enumerate(ins):
        out.append(i)
        if i.mnemonic.startswith('ret'):
            n=ins[k+1] if k+1<len(ins) else None
            if n is None or n.mnemonic in ('nop','int3'): break
    return out
MEM=re.compile(r'^(?:(byte|word|dword) ptr )?\[esi \+ (0x[0-9a-f]+)\]$')
def memoff(o):
    m=MEM.match(o.strip()); return (m.group(1),int(m.group(2),16)) if m else (None,None)
def iskey(i):
    if i.mnemonic!='push': return None
    v=i.op_str.strip()
    if not re.match(r'^0x[0-9a-f]+$',v): return None
    vv=int(v,16)
    if P.where(vv) not in ('.data','.rdata','.text'): return None
    s=P.cstr(vv)
    return (s.decode('latin1'),vv,i.address) if s else None
RD={0x5295f0:'bool',0x5276d0:'int',0x528a10:'id',0x475540:'house'}
ST={0x529560:'bool',0x5275c0:'int',0x528660:'id',0x763610:'wp',0x475610:'house'}
HELPER={0x6e6310:'1',0x763690:'1',0x691c00:'1',0x6e85f0:'1'}
def loader(a=0x6f1090):
    B=body(a); rows=[]; key=None
    for idx,i in enumerate(B):
        k=iskey(i)
        if k: key=k; continue
        if i.mnemonic=='call' and re.match(r'^0x[0-9a-f]+$',i.op_str):
            t=int(i.op_str,16)
            if t in RD and key:
                cur=dict(key=key[0],keyaddr=key[1],keypc=key[2],kind=RD[t],rdpc=i.address,rdtarget=t,
                         via=None,size=None,off=None,storepc=None,bytes=None)
                rows.append(cur); key=None
            elif t in HELPER and rows and rows[-1]['off'] is None:
                rows[-1]['via']=rows[-1]['via'] or []
                rows[-1]['via'].append((t,i.address))
        # 任何 mov [esi+off],reg 若最近一行尚未定落点，则绑到该行
        if i.mnemonic=='mov' and ',' in i.op_str and rows and rows[-1]['off'] is None:
            d,src=[x.strip() for x in i.op_str.split(',',1)]
            sz,off=memoff(d)
            if off is not None:
                rows[-1].update(size=sz,off=off,storepc=i.address,bytes=i.bytes.hex())
    return B,rows
def writer(a=0x6f1550):
    B=body(a); rows=[]; key=None; lastreg=None; wp_src={}
    for idx,i in enumerate(B):
        k=iskey(i)
        if k:
            key=k
            # 取值 = 键 push 的前一条 push
            src=None
            j=idx-1
            while j>=0 and B[j].mnemonic not in ('push',):
                if B[j].mnemonic=='mov' and B[j].op_str.startswith('ecx,') : break
                j-=1
            if j>=0 and B[j].mnemonic=='push':
                v=B[j].op_str.strip()
                if re.match(r'^0x[0-9a-f]+$',v):
                    src=('imm',int(v,16),B[j].address)
                elif v in wp_src:
                    src=('reg',wp_src[v][0],wp_src[v][1],v)
            rows.append(dict(key=k[0],keypc=k[2],keyaddr=k[1],src=src,kind=None,storepc=None,target=None))
            continue
        if i.mnemonic=='mov' and ',' in i.op_str:
            d,src2=[x.strip() for x in i.op_str.split(',',1)]
            sz,off=memoff(src2)
            if off is not None and re.match(r'^(eax|ebx|ecx|edx|esi|edi|ebp)$',d):
                lastreg=(off,i.address,d)
        if i.mnemonic=='call' and re.match(r'^0x[0-9a-f]+$',i.op_str):
            t=int(i.op_str,16)
            if t==0x763610 and lastreg:
                wp_src['eax']=(lastreg[0],lastreg[1])
            if t in ST and rows and rows[-1]['storepc'] is None:
                rows[-1].update(kind=ST[t],storepc=i.address,target=t)
    return B,rows
LB,L=loader(); WB,W=writer()
print('=== LOADER 0x6f1090 ins=%d [0x%x,0x%x) ret=%s rows=%d'%(len(LB),LB[0].address,LB[-1].address+LB[-1].size,[(hex(i.address),i.op_str) for i in LB if i.mnemonic.startswith('ret')],len(L)))
for r in L:
    print('  L %-26s %-5s off=%s sz=%-5s key@%x rd@%x via=%s store@%s %s'%(r['key'],r['kind'],
      ('+0x%02x'%r['off']) if r['off'] is not None else 'NONE', r['size'],r['keypc'],r['rdpc'],
      [(hex(x[0]),hex(x[1])) for x in (r['via'] or [])], hex(r['storepc']) if r['storepc'] else '-', r['bytes']))
print('=== WRITER 0x6f1550 ins=%d [0x%x,0x%x) ret=%s rows=%d'%(len(WB),WB[0].address,WB[-1].address+WB[-1].size,[(hex(i.address),i.op_str) for i in WB if i.mnemonic.startswith('ret')],len(W)))
for r in W:
    s=r['src']
    print('  W %-26s %-5s key@%x src=%-22s store@%s'%(r['key'],r['kind'],r['keypc'],
      (('%s+0x%02x@%x'%(s[3] if len(s)>3 else '',s[1],s[2])) if s and s[0]=='reg' else (('imm 0x%x@%x'%(s[1],s[2])) if s else 'NONE')),
      hex(r['storepc']) if r['storepc'] else '-'))
Lm={r['key']:r for r in L}; Wm={r['key']:r for r in W}
print('\n=== 键集比对 ===')
print('L=%d W=%d same=%s'%(len(Lm),len(Wm),set(Lm)==set(Wm)))
print('onlyL=',sorted(set(Lm)-set(Wm)),' onlyW=',sorted(set(Wm)-set(Lm)))
ok=[];bad=[]
for k in sorted(set(Lm)&set(Wm)):
    lo=Lm[k]['off']; ws=Wm[k]['src']
    wo=ws[1] if (ws and ws[0]=='reg') else None
    (ok if (lo is not None and wo==lo) else bad).append((k,lo,wo,Lm[k]['kind'],Wm[k]['kind']))
print('对称一致 %d 键:'%len(ok))
for k,lo,wo,lk,wk in ok: print('   %-26s +0x%02x  L=%-5s W=%-5s'%(k,lo,lk,wk))
print('不一致/缺 %d 键:'%len(bad))
for k,lo,wo,lk,wk in bad: print('   %-26s L_off=%s W_off=%s L=%-5s W=%-5s'%(k,('+0x%02x'%lo) if lo is not None else 'NONE',('+0x%02x'%wo) if wo is not None else 'NONE',lk,wk))
json.dump(dict(loader=L,writer=W),open('_r209/n10_def.json','w'),indent=1,default=str)
