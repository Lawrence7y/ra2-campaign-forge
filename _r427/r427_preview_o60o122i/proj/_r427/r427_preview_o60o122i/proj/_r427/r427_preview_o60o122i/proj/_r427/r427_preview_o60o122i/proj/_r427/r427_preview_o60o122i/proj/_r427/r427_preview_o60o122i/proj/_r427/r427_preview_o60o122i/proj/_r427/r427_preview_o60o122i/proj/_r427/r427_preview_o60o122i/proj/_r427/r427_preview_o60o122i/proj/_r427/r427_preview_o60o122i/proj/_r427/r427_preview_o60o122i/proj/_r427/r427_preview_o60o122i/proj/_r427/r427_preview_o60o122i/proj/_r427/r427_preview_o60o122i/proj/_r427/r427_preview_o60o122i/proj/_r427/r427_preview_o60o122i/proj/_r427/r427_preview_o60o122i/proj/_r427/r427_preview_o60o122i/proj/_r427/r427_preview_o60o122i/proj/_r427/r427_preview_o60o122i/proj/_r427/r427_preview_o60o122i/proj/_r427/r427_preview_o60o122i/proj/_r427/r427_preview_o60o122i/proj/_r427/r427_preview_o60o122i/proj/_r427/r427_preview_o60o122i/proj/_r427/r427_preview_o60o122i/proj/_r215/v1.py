# -*- coding: utf-8 -*-
"""R215 主会话独立复算：LC_MONETARY 0x7d6830 / LC_NUMERIC 0x7d6624 / LC_TIME 0x7d60b5 三回调定体
纪律：md_l 分块线性扫描(<=64KB)；定体用有界 CFG(访问集8000/指令6000)；仅命中地址开 detail。"""
import sys,struct,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
P=[];F=[]
def ck(n,c,d=''): (P if c else F).append('%s | %s'%(n,d))
def one(a):
    o=X.r2o(a)
    if o is None: return None
    for i in X.md_d.disasm(R[o:o+16],a): return i
    return None
def decn(a,n,maxb=800):
    o=X.r2o(a); out=[]
    for i in X.md_d.disasm(R[o:o+maxb],a):
        out.append(i)
        if len(out)>=n: break
    return out
def cfg(entry,maxins=6000,maxvisit=8000):
    seen={};work=[entry]
    while work:
        a=work.pop()
        while True:
            if len(seen)>=maxvisit: raise RuntimeError('visit overflow %x'%entry)
            if a in seen or not(lo<=a<hi): break
            i=one(a)
            if i is None: break
            seen[a]=i
            if len(seen)>maxins: raise RuntimeError('insn overflow %x'%entry)
            m=i.mnemonic
            if m.startswith('ret') or m in ('int3','hlt'): break
            if m=='jmp':
                t=i.operands[0]
                if t.type==2: a=t.imm; continue
                break
            if m.startswith('j') or m.startswith('loop'):
                t=i.operands[0]
                if t.type==2 and lo<=t.imm<hi: work.append(t.imm)
                a=i.address+i.size; continue
            a=i.address+i.size
    return [seen[a] for a in sorted(seen)]
def lin():
    for base in range(lo,hi,0x10000):
        end=min(base+0x10000,hi); o=X.r2o(base)
        for a,sz,mn,ops in X.md_l.disasm_lite(R[o:X.r2o(end)],base):
            yield a,sz,mn,ops
LIN=None
def census(va):
    global LIN
    if LIN is None: LIN=list(lin())
    tok='[0x%x]'%va; rd=[];wr=[]
    for a,sz,mn,ops in LIN:
        if tok in ops:
            if ',' in ops:
                dst=ops.split(',')[0].strip()
                wm=mn in ('mov','and','or','xor','add','sub','not','neg')
                (wr if (wm and dst.endswith(tok)) else rd).append((a,mn,ops))
            else:
                (wr if mn in ('inc','dec','not','neg') else rd).append((a,mn,ops))
    return rd,wr
def e8(t):
    seg=R[X.r2o(lo):X.r2o(hi)]; out=[];i=0
    while True:
        i=seg.find(b'\xe8',i)
        if i<0: break
        if i+5<=len(seg) and lo+i+5+struct.unpack_from('<i',seg,i+1)[0]==t: out.append(lo+i)
        i+=1
    return out
def d32(va):
    o=X.r2o(va)
    return None if o is None else struct.unpack_from('<I',R,o)[0]
def iats(fn):
    out=[]
    for i in fn:
        if i.mnemonic=='call' and 'dword ptr [0x' in i.op_str:
            va=int(i.op_str.split('[0x')[1].split(']')[0],16)
            out.append((i.address,va,X.iatn(va)))
    return out
def e8in(fn):
    out=[]
    for i in fn:
        if i.mnemonic=='call' and i.operands and i.operands[0].type==2:
            out.append((i.address,i.operands[0].imm))
    return out
def absimm(fn):
    s=set()
    for i in fn:
        for tok in i.op_str.replace(',',' ').split():
            if tok.startswith('0x'):
                try: v=int(tok,16)
                except: continue
                if v>=0x700000: s.add(v)
    return sorted(s)
def stkpar(fn):
    d={}
    for i in fn:
        if 'ebp +' in i.op_str or 'ebp -' in i.op_str:
            for part in i.op_str.split(','):
                p=part.strip()
                if p.startswith('[ebp +'):
                    off=p.split('+')[1].split(']')[0].strip()
                    k=int(off,16)
                    dst=i.op_str.split(',')[0].strip()
                    w = (dst==p and i.mnemonic in ('mov','and','or','xor','add','sub'))
                    d.setdefault(k,[[],[]])[0 if w else 1].append((i.address,i.mnemonic,i.op_str))
    return d

res={}
for name,ent in (('LC_MONETARY',0x7d6830),('LC_NUMERIC',0x7d6624),('LC_TIME',0x7d60b5)):
    G=cfg(ent)
    res[name]=dict(ent=ent,n=len(G),by=sum(i.size for i in G),
        last=max(i.address for i in G),
        rets=[i.address for i in G if i.mnemonic.startswith('ret')],
        e8=e8in(G), iat=iats(G), absi=absimm(G), stk={str(k):v for k,v in stkpar(G).items()},
        head=[(i.address,i.mnemonic,i.op_str) for i in G[:6]])
    print('== %s 0x%x  n=%d  bytes=%d  last=0x%x  span=%d'%(name,ent,len(G),
        sum(i.size for i in G),max(i.address for i in G),max(i.address for i in G)-ent))
    print('   rets:',[hex(x) for x in res[name]['rets']])
    print('   e8  :',[(hex(a),hex(t)) for a,t in res[name]['e8']])
    print('   iat :',[(hex(a),n) for a,_,n in res[name]['iat']])
    print('   head:',[(hex(a),m,o) for a,m,o in res[name]['head']])
json.dump(res,open('/home/t628/projects/ra2-campaign-forge/_r215/v1_cfg.json','w'),indent=1,default=str)
print('WROTE v1_cfg.json')
