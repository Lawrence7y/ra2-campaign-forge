# -*- coding: utf-8 -*-
"""R208 m30：0x7be670 两条分支(0x402/0x404)完整落点表 + +0x6c4/+0x6c8/+0x6cc 下游消费者全扫
 + 0x87e728 池单例写者 + 0x6f1090/0x6f1550 两读者对 +0xf0/+0xf5 的触及
正控：已知写站 0x7be689([esi+0x6c4]) 必须被扫到；分支体内槽立即数必须逐个列出
反控：假位移 0x6d4 必须 0 命中；只扫首 64KB 时必须少于全扫
"""
import sys,struct,json,re,collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
T=P.B['.text']; T0=T['lo']; T1=T['hi_file']
def body(a,cap=3000):
    o=P.r2o(a); out=[]
    for i in md.disasm(P.RAW[o:o+8000],a):
        out.append(i)
        if len(out)>=cap: break
    res=[]
    for k,i in enumerate(out):
        res.append(i)
        if i.mnemonic.startswith('ret'):
            nx=out[k+1] if k+1<len(out) else None
            if nx is None or nx.mnemonic=='nop' or nx.bytes[:1]==b'\xcc': break
    return res
F={}
def reg(a,name):
    b=body(a); F[name]=b
    print('=== %s %08x n=%d range=[0x%x,0x%x)'%(name,a,len(b),b[0].address,b[-1].address+b[-1].size))
    return b
b7=reg(0x7be670,'f_7be670'); bd0=reg(0x7be7d0,'b_402'); b28=reg(0x7be728,'b_404'); b2a=reg(0x7be82a,'b_exit')
# 分支体内槽安装（对 esi 的 dword 写 immediate）
SLOTRE=re.compile(r'^dword ptr \[esi \+ (0x[0-9a-f]+)\], (0x[0-9a-f]+)$')
def slots(bl):
    out=[]
    for i in bl:
        m=SLOTRE.match(i.op_str)
        if m and i.mnemonic=='mov': out.append((i.address,int(m.group(1),16),int(m.group(2),16)))
    return out
print('== 槽安装 ==')
for nm,bl in (('b_402',bd0),('b_404',b28),('b_exit',b2a)):
    s=slots(bl); print(' %s n=%d'%(nm,len(s)))
    for a,off,val in s: print('   %08x [+0x%x] = 0x%x'%(a,off,val))
# 读字节比较（分支判据）
print('== 分支判据（cmp/sub/test on byte 读） ==')
for nm,bl in (('b_402',bd0),('b_404',b28)):
    for i in bl:
        if i.mnemonic in ('mov','cmp','test','sub','dec','or','and') and ('byte ptr [esi' in i.op_str or i.mnemonic=='je' or i.mnemonic=='jne'):
            print('  %s %08x %-8s %s'%(nm,i.address,i.mnemonic,i.op_str))
# ---- 全段流式扫描（disasm_lite, <=64KB 分块）----
TARGETS={0x6c4:'+0x6c4',0x6c8:'+0x6c8',0x6cc:'+0x6cc'}
DISP=re.compile(r'(\[[^\]]*\+ (0x[0-9a-f]+)\]|, (0x[0-9a-f]+)$)')
hits=collections.defaultdict(list)
def scan(lo,hi,store):
    nins=0
    off=P.r2o(lo); endp=P.r2o(hi)
    while off<endp:
        term=min(endp,off+0x10000)
        for (a,sz,mn,op) in md.disasm_lite(P.RAW[off:term],lo+(off-P.r2o(lo))):
            nins+=1
            if '+' in op or ',' in op:
                for d,lab in TARGETS.items():
                    if ('+ 0x%x]'%d) in op:
                        first=op.split(',')[0]
                        rd='W' if ('[' in first) else 'R'
                        store[lab].append((a,mn,op,rd))
        off=term
    return nins
hits=collections.defaultdict(list)
NINS_ALL=scan(T0,T1,hits)
print('== 全 .text 扫描 ins=%d =='%NINS_ALL)
for lab in ('+0x6c4','+0x6c8','+0x6cc'):
    h=hits[lab]; print(' %s n=%d'%(lab,len(h)))
    for a,mn,op,rd in h: print('   %08x %s %-6s %s'%(a,rd,mn,op))
# 正控/反控
pos=any(a==0x7be689 for a,*_ in hits['+0x6c4'])
print('CTRL+ 0x7be689 in +0x6c4 hits =',pos)
fake=collections.defaultdict(list)
TARGETS={0x6d4:'+0x6d4'}
scan(T0,T1,fake)
print('CTRL- +0x6d4 hits =',len(fake['+0x6d4']))
first=collections.defaultdict(list)
TARGETS={0x6c4:'+0x6c4',0x6c8:'+0x6c8',0x6cc:'+0x6cc'}
scan(T0,T0+0x10000,first)
print('CTRL- 首 64KB 命中 =',sum(len(v) for v in first.values()),'(全段 %d)'%sum(len(v) for v in hits.values()))
# ---- 0x87e728 池单例写者 ----
w728=[]
off=P.r2o(T0); endp=P.r2o(T1)
rx=re.compile(r'dword ptr \[0x87e728\]')
while off<endp:
    term=min(endp,off+0x10000)
    for (a,sz,mn,op) in md.disasm_lite(P.RAW[off:term],T0+(off-P.r2o(T0))):
        if '0x87e728' in op: w728.append((a,mn,op))
    off=term
print('== 0x87e728 站点 n=%d =='%len(w728))
for a,mn,op in w728: print('   %08x %-8s %s'%(a,mn,op))
json.dump(dict(nins=NINS_ALL,
  slots={k:[list(x) for x in slots(v)] for k,v in (('b_402',bd0),('b_404',b28),('b_exit',b2a))},
  hits={k:[list(x) for x in v] for k,v in hits.items()},
  s87e728=[list(x) for x in w728],
  pos=pos,fake=len(fake['+0x6d4'])),open('_r208/m30_keyscan.json','w'),indent=1)
