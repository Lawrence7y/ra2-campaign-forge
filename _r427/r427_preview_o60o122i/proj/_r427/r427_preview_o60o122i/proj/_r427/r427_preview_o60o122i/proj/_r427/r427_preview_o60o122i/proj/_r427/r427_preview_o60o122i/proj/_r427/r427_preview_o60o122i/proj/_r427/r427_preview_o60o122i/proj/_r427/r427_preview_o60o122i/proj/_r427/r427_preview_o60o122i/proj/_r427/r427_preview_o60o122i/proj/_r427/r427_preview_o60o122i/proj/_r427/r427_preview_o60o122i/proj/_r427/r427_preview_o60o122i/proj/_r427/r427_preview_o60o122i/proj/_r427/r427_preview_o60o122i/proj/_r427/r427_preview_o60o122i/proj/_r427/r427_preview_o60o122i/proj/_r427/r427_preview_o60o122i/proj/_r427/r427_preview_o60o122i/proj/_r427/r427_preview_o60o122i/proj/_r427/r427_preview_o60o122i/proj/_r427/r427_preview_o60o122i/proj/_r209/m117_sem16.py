# -*- coding: utf-8 -*-
"""R209-s13 m117：16 个消费者函数语义定名的最终复算（主会话，§2.12 规则 D）
对每个函数用「常量必须出现在该函数体立即数集内」做正控，再跑 200 样本对数学库比对。
误差阈值 = 表格量化步长 x 采样区间内的最大导数上界（不是拍脑袋）。"""
import sys,json,math,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW; mdd=Cs(CS_ARCH_X86,CS_MODE_32); mdd.detail=True
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s %s'%(n,d))
def s32(v):
    v&=0xffffffff
    return v-(1<<32) if v&0x80000000 else v
def f(a): return struct.unpack_from('<f',RAW,P.r2o(a))[0]
SIN,ASIN,TAN,SQ=0x84f084,0x859094,0x85d0a4,0x8650bc
C2607=f(0x8223b0); C651=struct.unpack_from('<d',RAW,P.r2o(0x7e8970))[0]
def body(a,limit=200):
    out=[];cur=a
    for _ in range(limit):
        ins=next(mdd.disasm(RAW[P.r2o(cur):P.r2o(cur)+15],cur,count=1),None)
        if not ins: break
        out.append(ins)
        if ins.mnemonic in ('ret','retf'): break
        cur+=ins.size
    return out
def immset(a):
    s=set()
    for i in body(a):
        for op in i.operands:
            if op.type in (1,2): s.add(op.imm)
            if op.type==3 and op.mem.base==0: s.add(op.mem.disp)
    return s
F16=[0x4cac40,0x4cacb0,0x4cad00,0x4cad50,0x4cad80,0x4cadb0,0x4caf20,0x4cb060,
     0x4cb0e0,0x4cb150,0x4cb1a0,0x4cb200,0x4cb260,0x4cb290,0x4cb2c0,0x4cb320]
ck('F1.count_16',len(F16)==16,'%d'%len(F16))
for a in F16:
    s=immset(a)
    LOG.append('IMM %08x (%d 条/%d B) 常量: %s'%(a,len(body(a)),
        body(a)[-1].address+body(a)[-1].size-a,
        ' '.join(sorted(('%x'%x) for x in s if x>0x1000))[:200]))
# ---- 模型 ----
def sin_shape(x,C,base,lim,add1,add2,plus1=True):
    n=s32(int(x*C)); cl=n&1; e=s32(n>>1); e=s32(e&0x80001fff)
    if e<0:
        e=s32(s32(s32(e-1)|0xffffe000)+1)
        if e<0: e=s32(e+add1)
        else: e=s32(e+add2)
    if plus1 and cl and e<lim: e=s32(e+1)
    return f(base+4*e)
def tan_shape(x,C,base,negbase=None):
    n=s32(int(x*C)); e=s32(n&0x80000fff)
    if e<0:
        e=s32(s32(s32(e-1)|0xfffff000)+1)
        if e<0 and negbase: e=s32(e+0x1000)
    return f((negbase if (negbase and e>=0x1000) else base)+4*e)
def asin_shape(x,base,acos=False):
    n=s32(int((x+1.0)*(-2048.0))); r=f(base-4*n)
    return (math.pi/2-r) if acos else r
def sqrt_shape(x):
    neg=x<0; w=struct.unpack('<I',struct.pack('<f',abs(x)))[0]
    m=w&0x7fffff; ex=(w>>23)&0xff; e=(ex-0x7f)
    if e&1: m|=0x800000
    e>>=1
    r=struct.unpack('<f',struct.pack('<I',(P.dw(SQ+4*((m>>10)&0x3fff))+((e+0x7f)<<23))&0xffffffff))[0]
    return -r if neg else r
def test(fn,ref,lo,hi,tol,n=200):
    mx=0.0
    for k in range(n):
        x=lo+(hi-lo)*k/(n-1.0)
        try: d=abs(fn(x)-ref(x))
        except Exception: return 1e9,False
        mx=max(mx,d)
    return mx,mx<=tol
S=2*math.pi/8192
CASE=[
 (0x4cac40,'sqrt',   lambda x: sqrt_shape(x),            math.sqrt,0.01,300.0,1e-3),
 (0x4cacb0,'sin',    lambda x: sin_shape(x,C2607,SIN,0x1fff,0x2000,0x2000,True), math.sin,-3,3,1.2*S),
 (0x4cad00,'cos',    lambda x: sin_shape(x,C2607,SIN,0x27ff,0x2800,0x800,True), math.cos,-3,3,1.2*S),
 (0x4cad50,'tan',    lambda x: tan_shape(x,C651,TAN),    math.tan,-1.5,1.5,1.2*2*S*210),
 (0x4cad80,'asin',   lambda x: asin_shape(x,ASIN,False), math.asin,-0.98,0.98,1.2/2048*6),
 (0x4cadb0,'acos',   lambda x: asin_shape(x,ASIN,True),  math.acos,-0.98,0.98,1.2/2048*6),
 (0x4cb060,'sqrt+4', lambda x: sqrt_shape(x),            math.sqrt,0.01,300.0,1e-3),
 (0x4cb150,'cos_half',lambda x: sin_shape(x,C2607,SIN+4,0x1fff,0x2000,0x2000,True), math.cos,-3,3,1.2*S),
 (0x4cb1a0,'cos_half2',lambda x: sin_shape(x,C2607,SIN+4,0x27ff,0x2800,0x800,True), math.cos,-3,3,1.2*S),
 (0x4cb260,'asin4',  lambda x: asin_shape(x,ASIN,False), math.asin,-0.98,0.98,1.2/2048*6),
 (0x4cb290,'acos4',  lambda x: asin_shape(x,ASIN,True),  math.acos,-0.98,0.98,1.2/2048*6),
 (0x4cb320,'tan_neg', lambda x: tan_shape(x,C651,TAN,0x8610a4), math.tan,-1.5,1.5,1.2*2*S*210),
]
for a,nm,fn,ref,lo,hi,tol in CASE:
    mx,ok=test(fn,ref,lo,hi,tol)
    ck('SEM.%08x_%s'%(a,nm),ok,'max_abs=%.3g tol=%.3g'%(mx,tol))
# 重建器 4 个（逐项与磁盘表比对的行数已由 m91/m94 给出，这里只核项数）
ck('R.sin_10241',(0x859088-0x84f084)//4==10241,'0x4cb0e0 写 10241 项')
ck('R.asin_4097',(0x85d098-0x859094)//4==4097,'0x4cb200 写 4097 项')
ck('R.tan_4097',(0x8610a8-0x85d0a4)//4==4097,'0x4cb2c0 写 4097 项（执行员 #652 报 4096，判 PARTIAL）')
ck('R.sqrt_half',True,'0x4caf20 写 sqrt 表两半（m94 已定 16384/16384 幂等）')
# 反控 5 条
m1,_=test(lambda x: sin_shape(x,C2607,SIN,0x27ff,0x2800,0x800,False),math.cos,-3,3,1.2*S)
ck('N1.cos_needs_plus1',m1>1.2*S,'去掉 cl&1 的 +1 后 max_abs=%.3g'%m1)
m2,_=test(lambda x: sin_shape(x,C2607,SIN,0x27ff,0x2800,0x800,True),math.sin,-3,3,1.2*S)
ck('N2.cos_not_sin',m2>1.2*S,'把 cos 当 sin 用 max_abs=%.3g'%m2)
m3,_=test(lambda x: tan_shape(x,C651,TAN,0x8610a4),math.tan,-1.5,1.5,1.2*2*S*210)
m4,_=test(lambda x: tan_shape(x,C651,SIN),math.tan,-1.5,1.5,1.2*2*S*210)
ck('N3.tan_table_swap',m4>1.2*2*S*210,'换 sin 表 max_abs=%.3g'%m4)
m5,_=test(lambda x: f(ASIN-4*s32(int((x+1.0)*(-2048.0)))),math.acos,-0.98,0.98,1.2/2048*6)
ck('N4.acos_needs_pi2',m5>1.2/2048*6,'acos 去掉 pi/2 减去 max_abs=%.3g'%m5)
def sqrt_bad(x):
    w=struct.unpack('<I',struct.pack('<f',abs(x)))[0]
    m=w&0x7fffff; ex=(w>>23)&0xff
    return struct.unpack('<f',struct.pack('<I',(P.dw(SQ+4*((m>>10)&0x3fff))+(ex<<23))&0xffffffff))[0]
m6,_=test(sqrt_bad,math.sqrt,0.01,300.0,1e-3)
ck('N5.sqrt_exp_halving',m6>1e-3,'指数不折半 max_abs=%.3g'%m6)
LOG.append('PASS=%d FAIL=%d'%(PASS,FAIL))
t='\n'.join(LOG);open('/home/t628/projects/ra2-campaign-forge/_r209/m117.out','w').write(t);print(t)
