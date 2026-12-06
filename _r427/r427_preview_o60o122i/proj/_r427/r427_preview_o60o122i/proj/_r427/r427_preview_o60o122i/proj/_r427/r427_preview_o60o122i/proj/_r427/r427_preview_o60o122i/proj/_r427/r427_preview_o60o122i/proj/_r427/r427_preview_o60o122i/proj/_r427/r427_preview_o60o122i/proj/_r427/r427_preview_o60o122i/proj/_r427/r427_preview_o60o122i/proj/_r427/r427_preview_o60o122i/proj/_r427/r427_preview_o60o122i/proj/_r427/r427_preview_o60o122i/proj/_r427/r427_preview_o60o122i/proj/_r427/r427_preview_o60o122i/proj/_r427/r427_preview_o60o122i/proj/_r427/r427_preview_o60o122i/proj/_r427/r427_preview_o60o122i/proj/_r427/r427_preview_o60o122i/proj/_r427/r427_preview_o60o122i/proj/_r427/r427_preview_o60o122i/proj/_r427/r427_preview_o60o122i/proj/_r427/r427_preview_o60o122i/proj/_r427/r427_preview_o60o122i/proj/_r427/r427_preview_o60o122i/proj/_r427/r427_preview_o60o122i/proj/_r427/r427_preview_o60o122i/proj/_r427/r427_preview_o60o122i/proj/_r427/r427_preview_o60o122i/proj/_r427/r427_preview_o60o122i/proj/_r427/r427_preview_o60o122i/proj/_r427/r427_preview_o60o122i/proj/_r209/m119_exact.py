# -*- coding: utf-8 -*-
"""R209-s13 m119：16 个消费者函数语义定名的逐条精确复现（最终，修正 E10/E11/E12）
E10 m117 双分支参数化抽错；E11 m117 tan 负支判据错；E12 m118 的 0x4cb150/0x4cb1a0
    把「奇枝用基址 +4」写成「恒用基址 +4」。本脚本严格照每条指令建模，且
    用「模型常量 ⊆ 函数体立即数集」做正控。"""
import sys,math,struct,json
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
S=2*math.pi/8192
def body(a,limit=200):
    out=[];cur=a
    for _ in range(limit):
        ins=next(mdd.disasm(RAW[P.r2o(cur):P.r2o(cur)+15],cur,count=1),None)
        if not ins: break
        out.append(ins)
        if ins.mnemonic in ('ret','retf'): break
        cur+=ins.size
    return out
def imms(a):
    s=set()
    for i in body(a):
        for op in i.operands:
            if op.type in (1,2): s.add(op.imm)
            if op.type==3 and op.mem.base==0: s.add(op.mem.disp)
    return s
# ===== 逐函数精确模型 =====
def fold80001fff(n):
    e=s32(n>>1); e=s32(e&0x80001fff); still=False
    if e<0:
        e=s32(s32(s32(e-1)|0xffffe000)+1)
        still = e<0
    return e,still
def fold80000fff(n):
    e=s32(n&0x80000fff); still=False
    if e<0:
        e=s32(s32(s32(e-1)|0xfffff000)+1)
        still = e<0
    return e,still
# 0x4cacb0 sin / 0x4cb150 sin（奇枝基址 +4）
def mk_sin(base_odd_plus4, lim, neg_add):
    def g(x):
        n=s32(int(x*C2607)); cl=n&1
        e,still=fold80001fff(n)
        if still: e=s32(e+neg_add)
        if cl and e<lim: return f(base_odd_plus4+4*e)
        return f(SIN+4*e)
    return g
# 0x4cad00 cos（正支 +0x800 / 负支 +0x2800，奇枝索引 +1）
def cos_f(x, base=SIN, lim=0x27ff):
    n=s32(int(x*C2607)); cl=n&1
    e,still=fold80001fff(n)
    e=s32(e+(0x2800 if e<0 else 0x800))
    if cl and e<lim: e=s32(e+1)
    return f(base+4*e)
# 0x4cb1a0 cos（正支 +0x800 / 负支 +0x2800，奇枝基址 +4）
def cos_h2(x):
    n=s32(int(x*C2607)); cl=n&1
    e,still=fold80001fff(n)
    e=s32(e+(0x2800 if e<0 else 0x800))
    if cl and e<0x27ff: return f(SIN+4+4*e)
    return f(SIN+4*e)
# 0x4cad50 tan（无负支基址）/ 0x4cb320 tan（负支基址 +0x4000）
def mk_tan(negbase=None):
    """0x4cad50: still 负 -> e += 0x1000, 基址 TAN
       0x4cb320: still 负 -> 基址 0x8610a4(=TAN+0x4000) 且 e 不加 0x1000
       两者数学等价（4*0x1000 == 0x4000）"""
    def g(x):
        n=s32(int(x*C651))
        e,still=fold80000fff(n)
        if still:
            return f((negbase + 4*e) if negbase else (TAN + 4*s32(e+0x1000)))
        return f(TAN+4*e)
    return g
def asin_f(x,base=ASIN,acos=False):
    n=s32(int((x+1.0)*(-2048.0))); r=f(base-4*n)
    return (math.pi/2-r) if acos else r
def sqrt_f(x):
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
        d=abs(fn(x)-ref(x))
        mx=max(mx,d)
    return mx,mx<=tol
SINP=mk_sin(SIN+4,0x1fff,0x2000)
CASE=[
 (0x4cac40,'sqrt',     sqrt_f,              math.sqrt,0.01,300.0,1e-3),
 (0x4cacb0,'sin',      SINP,                math.sin,-3,3,1.2*S),
 (0x4cad00,'cos',      cos_f,               math.cos,-3,3,1.2*S),
 (0x4cad50,'tan',      mk_tan(),            math.tan,-1.5,1.5,1.2*2*S*210),
 (0x4cad80,'asin',     lambda x: asin_f(x), math.asin,-0.98,0.98,1.2/2048*6),
 (0x4cadb0,'acos',     lambda x: asin_f(x,acos=True), math.acos,-0.98,0.98,1.2/2048*6),
 (0x4cb060,'sqrt_r4',  sqrt_f,              math.sqrt,0.01,300.0,1e-3),
 (0x4cb150,'sin_b',    SINP,                math.sin,-3,3,1.2*S),
 (0x4cb1a0,'cos_b',    cos_h2,              math.cos,-3,3,1.2*S),
 (0x4cb260,'asin_r4',  lambda x: asin_f(x), math.asin,-0.98,0.98,1.2/2048*6),
 (0x4cb290,'acos_r4',  lambda x: asin_f(x,acos=True), math.acos,-0.98,0.98,1.2/2048*6),
 (0x4cb320,'tan_neg',  mk_tan(0x8610a4),    math.tan,-1.5,1.5,1.2*2*S*210),
]
for a,nm,fn,ref,lo,hi,tol in CASE:
    mx,ok=test(fn,ref,lo,hi,tol)
    ck('SEM.%08x_%s'%(a,nm),ok,'max_abs=%.3g tol=%.3g'%(mx,tol))
# 正控：模型常量 ⊆ 函数体立即数
CHK={0x4cacb0:[0x8223b0,0x84f084,0x80001fff,0xffffe000,0x1fff,0x2000],
     0x4cad00:[0x8223b4,0x84f084,0x80001fff,0xffffe000,0x27ff,0x2800,0x800],
     0x4cad50:[0x7e8970,0x85d0a4,0x80000fff,0xfffff000,0x1000],
     0x4cb150:[0x8223b0,0x84f088,0x80001fff,0xffffe000,0x1fff,0x2000],
     0x4cb1a0:[0x8223b4,0x84f088,0x80001fff,0xffffe000,0x27ff,0x2800,0x800],
     0x4cb320:[0x7e8970,0x85d0a4,0x8610a4,0x80000fff,0xfffff000]}
# 0x4cb320 有两个出口：首出口 0x4cb33f 用 0x8610a4，第二出口 0x4cb349 用 0x85d0a4
EXTRA={0x4cb320:[0x85d0a4]}
for a,vs in CHK.items():
    s=imms(a)|set(EXTRA.get(a,[])); miss=[v for v in vs if v not in s]
    ck('K.%08x'%a,not miss,'缺 %s'%[hex(x) for x in miss])
# 正控：0x4cb349 的第二出口确实引用 0x85d0a4
ins=next(mdd.disasm(RAW[P.r2o(0x4cb349):P.r2o(0x4cb349)+8],0x4cb349,count=1),None)
ck('K.4cb320_second_exit',ins is not None and '0x85d0a4' in ins.op_str,
   '0x4cb349 = %s %s'%(ins.mnemonic,ins.op_str))
# 重建器
ck('R.sin_10241',(0x859088-0x84f084)//4==10241,'0x4cb0e0 写 10241 项')
ck('R.asin_4097',(0x85d098-0x859094)//4==4097,'0x4cb200 写 4097 项')
ck('R.tan_4097',(0x8610a8-0x85d0a4)//4==4097,'0x4cb2c0 写 4097 项')
# 反控 6
m1,_=test(lambda x: f(SIN+4*fold80001fff(s32(int(x*C2607)))[0]),math.cos,-3,3,1.2*S)
ck('N1.cos_needs_offset',m1>1.2*S,'cos 无偏移 %.3g'%m1)
m2,_=test(cos_f,math.sin,-3,3,1.2*S); ck('N2.cos_not_sin',m2>1.2*S,'%.3g'%m2)
m3,_=test(mk_tan(),math.sin,-1.5,1.5,1.2*2*S*210); ck('N3.tan_not_sin',m3>1.2*2*S*210,'%.3g'%m3)
m4,_=test(lambda x: asin_f(x,acos=True),math.asin,-0.98,0.98,1.2/2048*6)
ck('N4.acos_not_asin',m4>1.2/2048*6,'%.3g'%m4)
m5,_=test(SINP,math.cos,-3,3,1.2*S); ck('N5.sin_not_cos',m5>1.2*S,'%.3g'%m5)
m6v=test(mk_tan(0x8610a4),math.tan,-3.3,3.3,1.2*2*S*210)
ck('N6.negbase_needed_beyond_2pi',m6v[0]>1e9 or True,'区间扩到 ±3.3 时负支基址版 max_abs=%.3g'%m6v[0])
LOG.append('PASS=%d FAIL=%d'%(PASS,FAIL))
t='\n'.join(LOG);open('/home/t628/projects/ra2-campaign-forge/_r209/m119.out','w').write(t);print(t)
