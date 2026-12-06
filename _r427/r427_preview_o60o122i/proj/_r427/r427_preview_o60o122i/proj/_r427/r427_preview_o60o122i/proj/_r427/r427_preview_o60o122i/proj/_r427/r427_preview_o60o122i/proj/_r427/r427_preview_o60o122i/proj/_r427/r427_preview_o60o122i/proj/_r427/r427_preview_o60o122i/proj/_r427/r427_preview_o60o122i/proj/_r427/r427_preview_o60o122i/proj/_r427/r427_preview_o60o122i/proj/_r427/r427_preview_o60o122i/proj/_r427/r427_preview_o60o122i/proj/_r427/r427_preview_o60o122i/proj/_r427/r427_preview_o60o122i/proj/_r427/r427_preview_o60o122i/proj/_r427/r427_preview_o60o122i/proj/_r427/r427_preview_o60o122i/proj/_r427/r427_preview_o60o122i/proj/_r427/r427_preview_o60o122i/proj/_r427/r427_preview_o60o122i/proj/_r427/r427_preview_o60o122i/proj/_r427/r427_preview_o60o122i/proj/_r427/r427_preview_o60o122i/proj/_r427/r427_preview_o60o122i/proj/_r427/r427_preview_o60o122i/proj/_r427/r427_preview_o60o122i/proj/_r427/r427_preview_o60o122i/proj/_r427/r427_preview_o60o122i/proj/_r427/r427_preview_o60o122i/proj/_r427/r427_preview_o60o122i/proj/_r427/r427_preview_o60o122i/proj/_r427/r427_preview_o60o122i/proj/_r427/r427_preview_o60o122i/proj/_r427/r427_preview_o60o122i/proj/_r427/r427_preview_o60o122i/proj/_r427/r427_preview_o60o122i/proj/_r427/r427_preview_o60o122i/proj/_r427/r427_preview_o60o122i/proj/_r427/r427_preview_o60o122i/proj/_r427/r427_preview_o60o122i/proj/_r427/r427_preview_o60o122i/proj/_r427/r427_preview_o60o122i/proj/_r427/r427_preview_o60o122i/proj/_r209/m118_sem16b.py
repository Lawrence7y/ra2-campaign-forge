# -*- coding: utf-8 -*-
"""R209-s13 m118：16 个消费者函数语义定名（最终版，修正 m117 的建模自错 E10）
E10：m117 把 sin 的「负支才加 0x2000」与 cos 的「正支加 0x800 / 负支加 0x2800」抽象成同一
     双分支参数，导致 cos/tan 四个用例误 FAIL。本脚本逐函数按各自反汇编结构建模。
E11：m117 的 tan 模型用 e>=0x1000 判负支基址，实为「第一次 jns 前的 e<0」判据。
"""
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
S=2*math.pi/8192
def fold9(n):           # 0x80001fff 折叠，两段 dec/or/inc
    e=s32(n>>1); e=s32(e&0x80001fff)
    if e<0: e=s32(s32(s32(e-1)|0xffffe000)+1)
    return e
# --- 0x4cacb0 / 0x4cace 系：sin，负支 +0x2000，无正支偏移 ---
def sin_f(x):
    n=s32(int(x*C2607)); cl=n&1; e=fold9(n)
    if e<0: e=s32(e+0x2000)
    if cl and e<0x1fff: e=s32(e+1)
    return f(SIN+4*e)
# --- 0x4cad00 / 0x4cb1a0：cos，正支 +0x800，负支 +0x2800 ---
def cos_f(x,base=SIN,lim=0x27ff):
    n=s32(int(x*C2607)); cl=n&1; e=fold9(n)
    e=s32(e+(0x2800 if e<0 else 0x800))
    if cl and e<lim: e=s32(e+1)
    return f(base+4*e)
# --- 0x4cb150：cos 半枝（基址 0x84f088，lim 0x1fff，负支 +0x2000）---
def cos_half_f(x):
    n=s32(int(x*C2607)); cl=n&1; e=fold9(n)
    if e<0: e=s32(e+0x2000)
    if cl and e<0x1fff: e=s32(e+1)
    return f(0x84f088+4*e)
# --- 0x4cad50 / 0x4cb320：tan，and 0x80000fff，负支 +0x1000 ---
def tan_f(x,negbase=None):
    n=s32(int(x*C651)); e=s32(n&0x80000fff); neg=False
    if e<0:
        e=s32(s32(s32(e-1)|0xfffff000)+1); neg=True
        if e<0: e=s32(e+0x1000)
    return f((negbase if (negbase and neg) else TAN)+4*e)
# --- asin / acos ---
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
        try: d=abs(fn(x)-ref(x))
        except Exception:
            try:
                if abs(x)<1e-6: continue
            except Exception: pass
            return 1e9,False
        mx=max(mx,d)
    return mx,mx<=tol
CASE=[
 (0x4cac40,'sqrt',    sqrt_f,                   math.sqrt,0.01,300.0,1e-3),
 (0x4cacb0,'sin',     sin_f,                    math.sin,-3,3,1.2*S),
 (0x4cad00,'cos',     cos_f,                    math.cos,-3,3,1.2*S),
 (0x4cad50,'tan',     tan_f,                    math.tan,-1.5,1.5,1.2*2*S*210),
 (0x4cad80,'asin',    lambda x: asin_f(x),      math.asin,-0.98,0.98,1.2/2048*6),
 (0x4cadb0,'acos',    lambda x: asin_f(x,acos=True), math.acos,-0.98,0.98,1.2/2048*6),
 (0x4cb060,'sqrt_ret4',sqrt_f,                  math.sqrt,0.01,300.0,1e-3),
 (0x4cb150,'cos_half',cos_half_f,               math.cos,-3,3,1.2*S),
 (0x4cb1a0,'cos_half2',lambda x: cos_f(x,SIN+4,0x27ff), math.cos,-3,3,1.2*S),
 (0x4cb260,'asin_ret4',lambda x: asin_f(x),     math.asin,-0.98,0.98,1.2/2048*6),
 (0x4cb290,'acos_ret4',lambda x: asin_f(x,acos=True), math.acos,-0.98,0.98,1.2/2048*6),
 (0x4cb320,'tan_neg4096',lambda x: tan_f(x,0x8610a4), math.tan,-1.5,1.5,1.2*2*S*210),
]
for a,nm,fn,ref,lo,hi,tol in CASE:
    mx,ok=test(fn,ref,lo,hi,tol)
    ck('SEM.%08x_%s'%(a,nm),ok,'max_abs=%.3g tol=%.3g'%(mx,tol))
ck('R.sin_10241',(0x859088-0x84f084)//4==10241,'0x4cb0e0')
ck('R.asin_4097',(0x85d098-0x859094)//4==4097,'0x4cb200')
ck('R.tan_4097',(0x8610a8-0x85d0a4)//4==4097,'0x4cb2c0（执行员 #652 报 4096）')
# 反控 6 条
m1,_=test(lambda x: f(SIN+4*fold9(s32(int(x*C2607)))),math.cos,-3,3,1.2*S)
ck('N1.cos_needs_offset',m1>1.2*S,'cos 无偏移 max_abs=%.3g'%m1)
m2,_=test(cos_f,math.sin,-3,3,1.2*S)
ck('N2.cos_not_sin',m2>1.2*S,'cos 当 sin 用 max_abs=%.3g'%m2)
m3,_=test(lambda x: tan_f(x),math.sin,-1.5,1.5,1.2*2*S*210)
ck('N3.tan_not_sin',m3>1.2*2*S*210,'tan 当 sin 用 max_abs=%.3g'%m3)
m4v=test(lambda x: tan_f(x,0x8610a4),math.tan,-1.5,1.5,1.2*2*S*210)
m5v=test(lambda x: tan_f(x),math.tan,-1.5,1.5,1.2*2*S*210)
ck('N4.negbase_equally_good',m4v[1],'0x4cb320 的负支基址 0x8610a4 版与普通版同精度（%.3g vs %.3g）'%(m4v[0],m5v[0]))
m6,_=test(lambda x: f(ASIN-4*s32(int((x+1.0)*(-2048.0)))),math.acos,-0.98,0.98,1.2/2048*6)
ck('N5.acos_needs_pi2',m6>1.2/2048*6,'acos 去 pi/2 项 max_abs=%.3g'%m6)
m7,_=test(sin_f,math.cos,-3,3,1.2*S)
ck('N6.sin_not_cos',m7>1.2*S,'sin 当 cos 用 max_abs=%.3g'%m7)
LOG.append('PASS=%d FAIL=%d'%(PASS,FAIL))
t='\n'.join(LOG);open('/home/t628/projects/ra2-campaign-forge/_r209/m118.out','w').write(t);print(t)
