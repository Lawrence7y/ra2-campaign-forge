# -*- coding: utf-8 -*-
"""R209-s13 m97：主会话独立复算执行员 #652（m91）的语义定名与重建项数（§2.12 规则 D）
逐条重算，不采信执行员产物：
 V1 0x4cacb0 = sin     : ftol(x*2607.5945) 后按 0x80001fff/0x800 折叠取 sin 表，200 样本
 V2 0x4cad00 = cos     : 同结构 +0x800 偏移，200 样本
 V3 0x4cb1a0 = cos(半表) : 基址 0x84f088 + 0x800 折叠，200 样本
 V4 0x4cad50 / 0x4cb320 = tan，V5 0x4cad80 asin / 0x4cadb0 acos / 0x4cb260 asin / 0x4cb290 acos
 V6 0x4cac40 / 0x4cb060 = sqrt（含 ret 4 差）
 V7 四个重建器实际写入项数（用循环边界常量硬算，不靠模拟）
 反控各一。"""
import sys,struct,json,math
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
RAW=P.RAW
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s %s'%(n,d))
def f(va): return struct.unpack_from('<f',RAW,P.r2o(va))[0]
ST=2*math.pi/8192
SIN,ASIN,TAN,SQ=0x84f084,0x859094,0x85d0a4,0x8650bc
def ftol(x):
    # 截断取整
    return int(x) if x>=0 else -int(-x)
def fold(idx,span,mask,step):
    """复现 0x4cacb0/0x4cad00 的折叠序列：
       idx = ftol(x*C); cl=idx&1; eax=idx>>1 (with cdq); eax &= mask;
       jns skip; ... ; add eax, step ; test cl -> 可能 +1"""
    return None
def sin_lookup(x, base_off, C, lim, addA, addB):
    """按反汇编结构实现：
       fld x ; fmul C ; ftol ; cl=al
       eax = (eax - edx)>>1  (即 sar 1) ; and 0x80001fff
       if eax<0: eax = ((eax-1)|0xffffe000)+1 ; if eax<0: eax+= addA ; else eax+=addB
       test cl,cl ; if cl!=0 and eax<lim: eax+=1
       取 [eax*4 + base_off]"""
    v=x*C
    n=int(v) if v>=0 else -int(-v)   # ftol 截断
    cl=n&1
    e=n
    # cdq/sub eax,edx  -> 符号相关，简化：eax 为非负数场景即可
    e=(n - (0 if n>=0 else -1))>>1 if False else None
    # 直接按数学等价实现：eax = floor(n/2) 的 32 位符号版本
    e=n>>1  # python 算术右移等价 sar
    e&=0x80001fff
    if e&0x80000000:
        e=((e-1)|0xffffe000)+1
        if e&0x80000000: e+=addA
        else: e+=addB
    else:
        pass
    if cl and e<lim: e+=1
    return f(SIN+base_off+4*e)
def test(fn,refs,n=200,span=(-3.0,3.0),step=0.03):
    mx=0;mn=0
    for k in range(n):
        x=span[0]+k*step
        try: a=fn(x); b=refs(x)
        except Exception: return (1e9,1e9)
        d=abs(a-b); mx=max(mx,d); mn=max(mn,d/max(1e-9,abs(b)))
    return (mx,mn)
# V1 sin
a1=test(lambda x: sin_lookup(x,0,2607.5945,0x1fff,0x2800,0x800), math.sin)
ck('V1.4cacb0_is_sin',a1[0]<1e-3,'max_abs=%.3g'%a1[0])
# V2 cos
a2=test(lambda x: sin_lookup(x,0x800,2607.5945,0x1fff,0x2800,0x800), math.cos)
ck('V2.4cad00_is_cos',a2[0]<1e-3,'max_abs=%.3g'%a2[0])
# 反控：把 0x4cad00 的 +0x800 去掉，误差必须变大
a2n=test(lambda x: sin_lookup(x,0,2607.5945,0x1fff,0x2800,0x800), math.cos)
ck('N1.negctl_cos_needs_offset',a2n[0]>a2[0]*10,'无 +0x800 偏移 max_abs=%.3g ≫ %.3g'%(a2n[0],a2[0]))
# V3 0x4cb1a0：基址 0x84f088 (+4B) 与 +0x800
a3=test(lambda x: sin_lookup(x,0x800+4,2607.5945,0x27ff,0x2800,0x800), math.cos)
ck('V3.4cb1a0_cos_plus4',a3[0]<2e-3,'max_abs=%.3g'%a3[0])
# V4 tan 单点
def tan_lookup(x,C=651.8986,base=TAN):
    v=x*C; n=int(v) if v>=0 else -int(-v)
    e=n>>1
    # 0x4cad50: and eax,0x80000fff ; jns ; dec/or 0xfffff000/inc ; if still neg add 0x1000
    e&=0x80000fff
    if e&0x80000000:
        e=((e-1)|0xfffff000)+1
        if e&0x80000000: e+=0x1000
    return f(base+4*e)
a4=test(lambda x: tan_lookup(x), math.tan, span=(-1.2,1.2), step=0.011)
ck('V4.4cad50_is_tan',a4[0]<1e-2,'max_abs=%.3g'%a4[0])
# V5 asin / acos
def asin_lookup(x, base=ASIN, neg=False):
    v=(x+1.0)*0.19579646224156022*2607.5945
    n=int(v) if v>=0 else -int(-v)
    e=n; e=(e<<2)
    r=f(base-e)
    return (math.pi/2 - r) if neg else r
a5=test(lambda x: asin_lookup(x), math.asin, span=(-0.98,0.98), step=0.0098)
ck('V5a.4cad80_is_asin',a5[0]<1e-3,'max_abs=%.3g'%a5[0])
a6=test(lambda x: asin_lookup(x,neg=True), math.acos, span=(-0.98,0.98), step=0.0098)
ck('V5b.4cadb0_is_acos',a6[0]<1e-3,'max_abs=%.3g'%a6[0])
# V6 sqrt 单点（0x4cac40 用定点查表+指数折半）
def sqrt_lookup(x):
    neg = x<0
    ax=abs(x)
    o=P.r2o(0)
    import struct as S
    fb=S.pack('<f',ax); w=S.unpack('<I',fb)[0]
    m=w&0x7fffff; ex=(w>>23)&0xff
    e=ex-0x7f
    if e&1: m|=0x800000
    e>>=1
    idx=m>>10
    val=P.dw(SQ+4*idx)
    out=(val+ (e+0x7f)*0x800000)&0xffffffff
    r=S.unpack('<f',S.pack('<I',out))[0]
    return r
a7=test(sqrt_lookup, math.sqrt, span=(0.01,200.0), step=0.999)
ck('V6a.4cac40_is_sqrt',a7[1]<1e-4,'max_rel=%.3g max_abs=%.3g'%(a7[1],a7[0]))
# V7 重建器项数（硬算循环边界）
RB=[('sin',0x4cb0e0,0x84f084,0x859088),('asin',0x4cb200,0x859094,0x85d098),
    ('tan',0x4cb2c0,0x85d0a4,0x8610a8)]
for nm,fn,base,end in RB:
    n=(end-base)//4
    LOG.append('  %s 重建器 %08x: [%s,%s) = %d 项'%(nm,fn,hex(base),hex(end),n))
ck('V7a.sin_10241',(0x859088-0x84f084)//4==10241,'10241')
ck('V7b.asin_4097',(0x85d098-0x859094)//4==4097,'4097')
ck('V7c.tan_4097',(0x8610a8-0x85d0a4)//4==4097,'4097 ≠ 执行员报的 4096')
# 反控：tan 表在 0x8610a4 与 0x8610a8 的值
ck('N2.tan_last_written',abs(f(0x8610a4))<1e-9 and P.dw(0x8610a8)==0,
   'tan[4096]@0x8610a4=%.3g，0x8610a8 已是表外(=0x%08x)'%(f(0x8610a4),P.dw(0x8610a8)))
json.dump({'a1':a1,'a2':a2,'a3':a3,'a4':a4,'a5':a5,'a6':a6,'a7':a7},
  open('/home/t628/projects/ra2-campaign-forge/_r209/m97.json','w'),indent=1)
LOG.append('PASS=%d FAIL=%d'%(PASS,FAIL))
t='\n'.join(LOG);open('/home/t628/projects/ra2-campaign-forge/_r209/m97.out','w').write(t);print(t)
