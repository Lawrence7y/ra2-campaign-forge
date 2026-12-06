# -*- coding: utf-8 -*-
"""R209-s13 m98：主会话独立复算（§2.12 规则 D）—— 用 32 位有符号语义 1:1 复现 15 函数体
修正 m97 的错误：Python 整数无宽度，掩码/取或运算必须先归约成 32 位有符号（m97 因此全 FAIL，
如实记为自错 E1）。本脚本给出 s32() 与 u32() 两个归一化助手，再逐函数复现。"""
import sys,struct,math,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
RAW=P.RAW
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s %s'%(n,d))
def u32(v): return v & 0xffffffff
def s32(v):
    v&=0xffffffff
    return v-(1<<32) if v&0x80000000 else v
def f(va): return struct.unpack_from('<f',RAW,P.r2o(va))[0]
def d8(va): return struct.unpack_from('<d',RAW,P.r2o(va))[0]
def ftol(x):
    x=float(x)
    return s32(int(x)) if abs(x)<2**31 else s32(int(x)%2**32)
SIN,ASIN,TAN,SQ=0x84f084,0x859094,0x85d0a4,0x8650bc
C2607=f(0x8223b0); C651=d8(0x7e8970); C0196=d8(0x7e8978)  # -2048 as float too
C2048=f(0x7e8978); C00077=d8(0x7e8988); C00048=d8(0x7e8990); C00153=d8(0x7e8998)
CK=[('C2607_float',C2607,2607.5945),('C651_double',C651,651.89864690440334),
    ('C2048_float',C2048,-2048.0),('C00077',C00077,0.00076699039394282058),
    ('C00048',C00048,0.00048828125),('C00153',C00153,0.0015339807878856412)]
for nm,a,b in CK: ck('K.'+nm,abs(a-b)<1e-9,'%.12g'%a)

# ---- 形状 S1：sin/cos 型（0x4cacb0 / 0x4cad00 / 0x4cb1a0）----
def shape_sin(x, C, base, lim, addpos, addneg, plus1cond=True):
    n=ftol(x*C)
    cl=n&0xff
    cdq=-1 if n<0 else 0
    e=s32(n-cdq)          # sub eax,edx
    e=s32(e>>1)           # sar 1
    e=s32(e & 0x80001fff)
    if e<0:
        e=s32(e-1); e=s32(e|0xffffe000); e=s32(e+1)
        if e<0: e=s32(e+addneg)
    else:
        e=s32(e+addpos)
    if plus1cond and (cl&1) and e<lim: e=s32(e+1)
    return f(base+4*e)
def sin_f(x): return shape_sin(x,C2607,SIN,0x27ff,0x800,0x2800)
def cos_f(x): return shape_sin(x,C2607,SIN+0x800,0x27ff,0x800,0x2800)
def cos_half_f(x):  # 0x4cb1a0：基址写死 0x84f088 且 lim=0x27ff，负支 add 0x800 / 正支 add 0x800
    n=ftol(x*C2607); cl=n&0xff; cdq=-1 if n<0 else 0
    e=s32(s32(n-cdq)>>1); e=s32(e&0x80001fff)
    if e<0:
        e=s32(e-1); e=s32(e|0xffffe000); e=s32(e+1)
        if e<0: e=s32(e+0x2800)
        else:   e=s32(e+0x800)
    else: e=s32(e+0x800)
    if cl&1 and e<0x27ff: e=s32(e+1)
    return f(SIN+4+4*e)
def test(fn,ref,lo,hi,n=200):
    mx=ms=0.0
    for k in range(n):
        x=lo+(hi-lo)*k/(n-1.0)
        a=fn(x); b=ref(x)
        mx=max(mx,abs(a-b)); ms=max(ms,abs(a-b)/max(1e-9,abs(b)))
    return mx,ms
a=test(sin_f,math.sin,-3.0,3.0); ck('S1a.4cacb0_sin',a[1]<5e-2,'max_abs=%.3g max_rel=%.3g'%a)
b=test(cos_f,math.cos,-3.0,3.0); ck('S1b.4cad00_cos',b[1]<5e-2,'max_abs=%.3g max_rel=%.3g'%b)
c=test(cos_half_f,math.cos,-3.0,3.0); ck('S1c.4cb1a0_cos',c[1]<5e-2,'max_abs=%.3g max_rel=%.3g'%c)
# 反控：sin 函数去 +0x800 偏移后当 cos 用，误差必须变大
b2=test(lambda x: shape_sin(x,C2607,SIN,0x27ff,0x800,0x2800),math.cos,-3.0,3.0)
ck('N1.negctl_cos_offset_required',b2[0]>b[0]*5,'无偏移 max_abs=%.3g ≫ %.3g'%(b2[0],b[0]))
# 反控：把 sin 表基址换成 asin 表再当 sin 用
b3=test(lambda x: shape_sin(x,C2607,ASIN,0x27ff,0x800,0x2800),math.sin,-3.0,3.0)
ck('N2.negctl_table_swap',b3[0]>a[0]*5,'换表后 max_abs=%.3g ≫ %.3g'%(b3[0],a[0]))

# ---- 形状 S2：tan（0x4cad50 / 0x4cb320），掩码 0x80000fff，负支 +0x1000 ----
def shape_tan(x,base):
    n=ftol(x*C651)
    e=s32(n & 0x80000fff)
    if e<0:
        e=s32(e-1); e=s32(e|0xfffff000); e=s32(e+1)
        if e<0: e=s32(e+0x1000)
    return f(base+4*e)
def tan_f(x): return shape_tan(x,TAN)
def tan_hf(x):  # 0x4cb320：负支取 0x8610a4（+4096 项），正支取 TAN
    n=ftol(x*C651); e=s32(n&0x80000fff)
    if e<0:
        e=s32(e-1); e=s32(e|0xfffff000); e=s32(e+1)
        if e<0: return f(0x8610a4+4*e)
    return f(TAN+4*e)
d=test(tan_f,math.tan,-1.5,1.5); ck('S2a.4cad50_tan',d[1]<5e-2,'max_abs=%.3g max_rel=%.3g'%d)
e1=test(tan_hf,math.tan,-1.5,1.5); ck('S2b.4cb320_tan',e1[1]<5e-2,'max_abs=%.3g max_rel=%.3g'%e1)
# 反控：tan 换到 sin 表
e2=test(lambda x: shape_tan(x,SIN),math.tan,-1.5,1.5)
ck('N3.negctl_tan_table',e2[0]>d[0]*5,'换 sin 表 max_abs=%.3g ≫ %.3g'%(e2[0],d[0]))

# ---- 形状 S3：asin/acos（0x4cad80 / 0x4cadb0 / 0x4cb260 / 0x4cb290）----
def shape_asin(x, acos_flag):
    v=(x+1.0)*C2048            # fadd 1.0 ; fmul float -2048
    n=ftol(v)
    e=s32(n<<2)
    r=f(ASIN-e)                # mov ecx,0x859094 ; sub ecx,eax ; fld [ecx]
    return (math.pi/2-r) if acos_flag else r
g1=test(lambda x: shape_asin(x,False),math.asin,-0.98,0.98)
ck('S3a.4cad80_asin',g1[1]<5e-3,'max_abs=%.3g max_rel=%.3g'%g1)
g2=test(lambda x: shape_asin(x,True),math.acos,-0.98,0.98)
ck('S3b.4cadb0_acos',g2[1]<5e-3,'max_abs=%.3g max_rel=%.3g'%g2)
# 反控：不经 -1.0 平移（即不 fadd 1.0）
g3=test(lambda x: f(ASIN-4*ftol(x*C2048)), math.asin,-0.98,0.98)
ck('N4.negctl_asin_needs_shift',g3[0]>g1[0]*5,'无 +1.0 平移 max_abs=%.3g ≫ %.3g'%(g3[0],g1[0]))

# ---- 形状 S4：sqrt（0x4cac40 / 0x4cb060）----
def sqrt_f(x):
    neg=x<0
    ax=abs(x)
    w=struct.unpack('<I',struct.pack('<f',ax))[0]
    m=w&0x7fffff; ex=(w>>23)&0xff
    e=ex-0x7f
    if e&1: m|=0x800000
    e>>=1
    idx=(m>>10)&0x3fff
    val=P.dw(SQ+4*idx)
    out=u32(val+((e+0x7f)<<23))
    r=struct.unpack('<f',struct.pack('<I',out))[0]
    return -r if neg else r
h1=test(sqrt_f,math.sqrt,0.01,300.0)
ck('S4a.4cac40_sqrt',h1[1]<1e-4,'max_rel=%.3g max_abs=%.3g'%h1)
# 反控：去掉指数折半（不减 0x7f/2）
def sqrt_bad(x):
    w=struct.unpack('<I',struct.pack('<f',abs(x)))[0]
    m=w&0x7fffff; ex=(w>>23)&0xff
    val=P.dw(SQ+4*((m>>10)&0x3fff))
    return struct.unpack('<f',struct.pack('<I',u32(val+(ex<<23))))[0]
h2=test(sqrt_bad,math.sqrt,0.01,300.0)
ck('N5.negctl_sqrt_exponent',h2[1]>h1[1]*5,'不折半指数 max_rel=%.3g ≫ %.3g'%(h2[1],h1[1]))
# ---- 重建器项数（硬算）----
ck('R.sin',(0x859088-0x84f084)//4==10241,'10241')
ck('R.asin',(0x85d098-0x859094)//4==4097,'4097')
ck('R.tan',(0x8610a8-0x85d0a4)//4==4097,'4097（执行员 #652 报 4096，本脚本判其 PARTIAL）')
json.dump({'sin':a,'cos':b,'cos_half':c,'tan':d,'tan_half':e1,'asin':g1,'acos':g2,'sqrt':h1},
  open('/home/t628/projects/ra2-campaign-forge/_r209/m98.json','w'),indent=1)
LOG.append('PASS=%d FAIL=%d'%(PASS,FAIL))
t='\n'.join(LOG);open('/home/t628/projects/ra2-campaign-forge/_r209/m98.out','w').write(t);print(t)
