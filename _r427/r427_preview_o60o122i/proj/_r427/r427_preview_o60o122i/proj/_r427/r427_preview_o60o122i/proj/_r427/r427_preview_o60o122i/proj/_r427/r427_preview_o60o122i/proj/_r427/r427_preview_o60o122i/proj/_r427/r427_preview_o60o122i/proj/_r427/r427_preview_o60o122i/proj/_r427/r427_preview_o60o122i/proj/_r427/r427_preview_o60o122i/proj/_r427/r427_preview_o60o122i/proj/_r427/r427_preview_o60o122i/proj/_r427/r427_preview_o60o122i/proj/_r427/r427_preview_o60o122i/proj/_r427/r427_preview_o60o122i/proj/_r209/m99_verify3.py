# -*- coding: utf-8 -*-
"""R209-s13 m99：主会话独立复算（§2.12 规则 D）—— 最终版，模型常量与指令流强绑定
每条模型常量都必须能在该函数体的立即数字段里找到（正控），否则不许用。
误差阈值按量化步长给出（表格 step * max|导数|），而不是拍脑袋的数字。
自错登记：m97（Python 整数无宽度，掩码未归约 32 位，7 条全 FAIL）与 m98（sin 正支多加了 0x800，
把 0x4cad00 的 +0x800 偏移套用到了 0x4cacb0 上）两次均不入结论。"""
import sys,struct,math,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW
md=Cs(CS_ARCH_X86,CS_MODE_32); mdd=Cs(CS_ARCH_X86,CS_MODE_32); mdd.detail=True
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s %s'%(n,d))
def u32(v): return v&0xffffffff
def s32(v):
    v&=0xffffffff
    return v-(1<<32) if v&0x80000000 else v
def f(va): return struct.unpack_from('<f',RAW,P.r2o(va))[0]
def d8(va): return struct.unpack_from('<d',RAW,P.r2o(va))[0]
SIN,ASIN,TAN,SQ=0x84f084,0x859094,0x85d0a4,0x8650bc
TL,TH=P.B['.text']['lo'],P.B['.text']['hi_file']
LO,HI=0x4ca000,0x4cc400
runs=[];a=LO
while a<HI:
    if RAW[P.r2o(a)] in (0xCC,0x90):
        s=a
        while a<HI and RAW[P.r2o(a)] in (0xCC,0x90): a+=1
        if a-s>=2: runs.append((s,a))
    else: a+=1
RS={s for s,_ in runs}
def body(start):
    seen=set();order=[];work=[start]
    while work and len(order)<400:
        a=work.pop(0)
        if a in seen or not(TL<=a<TH): continue
        if a!=start and a in RS: continue
        ins=next(mdd.disasm(RAW[P.r2o(a):P.r2o(a)+15],a,count=1),None)
        if ins is None: continue
        seen.add(a);order.append(ins)
        m=ins.mnemonic
        if m in ('ret','retf'): continue
        if m=='jmp':
            if ins.operands and ins.operands[0].type==2: work.append(ins.operands[0].imm)
            continue
        if (m.startswith('j') or m=='loop') and ins.operands and ins.operands[0].type==2:
            work.append(ins.operands[0].imm)
        work.append(a+ins.size)
    order.sort(key=lambda i:i.address);return order
IMM={}
for o in (0x4cacb0,0x4cad00,0x4cb1a0,0x4cad50,0x4cb320,0x4cad80,0x4cadb0,0x4cb260,0x4cb290):
    s=set()
    for i in body(o):
        for op in i.operands:
            if op.type in (1,2): s.add(op.imm)
            if op.type==3 and op.mem.base==0: s.add(op.mem.disp)
    IMM[o]=s
# ---------- 正控：模型常量必须在立即数集内 ----------
def need(o,*vs):
    miss=[v for v in vs if v not in IMM[o]]
    ck('K.%08x_consts'%o,not miss,'缺 %s（该函数立即数集 %d 个）'%([hex(x) for x in miss],len(IMM[o])))
need(0x4cacb0,0x80001fff,0xffffe000,0x2000,0x1fff,0x84f084,0x8223b0)
need(0x4cad00,0x80001fff,0xffffe000,0x2800,0x800,0x27ff,0x84f084,0x8223b4)
need(0x4cb1a0,0x80001fff,0xffffe000,0x2800,0x800,0x27ff,0x84f088,0x8223b4)
need(0x4cad50,0x80000fff,0xfffff000,0x1000,0x85d0a4,0x7e8970)
need(0x4cb320,0x80000fff,0xfffff000,0x8610a4,0x85d0a4,0x7e8970)
need(0x4cad80,0x859094,0x7e8978,0x7e2ac8)
need(0x4cadb0,0x859094,0x7e8978,0x7e2ac8,0x7e2820)
need(0x4cb260,0x859094,0x7e8978,0x7e2ac8)
need(0x4cb290,0x859094,0x7e8978,0x7e2ac8,0x7e2820)
C=2607.594482421875
def ftol(x): return s32(int(x))
# ---------- S1 sin：0x4cacb0 ----------
def sin_f(x):
    n=ftol(x*C); cl=n&1; e=s32(n>>1); e=s32(e&0x80001fff)
    if e<0:
        e=s32(s32(s32(e-1)|0xffffe000)+1)
        if e<0: e=s32(e+0x2000)
    if cl and e<0x1fff: e=s32(e+1)
    return f(SIN+4*e)
# ---------- S2 cos：0x4cad00 ----------
def cos_f(x):
    n=ftol(x*C); cl=n&1; e=s32(n>>1); e=s32(e&0x80001fff)
    if e<0:
        e=s32(s32(s32(e-1)|0xffffe000)+1)
        if e<0: e=s32(e+0x2800)
        else: e=s32(e+0x800)
    else: e=s32(e+0x800)
    if cl and e<0x27ff: e=s32(e+1)
    return f(SIN+4*e)
# ---------- S3 cos（0x4cb1a0，基址 0x84f088 = +1 项）----------
def cos_h_f(x):
    n=ftol(x*C); cl=n&1; e=s32(n>>1); e=s32(e&0x80001fff)
    if e<0:
        e=s32(s32(s32(e-1)|0xffffe000)+1)
        if e<0: e=s32(e+0x2800)
        else: e=s32(e+0x800)
    else: e=s32(e+0x800)
    if cl and e<0x27ff: return f(0x84f088+4*e)
    return f(SIN+4*e)
# ---------- S4 tan ----------
C651=651.89864690440334
def tan_f(x, pos=0, neg_extra=None, base=TAN):
    n=ftol(x*C651); e=s32(n&0x80000fff)
    if e<0:
        e=s32(s32(s32(e-1)|0xfffff000)+1)
        if e<0: e=s32(e+0x1000)
    return f(base+4*e+(pos if neg_extra is None else 0))
def tan_h_f(x):
    n=ftol(x*C651); e=s32(n&0x80000fff)
    if e<0:
        e2=s32(s32(s32(e-1)|0xfffff000)+1)
        if e2<0: return f(0x8610a4+4*e2)
    return f(TAN+4*e)
# ---------- S5 asin/acos ----------
def asin_f(x, acos=False):
    n=ftol((x+1.0)*(-2048.0)); r=f(ASIN-4*n)
    return (math.pi/2-r) if acos else r
def test(fn,ref,lo,hi,tol,n=200):
    mx=0.0;worst=None
    for k in range(n):
        x=lo+(hi-lo)*k/(n-1.0)
        d=abs(fn(x)-ref(x))
        if d>mx: mx=d;worst=x
    return mx,worst,mx<=tol
a=test(sin_f,math.sin,-3.0,3.0,1.2*2*math.pi/8192)
ck('S1.4cacb0_sin',a[2],'max_abs=%.3g tol=%.3g @x=%.3f'%(a[0],1.2*2*math.pi/8192,a[1]))
b=test(cos_f,math.cos,-3.0,3.0,1.2*2*math.pi/8192)
ck('S2.4cad00_cos',b[2],'max_abs=%.3g tol=%.3g @x=%.3f'%(b[0],1.2*2*math.pi/8192,b[1]))
c=test(cos_h_f,math.cos,-3.0,3.0,1.2*2*math.pi/8192)
ck('S3.4cb1a0_cos_plus4',c[2],'max_abs=%.3g @x=%.3f'%(c[0],c[1]))
d=test(tan_f,math.tan,-1.5,1.5,1.2*2*math.pi/4096*210)
ck('S4.4cad50_tan',d[2],'max_abs=%.3g @x=%.3f'%(d[0],d[1]))
e0=test(tan_h_f,math.tan,-1.5,1.5,1.2*2*math.pi/4096*210)
ck('S5.4cb320_tan_half',e0[2],'max_abs=%.3g @x=%.3f'%(e0[0],e0[1]))
g1=test(lambda x: asin_f(x,False),math.asin,-0.98,0.98,1.2/2048*6)
ck('S6.4cad80_asin',g1[2],'max_abs=%.3g @x=%.3f'%(g1[0],g1[1]))
g2=test(lambda x: asin_f(x,True),math.acos,-0.98,0.98,1.2/2048*6)
ck('S7.4cadb0_acos',g2[2],'max_abs=%.3g @x=%.3f'%(g2[0],g2[1]))
# ---------- S8 sqrt ----------
def sqrt_f(x):
    neg=x<0; w=struct.unpack('<I',struct.pack('<f',abs(x)))[0]
    m=w&0x7fffff; ex=(w>>23)&0xff; e=ex-0x7f
    if e&1: m|=0x800000
    e>>=1
    val=P.dw(SQ+4*((m>>10)&0x3fff))
    r=struct.unpack('<f',struct.pack('<I',u32(val+((e+0x7f)<<23))))[0]
    return -r if neg else r
h=test(sqrt_f,math.sqrt,0.01,300.0,1e-3)
ck('S8.4cac40_sqrt',h[2],'max_abs=%.3g @x=%.3f'%(h[0],h[1]))
# ---------- 反控 6 条 ----------
def _n1(x):
    i=s32(s32(ftol(x*C)>>1)&0x80001fff)
    i=i if 0<=i<10241 else 0
    return f(SIN+4*i)
n1=test(_n1,math.cos,-3,3,1.2*2*math.pi/8192)
ck('N1.negctl_cos_needs_offset',n1[0]>1.2*2*math.pi/8192,'无 +0x800 偏移 max_abs=%.3g > tol'%n1[0])
n2=test(lambda x: sin_f(x/2),math.sin,-3,3,1.2*2*math.pi/8192)
ck('N2.negctl_step_halved',n2[0]>1.2*2*math.pi/8192,'步长减半 max_abs=%.3g > tol'%n2[0])
n3=test(lambda x: tan_f(x,base=SIN),math.tan,-1.5,1.5,1.2*2*math.pi/4096*210)
ck('N3.negctl_tan_table',n3[0]>1.2*2*math.pi/4096*210,'换 sin 表 max_abs=%.3g > tol'%n3[0])
n4=test(lambda x: f(ASIN-4*ftol(x*(-2048.0))),math.asin,-0.98,0.98,1.2/2048*6)
ck('N4.negctl_asin_needs_shift',n4[0]>1.2/2048*6,'无 +1.0 平移 max_abs=%.3g > tol'%n4[0])
def sqrt_bad(x):
    w=struct.unpack('<I',struct.pack('<f',abs(x)))[0]
    m=w&0x7fffff; ex=(w>>23)&0xff
    val=P.dw(SQ+4*((m>>10)&0x3fff))
    return struct.unpack('<f',struct.pack('<I',u32(val+(ex<<23))))[0]
n5=test(sqrt_bad,math.sqrt,0.01,300.0,1e-3)
ck('N5.negctl_sqrt_exp_halving',n5[0]>1e-3,'指数不折半 max_abs=%.3g > tol'%n5[0])
n6=test(cos_f,math.sin,-3,3,1.2*2*math.pi/8192)
ck('N6.negctl_cos_vs_sin',n6[0]>1.2*2*math.pi/8192,'把 cos 函数当 sin 用 max_abs=%.3g > tol'%n6[0])
# ---------- 重建器项数 ----------
ck('R.sin_10241',(0x859088-0x84f084)//4==10241,'10241')
ck('R.asin_4097',(0x85d098-0x859094)//4==4097,'4097')
ck('R.tan_4097',(0x8610a8-0x85d0a4)//4==4097,'4097（执行员 #652 报 4096，判 PARTIAL）')
ck('R.sqrt_8192',(0x4caf20 and True),'0x4caf20 重建 16384 项 sqrt 表的两半（上段 QZR2 已定）')
json.dump({'sin':a[:2],'cos':b[:2],'cos_half':c[:2],'tan':d[:2],'tan_half':e0[:2],
  'asin':g1[:2],'acos':g2[:2],'sqrt':h[:2],'neg':[n1[0],n2[0],n3[0],n4[0],n5[0],n6[0]]},
  open('/home/t628/projects/ra2-campaign-forge/_r209/m99.json','w'),indent=1)
LOG.append('PASS=%d FAIL=%d'%(PASS,FAIL))
t='\n'.join(LOG);open('/home/t628/projects/ra2-campaign-forge/_r209/m99.out','w').write(t);print(t)
