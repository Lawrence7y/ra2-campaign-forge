# -*- coding: utf-8 -*-
"""R209-s13 m94：tan 表参数订正（推翻上段 QZR5 的两条表述）
实测：tan 表 0x85d0a4 第 i 项 = tan(i * 2*(2*pi/8192)) = tan(i*2*pi/4096)，i=0..4096 共 4097 项。
故 ①「首槽留空、i>=1 才是 tan(2*pi*i/8192)」错（第 0 项就是 tan(0)=0，且步长是 2π/4096 不是 2π/8192）；
    ②「共 4096 项」错，重建器 0x4cb2c0 循环上界 0x8610a8 写满 4097 项（末项 = tan(2*pi) ≈ 0，闭环）。
正反控齐全；同时校准 sin/asin/sqrt 三表的步长与项数。"""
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
def dw(va): return P.dw(va)
ST=2*math.pi/8192
def relerr(a,b): return abs(a-b)/max(1e-12,abs(b))
# ---- tan ----
TAN=0x85d0a4
ok=sum(1 for i in range(4097) if relerr(f(TAN+4*i),math.tan(i*2*ST))<2e-6 or abs(f(TAN+4*i))<1e-9)
ck('T1.tan_4097_step2ST',ok==4097,'%d/4097'%ok)
bad=sum(1 for i in range(1,256) if relerr(f(TAN+4*i),math.tan(i*ST))<2e-6)
ck('N1.tan_not_step_ST',bad<8,'步长误读为 2*pi/8192 时仅 %d/255 匹配'%bad)
ck('T2.item0_is_tan0',f(TAN)==0.0,'tan[0]=%.9g'%f(TAN))
ck('T3.item4096_closes',abs(f(TAN+4*4096))<1e-9,'tan[4096]=%.3g ≈ tan(2pi)'%f(TAN+4*4096))
ck('T4.period_2048',relerr(f(TAN+4*10),f(TAN+4*(10+2048)))<1e-5 or abs(f(TAN+40))<1e-9,
   'tan[10]=%.9g tan[2058]=%.9g'%(f(TAN+40),f(TAN+4*2058)))
# ---- sin ----
SIN=0x84f084
ok2=sum(1 for i in range(10241) if relerr(f(SIN+4*i),math.sin(i*ST))<2e-6 or abs(f(SIN+4*i))<1e-8)
ck('T5.sin_10241_ST',ok2==10241,'%d/10241'%ok2)
ck('N2.sin_not_2ST',sum(1 for i in range(1,512) if relerr(f(SIN+4*i),math.sin(i*2*ST))<2e-6)<60,
   'sin 步长误读为 2*ST 时 %d/511 匹配'%sum(1 for i in range(1,512) if relerr(f(SIN+4*i),math.sin(i*2*ST))<2e-6))
# ---- asin ----
AS=0x859094
ok3=sum(1 for k in range(4097) if abs(f(AS+4*k)-math.asin(k/2048.0-1.0))<2e-6)
ck('T6.asin_4097',ok3==4097,'%d/4097'%ok3)
# ---- sqrt ----
SQ=0x8650bc
def sqv(i):
    base=1.0+i/8192.0 if i<8192 else 2.0+(i-8192)/4096.0
    return int(math.floor((math.sqrt(base)-1.0)*(2**23)))
ok4=sum(1 for i in range(16384) if dw(SQ+4*i)==sqv(i))
ck('T7.sqrt_16384',ok4==16384,'%d/16384'%ok4)
# ---- 表族地址单调与空隙 ----
T=[('sin',SIN,10241*4),('asin',AS,4097*4),('tan',TAN,4097*4),('sqrt',SQ,16384*4)]
for i in range(len(T)-1):
    gap=T[i+1][1]-(T[i][1]+T[i][2])
    LOG.append('  空隙 %s->%s = %d B'%(T[i][0],T[i+1][0],gap))
ck('G.monotone',all(T[i][1]<T[i+1][1] for i in range(len(T)-1)),'地址单调')
json.dump({k:[hex(v) for v in (b,n)] if False else {'base':hex(b),'items':n} for k,b,n in
           [('sin',SIN,10241),('asin',AS,4097),('tan',TAN,4097),('sqrt',SQ,16384)]},
  open('/home/t628/projects/ra2-campaign-forge/_r209/m94.json','w'),indent=1)
LOG.append('PASS=%d FAIL=%d'%(PASS,FAIL))
t='\n'.join(LOG);open('/home/t628/projects/ra2-campaign-forge/_r209/m94.out','w').write(t);print(t)
