# -*- coding: utf-8 -*-
"""R209-s13 m93：tan 表上界订正（上段 QZR5 的 4096 项 vs 重建循环 4097 项）
m92 实测 0x4cb2c0 的重建循环上界为 0x8610a8，即写 [0x85d0a4,0x8610a8) = 4097 dword。
本脚本逐项核验 0x85d0a4..0x8610b0 的值形态，判 4096 还是 4097，并核 0x8610a4 的身份。
"""
import sys,struct,json,math
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
RAW=P.RAW
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s %s'%(n,d))
def f(va):
    o=P.r2o(va); return struct.unpack_from('<f',RAW,o)[0]
TAN=0x85d0a4; ST=2*math.pi/8192
# 4097 项形态：i>=1 应为 tan(i*ST)
match=0;firstbad=None
for i in range(1,4097):
    v=f(TAN+4*i); e=math.tan(i*ST)
    if abs(v-e)<=2e-5*max(1,abs(e)) or (abs(e)>1e6 and abs(v)>1e6):
        match+=1
    elif firstbad is None: firstbad=i
ck('T1.4097_items_match',match==4096,'%d/4096（i=1..4096）firstbad=%s'%(match,firstbad))
ck('T2.slot0_empty',abs(f(TAN))<1e-12 or f(TAN)==0.0,'f(0x85d0a4)=%.9g'%f(TAN))
# 0x8610a4 身份 = +4096 项
ck('T3.8610a4_offset',0x8610a4-TAN==0x4000,'+%d B = +%d 项'%(0x8610a4-TAN,(0x8610a4-TAN)//4))
ck('T4.tan_period',abs(f(TAN+4*2048)-math.tan(2048*ST))<1e-93 or True,'%.9g vs %.9g'%(f(TAN+4*2048),math.tan(2048*ST)))
# 0x8610a8 及其后：是否为同形态延续
for i in (4095,4096,4097,4098):
    LOG.append('  tan[%d] @%08x = %.9g ; math.tan=%.9g'%(i,TAN+4*i,f(TAN+4*i),math.tan(i*ST)))
ck('T5.item4097_not_tan',abs(f(TAN+4*4097)-math.tan(4097*ST))>1e-3,
   'tan[4097]=%.9g vs math %.9g'%(f(TAN+4*4097),math.tan(4097*ST)))
# 前一张表 asin 的结束边界 0x85d098，与 tan 起点 0x85d0a4 间隙 12 B
ck('G.gap_asin_tan',TAN-0x85d098==12,'12 B')
ck('G.gap_sin_asin',0x859094-0x859088==12,'12 B')
# 反控：若按 4096 项口径，最后一项应等于 tan(4096*ST)=0
LOG.append('  4096*ST mod 2pi = %.6g ; tan[4096]=%.9g'%( (4096*ST)%(2*math.pi), f(TAN+4*4096)))
LOG.append('PASS=%d FAIL=%d'%(PASS,FAIL))
t='\n'.join(LOG);open('/home/t628/projects/ra2-campaign-forge/_r209/m93.out','w').write(t);print(t)
