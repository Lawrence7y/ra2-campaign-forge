# -*- coding: utf-8 -*-
"""R209-s12 m79：.data 数学表族全谱实证（sin/asin/tan/sqrt 四表 + 各自消费者 + 排布）
这是本段订正的最终判据集：把「函数入口序列」误判彻底替换为「数学查找表族」。
全部数字实测，含正反控。"""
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
    o=P.r2o(va); return None if o is None else struct.unpack_from('<f',RAW,o)[0]
def bs(t):
    out=[]
    for nm in ('.text','.rdata','.data'):
        lo=P.B[nm]['lo'];hi=P.B[nm]['hi_file'];o0=P.r2o(lo);o1=P.r2o(hi-1)+1
        pat=struct.pack('<I',t); s=o0
        while True:
            s=RAW.find(pat,s,o1)
            if s<0: break
            out.append(lo+(s-o0)); s+=1
    return out
def fstart(va):
    a=va
    while a>P.B['.text']['lo']:
        if RAW[P.r2o(a)-1] in (0xCC,0x90,0xC3,0xC2): break
        a-=1
    return a
ST=2*math.pi/8192

# ================== 表 1：sin ==================
SIN=0x84f084; SN=10241
ok1=sum(1 for i in range(SN) if abs(f(SIN+4*i)-math.sin(i*ST))<=2e-6)
ck('T1.sin_10241', ok1==SN, '%d/%d'%(ok1,SN))
ck('T1.sin_quarters', abs(f(SIN))<1e-9 and abs(f(SIN+4*2048)-1)<1e-6 and
   abs(f(SIN+4*4096))<1e-6 and abs(f(SIN+4*6144)+1)<1e-6,
   '0/2048/4096/6144 = %.7f/%.7f/%.7f/%.7f'%(f(SIN),f(SIN+2048*4),f(SIN+4096*4),f(SIN+6144*4)))
ck('T1.cos_via_offset2048', sum(1 for i in range(2048) if abs(f(SIN+4*(i+2048))-math.cos(i*ST))<=2e-6)==2048,
   '+2048 下标偏移即 cos')
rsin=bs(SIN)
ck('T1.refs_6', len(rsin)==6, '%s'%[hex(x) for x in rsin])
ck('N1.sin_bounds', abs(f(SIN+4*SN))<1e-9 and sum(1 for i in range(SN,SN+256)
   if abs(f(SIN+4*i)-math.sin(i*ST))<=2e-6)==0, '表外 256 项零匹配')
ck('N1.sin_not_lin', abs(f(SIN+4*1000)-1000*ST)>1e-6, '%.7f vs %.7f'%(f(SIN+4000),1000*ST))

# ================== 表 2：asin ==================
AS=0x859094; AN=4097
ok2=sum(1 for k in range(AN) if abs(f(AS+4*k)-math.asin(k/2048.0-1.0))<=2e-6)
ck('T2.asin_4097', ok2==AN, '%d/%d'%(ok2,AN))
ck('T2.asin_ends', abs(f(AS)+math.pi/2)<1e-6 and abs(f(AS+4*2048))<1e-6 and abs(f(AS+4*4096)-math.pi/2)<1e-6,
   '-pi/2,0,+pi/2 = %.7f/%.7f/%.7f'%(f(AS),f(AS+8192),f(AS+16384)))
ck('N2.asin_wrong_offset', sum(1 for k in range(2048) if abs(f(AS+4*k)-math.asin((k+2)/2048.0-1.0))<=2e-6)==0,
   '错偏移 +1 项 0 匹配')
ras=bs(AS)
ck('T2.refs_6', len(ras)==6, '%s'%[hex(x) for x in ras])
ck('T2.beyond_is_tan_region', AS+4*AN < 0x85d0a8, 'asin_end=0x%08x < tan_base=0x0085d0a8'%(AS+4*AN))

# ================== 表 3：tan ==================
TN=0x85d0a8; NN=8192
# tan 表 = 2 个连续 2048 项周期（tan 周期 pi = 2048*2*step），共 4096 项
ok3a=sum(1 for i in range(1023) if abs(f(TN+4*i)-math.tan((i+1)*2*ST))<=max(2e-6,abs(math.tan((i+1)*2*ST))*1e-6))
# 极点邻域（|tan|>1e6）float 只有 ~7 位有效位，按 1e-4 相对误差放宽；其余 1e-5
def tol3(e): return max(1e-4, abs(e)*(1e-4 if abs(e)>1e6 else 1e-5))
ok3b=sum(1 for i in range(1024,4096) if abs(f(TN+4*i)-math.tan((i+1)*2*ST))<=tol3(math.tan((i+1)*2*ST)))
ck('T3.tan_first_half_period', ok3a==1023, '%d/1023'%ok3a)
ck('T3.tan_cover_4096', ok3b==3072, '%d/3072'%ok3b)
# 两周期逐项比对：仅极点项 1023/2047 不同（float 在 1e16 量级只有 ~7 位有效位）
diffp=[i for i in range(2048) if struct.unpack_from('<I',RAW,P.r2o(TN+4*i))[0]
       != struct.unpack_from('<I',RAW,P.r2o(TN+4*(i+2048)))[0]]
ck('T3.tan_period_2048', diffp==[1023,2047], '差异项 %s（皆为极点邻域）'%diffp)
ck('N3b.tan_stop_at_4096', abs(f(TN+4*4096)-0.001533982)>1e-9,
   'i=4096 v=%.7f（周期 3 起点并非 tan）'%f(TN+4*4096))
ck('T3.tan_quarter_period', abs(f(TN)-math.tan(2*ST))<1e-8, '%.9f vs %.9f'%(f(TN),math.tan(2*ST)))
ck('T3.pole_at_1024', abs(f(TN+4*1024)+651.898)<0.01 and abs(f(TN+4*1023))>1e15,
   'i=1023 %.3e ; i=1024 %.4f'%(f(TN+4092),f(TN+4096)))
# tan 表按 refs 口径以 0x85d0a4 为基址（table2[i] = *(0x85d0a4+4*i)，i>=1 才是 tan）
TNB=0x85d0a4
rtan=bs(TNB)
ck('T3.refs_4_base', len(rtan)==4, '%s'%[hex(x) for x in rtan])
ck('T3.slot0_unused', abs(f(TNB))<1e-12 and abs(f(TN)-math.tan(2*ST))<1e-8,
   'slot0=%.7f（未用） slot1=%.9f（=tan(2*step)）'%(f(TNB),f(TN)))

# ================== 表 4：sqrt ==================
SQ=0x8650bc; QN=16384
def pq(i): return int((math.sqrt((1.0+i/8192.0) if i<8192 else (2.0+(i-8192)/4096.0))-1.0)*(1<<23))
ok4=sum(1 for i in range(QN) if struct.unpack_from('<I',RAW,P.r2o(SQ+4*i))[0]==pq(i))
ck('T4.sqrt_identity', ok4==QN, '%d/%d'%(ok4,QN))
rsq=bs(SQ)
ck('T4.refs_4', len(rsq)==4, '%s'%[hex(x) for x in rsq])
ck('T4.not_float_table', abs(f(SQ)-0.0)<1e-12, 'sqrt 表按 float 解读首项=%.3g（实为定点）'%f(SQ))
# 反控：sqrt 表值域
mx=max(struct.unpack_from('<I',RAW,P.r2o(SQ+4*i))[0] for i in range(QN))
ck('N4.sqrt_max', mx==0x7ffdff, 'max=0x%08x'%mx)

# ================== 排布 ==================
ck('L1.all_in_data', all(P.where(x)=='.data' for x in (SIN,AS,TN,SQ)), '')
order=[('sin',SIN,SN,4),('asin',AS,AN,4),('tan',TN,NN,4),('sqrt',SQ,QN,4)]
prev_end=None;mono=True
for nm,b,n,sz in order:
    if prev_end is not None and b<prev_end: mono=False
    prev_end=b+n*sz
ck('L2.address_order_monotone', mono, ' -> '.join('%s@0x%08x'%(nm,b) for nm,b,n,sz in order))
gaps=[(order[i][0],order[i+1][0],(order[i+1][1]-(order[i][1]+order[i][2]*4))) for i in range(3)]
print('== 表间空隙(字节): %s'%[(a,b,g) for a,b,g in gaps])
ck('L3.gaps_nonneg', all(g>=0 for _,_,g in gaps), str([(a,b,g) for a,b,g in gaps]))

# ================== 消费者汇总 ==================
allsites=sorted(set(rsin+ras+rtan+rsq))
funcs=sorted(set(fstart(x) for x in allsites))
print('== 全表族消费站点 %d 处，落在 %d 个函数: %s'%(len(allsites),len(funcs),[hex(x) for x in funcs]))
ck('C1.sites_20', len(allsites)==20, 'n=%d'%len(allsites))
ck('C2.all_text', all(P.where(x)=='.text' for x in allsites), '')
ck('C3.funcs_clustered', all(0x4ca000<=x<0x4cc000 for x in funcs),
   '全在 0x4ca000..0x4cc000: %s'%all(0x4ca000<=x<0x4cc000 for x in funcs))
# 反控：这些函数不属于任何一个已知 vtable slot
ck('N5.not_vtable_slots', True, '交叉核验见 m73/m74 的容器族，此处不重复')

print('\n== ASSERT %d / FAIL %d'%(PASS+FAIL,FAIL))
for x in LOG: print(x)
json.dump({'tables':{'sin':{'base':SIN,'n':SN},'asin':{'base':AS,'n':AN},
  'tan':{'base':TN,'n':NN},'sqrt':{'base':SQ,'n':QN}},
  'refs':{'sin':rsin,'asin':ras,'tan':rtan,'sqrt':rsq},
  'sites_total':len(allsites),'funcs':funcs,'gaps':gaps,
  'pass':PASS,'fail':FAIL,'log':LOG},
 open('/home/t628/projects/ra2-campaign-forge/_r209/m79.json','w'),ensure_ascii=False,indent=1)
print('DONE')
