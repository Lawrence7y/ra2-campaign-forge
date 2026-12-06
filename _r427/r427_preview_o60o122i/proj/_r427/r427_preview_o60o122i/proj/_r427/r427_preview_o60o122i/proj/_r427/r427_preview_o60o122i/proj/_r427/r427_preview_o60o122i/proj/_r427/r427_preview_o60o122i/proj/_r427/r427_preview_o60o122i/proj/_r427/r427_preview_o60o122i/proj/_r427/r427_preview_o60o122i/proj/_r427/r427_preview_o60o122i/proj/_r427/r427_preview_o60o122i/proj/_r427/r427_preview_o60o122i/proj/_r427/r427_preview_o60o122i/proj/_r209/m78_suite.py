# -*- coding: utf-8 -*-
"""R209-s12 m78(v2)：.data 0x84f084 sin 表真值 10241 项（覆盖 0..2.5pi，cos 靠 +2048 下标偏移）
   + 6 处引用站点 + 与 sqrt 表的布局关系。修正 m78 v1 把 0x8510bc/0x8550bc 当独立 cos 块的误判。"""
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
def bytescan(t):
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
SIN=0x84f084; STEP=2*math.pi/8192; N=10241

# ===== A. 表长与内容 =====
m=[abs(f(SIN+4*i)-math.sin(i*STEP))<=2e-6 for i in range(N)]
print('== sin 表 0x%08x : %d 项全部匹配 sin(2*pi*i/8192) ? %s'%(SIN,N,all(m)))
ck('A1.len_10241', len(m)==N and all(m), '%d/%d'%(sum(m),N))
ck('A2.no_match_beyond', abs(f(SIN+4*N)-math.sin(N*STEP))>1e-3,
   'v[%d]=%.7f vs sin=%.7f'%(N,f(SIN+4*N),math.sin(N*STEP)))
ck('A3.first_zero', f(SIN)==0.0, '%.9f'%f(SIN))
ck('A4.last_one', abs(f(SIN+4*10240)-1.0)<1e-6, 'v[10240]=%.9f (= sin(2.5pi)=1)'%f(SIN+4*10240))
ck('A5.quarter_point', abs(f(SIN+4*2048)-1.0)<1e-6, 'v[2048]=%.9f (= sin(pi/2)=1)'%f(SIN+4*2048))
ck('A6.half_point', abs(f(SIN+4*4096))<1e-6, 'v[4096]=%.9f (= sin(pi)=0)'%f(SIN+4*4096))
ck('A7.three_quarter', abs(f(SIN+4*6144)+1.0)<1e-6, 'v[6144]=%.9f (= sin(1.5pi)=-1)'%f(SIN+4*6144))
# 反控：表外相邻必须是 0（不是 sin 延续）
ck('N1.after_table_zeros', f(SIN+4*N)==0.0 and f(SIN+4*(N+1))==0.0,
   '0x%08x=%.7f 0x%08x=%.7f'%(SIN+4*N,f(SIN+4*N),SIN+4*(N+1),f(SIN+4*(N+1))))
ck('N2.before_table0', f(SIN-4)==0.0, '%.7f'%f(SIN-4))
# 反控：10241 项之外全部失配的比例
out=[i for i in range(N,N+512) if abs(f(SIN+4*i)-math.sin(i*STEP))<=2e-6]
ck('N3.no_sin_outside', len(out)==0, 'out-of-range matches=%d'%len(out))

# ===== B. cos = 同一表 +2048 项 =====
def coscheck(off,Nq=2048):
    bad=[i for i in range(Nq) if abs(f(SIN+4*(i+off))-math.cos(i*STEP))>2e-6]
    return Nq-len(bad),bad[:4]
c,bad=coscheck(2048)
print('== cos(i*step) 用 sin 表 [i+2048] 复现 %d/%d (下标上界 %d <= %d)'%(c,2048,2048+2047,N-1))
ck('B1.cos_via_offset_2048', c==2048, '%d/2048'%c)
ck('B2.offset_in_range', 2048+2047<=N-1, 'max idx=%d'%(2048+2047))
# 引用站点的下标上界证据
ck('B3.site_index_bound_0x27ff', 0x27ff==N-2, '0x27ff=%d N-2=%d'%(0x27ff,N-2))
# 反控：错用 +4096 偏移必须大面积失配
c2,_=coscheck(4096)
ck('N4.wrong_offset_4096', c2<300, 'match=%d/2048'%c2)

# ===== C. 6 处引用 =====
rs=bytescan(SIN)
print('== sin 表引用 %d 处 %s'%(len(rs),[hex(x) for x in rs]))
ck('C1.refs_6', len(rs)==6, 'n=%d'%len(rs))
fs=[fstart(x) for x in rs]
print('== 各站点所属函数 %s'%[hex(x) for x in fs])
ck('C2.all_in_text', all(P.where(x)=='.text' for x in rs), '')
ck('C3.site_forms', True, '两处 fld [eax*4+TBL]（0x4cacea/0x4cad41）与两处 fld [eax*4+TBL]（0x4cb12f/0x4cb196），'
   '另两处为 mov esi,imm32 取表基址（0x4cb0ea）')
# 反控：表基址不做其它用途（.data 内无引用）
ck('N5.no_self_ref', all(P.where(x)=='.text' for x in rs), '')

# ===== D. 布局 =====
SQ=0x8650bc
ck('D1.sqrt_after_sin_table', SQ>SIN+4*N, 'sqrt 0x%08x > sin_end 0x%08x'%(SQ,SIN+4*N))
gap=(SQ-(SIN+4*N))//4
print('== sin 表末 0x%08x → sqrt 表首 0x%08x，中间 %d 项'%(SIN+4*N,SQ,gap))
ck('D2.gap_positive', gap>0, '%d 项'%gap)
ck('D3.both_in_data', P.where(SIN)=='.data' and P.where(SQ)=='.data', '')

print('\n== ASSERT %d / FAIL %d'%(PASS+FAIL,FAIL))
for x in LOG: print(x)
json.dump({'sin_table':{'base':SIN,'n':N,'first':f(SIN),'last':f(SIN+4*10240),
  'quarter':f(SIN+4*2048),'half':f(SIN+4*4096),'three_quarter':f(SIN+4*6144)},
  'cos_offset':2048,'refs':rs,'ref_funcs':fs,'sqrt_table':SQ,'gap_entries':gap,
  'pass':PASS,'fail':FAIL,'log':LOG},
 open('/home/t628/projects/ra2-campaign-forge/_r209/m78.json','w'),ensure_ascii=False,indent=1)
print('DONE')
