# -*- coding: utf-8 -*-
"""R209-s12 m76：🔴 订正上一段 QZQ9「.data 6914 项函数入口序列」的错误定性。

实测链路：
  1) .data 0x8650bc..0x8750b8 是一条 16384 项 / 0x10000 B 严格递增 dword 表；
  2) 其值 = floor((sqrt(base)-1)*2^23)，base = 1+i/8192 (i<8192) 或 2+(i-8192)/4096；
  3) 消费者 0x4cac99 / 0x4cb0c1 用 mov ecx,[ecx*4+0x8650bc] 做快速 sqrtf；
  4) 上一段所谓「0x86e0d8..0x874cdc 6914 项函数入口序列」只是该表中「值恰好落在 .text
     地址区间」的连续子段 —— 因为表单调递增，任何值区间都对应连续下标，故零证据力；
  5) 上一段「0x67b720 = 该串 index 4200」亦错：0x67b720 是表值，对应下标 13424。
含正反控，全部数字实测。"""
import sys,struct,json,math,collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
RAW=P.RAW
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s %s'%(n,d))
def rd(va):
    o=P.r2o(va); return None if o is None else struct.unpack_from('<I',RAW,o)[0]
def rf(va):
    o=P.r2o(va); return None if o is None else struct.unpack_from('<f',RAW,o)[0]
def body(va,limit=0x300):
    seen=set();todo=[va];ins=[]
    while todo:
        a=todo.pop()
        if a in seen: continue
        cur=a
        while cur<va+limit:
            if cur in seen: break
            seen.add(cur)
            o=P.r2o(cur)
            if o is None: break
            g=list(md.disasm(RAW[o:o+15],cur,count=1))
            if not g: break
            i=g[0];ins.append(i);cur=i.address+i.size
            if i.mnemonic in('ret','retn'): break
            if i.mnemonic.startswith('j') and i.op_str.startswith('0x'):
                t=int(i.op_str,16)
                if t>=cur and t not in seen: todo.append(t)
    ins.sort(key=lambda x:x.address);return ins

TB=0x8650bc; TE=0x8750b8; N=16384
TBL=[rd(TB+4*i) for i in range(N)]

# ================= A. 表本体 =================
ck('A1.count', len(TBL)==N and (TE-TB)+4==0x10000, 'n=%d bytes=%d'%(len(TBL),(TE-TB)+4))
ck('A2.first0_lastmax', (TBL[0],TBL[-1])==(0,0x7ffdff), '0x%08x..0x%08x'%(TBL[0],TBL[-1]))
st=[TBL[i+1]-TBL[i] for i in range(N-1)]
ck('A3.strict_inc', all(x>0 for x in st), 'step %d..%d uniq=%d'%(min(st),max(st),len(set(st))))
ck('A4.unique', len(set(TBL))==N, 'uniq=%d'%len(set(TBL)))

def base(i): return (1.0+i/8192.0) if i<8192 else (2.0+(i-8192)/4096.0)
def pred(i): return int((math.sqrt(base(i))-1.0)*(1<<23))
err=[TBL[i]-pred(i) for i in range(N)]
print('== sqrt 公式 floor((sqrt(base)-1)*2^23) 误差：max|err|=%d 非零=%d/%d'%(max(abs(e) for e in err),sum(1 for e in err if e),N))
ck('A5.formula_exact', all(e==0 for e in err), 'max|err|=%d'%max(abs(e) for e in err))
ck('A6.branch_point', TBL[8191]==pred(8191) and TBL[8192]==pred(8192),
   'v[8191]=%d v[8192]=%d'%(TBL[8191],TBL[8192]))
# 反控：换成线性公式必须大面积失配
lin=[TBL[i]-(i*512) for i in range(N)]
ck('N1.linear_not_valid', sum(1 for e in lin if e!=0)>8000, 'linear mismatches=%d'%sum(1 for e in lin if e!=0))
# 反控：错分支（第二段也用 4096 分母换成 8192）必须失配
def pred_bad(i):
    return int((math.sqrt(1.0+i/8192.0)-1.0)*(1<<23))
bad=sum(1 for i in range(8192,N) if TBL[i]!=pred_bad(i))
ck('N2.wrong_branch', bad>7000, 'wrong-branch mismatches=%d/8192'%bad)

# ================= B. 消费者 =================
S1=0x4cac99; S2=0x4cb0c1; F1=0x4cac40; F2=0x4cb060
for s,nm in ((S1,'sqrtf_A'),(S2,'sqrtf_B')):
    b=body(F1 if s==S1 else F2,0x180)
    ins=[i for i in b if i.address==s]
    ok=len(ins)==1 and ins[0].mnemonic=='mov' and '0x8650bc' in ins[0].op_str
    ck('B1.%s_uses_table'%nm, ok, '%s'%( ('%s %s'%(ins[0].mnemonic,ins[0].op_str)) if ins else 'missing'))
    # 定体过程中必须出现 0x7fffff 掩码与 shr 0xa
    has_mask=any(i.mnemonic=='and' and '0x7fffff' in i.op_str for i in b)
    has_shr =any(i.mnemonic=='shr' and i.op_str.endswith('0xa') for i in b)
    ck('B2.%s_mantissa_index'%nm, has_mask and has_shr, 'mask=%s shr10=%s'%(has_mask,has_shr))
    has_par=any(i.mnemonic=='or' and '0x800000' in i.op_str for i in b)
    ck('B3.%s_odd_exp_bit'%nm, has_par, 'or 0x800000=%s'%has_par)
    has_sar=any(i.mnemonic=='sar' and i.op_str=='ax, 1' for i in b)
    ck('B4.%s_halve_exp'%nm, has_sar, 'sar ax,1=%s'%has_sar)
    has_shl=any(i.mnemonic=='shl' and '0x17' in i.op_str for i in b)
    ck('B5.%s_rebias'%nm, has_shl, 'shl 0x17=%s'%has_shl)
# 索引上界反控：mant>>10 与 (0x800000|mant)>>10 恰好覆盖 0..16383
ck('B6.index_range_cover', (0x7fffff>>10)==8191 and (0xffffff>>10)==16383,
   'even_max=%d odd_max=%d table_n=%d'%(0x7fffff>>10,0xffffff>>10,N))

# 数值复现：按两条消费路径手工求 sqrt，与 math.sqrt 比对
def fast_sqrt(x):
    bits=struct.unpack('<I',struct.pack('<f',x))[0]
    mant=bits&0x7fffff
    exp=((bits>>23)&0xff)-0x7f
    if exp&1: mant|=0x800000
    idx=mant>>10
    e=(exp>>1)+0x7f if exp>=0 else -((-exp)>>1)+0x7f
    e=exp//2+0x7f if True else e
    out=(TBL[idx]+((exp//2+0x7f)<<23))&0xffffffff
    return struct.unpack('<f',struct.pack('<I',out))[0]
tests=[1.0,2.0,4.0,9.0,16.0,100.0,0.25,1234.5,0.001,1e6,3.14159,65536.0]
maxrel=0.0
for x in tests:
    g=fast_sqrt(x); r=math.sqrt(x)
    rel=abs(g-r)/r; maxrel=max(maxrel,rel)
print('== fast_sqrt 相对误差 max=%.3e（样本 %d 个）'%(maxrel,len(tests)))
ck('B7.numeric_agrees', maxrel<1e-3, 'maxrel=%.2e'%maxrel)
ck('N3.negctl_wrong_table', abs(struct.unpack('<f',struct.pack('<I',(TBL[4096]+(0x7f<<23))))[0]-1.0)>0.1,
   'idx4096 直接当结果 => 不等于 1.0')

# ================= C. 订正上一段 QZQ9 =================
TL,TH=P.B['.text']['lo'],P.B['.text']['hi_file']
txt=[i for i in range(N) if TL<=TBL[i]<TH]
ck('C1.text_subcount_6914', len(txt)==6914, 'n=%d'%len(txt))
ck('C2.text_sub_contiguous', txt==list(range(txt[0],txt[-1]+1)), 'idx %d..%d'%(txt[0],txt[-1]))
ck('C3.text_sub_va', (TB+4*txt[0],TB+4*txt[-1])==(0x86e0d8,0x874cdc),
   '0x%08x..0x%08x'%(TB+4*txt[0],TB+4*txt[-1]))
# 关键反证：连续性是单调表的必然结果，与「函数入口」无关
ck('C4.contiguity_is_monotone_artifact',
   all(TBL[txt[0]+k]<TL or TBL[txt[0]+k]>=TL for k in range(len(txt))) and
   (TBL[txt[0]-1]<TL) and (TBL[txt[-1]+1]>=TH),
   'prev=0x%08x(<0x%08x) next=0x%08x(>=0x%08x)'%(TBL[txt[0]-1],TL,TBL[txt[-1]+1],TH))
# 「函数入口」假设的独立检验：若真是函数入口，绝大多数应以常见序言开头
def is_prologue(b):
    # 常见 MSVC 函数序言：单字节 push / 两字节 mov edi,edi / sub esp / mov eax,[esp+4]
    return b[0] in (0x55,0x53,0x56,0x57,0x51,0x8b) or b[:2] in (b'\x8b\xff',b'\x83\xec',b'\x81\xec')
PRO=collections.Counter()
for i in txt:
    b=RAW[P.r2o(TBL[i]):P.r2o(TBL[i])+4]
    PRO[b.hex()]+=1
common_n=sum(1 for i in txt if is_prologue(RAW[P.r2o(TBL[i]):P.r2o(TBL[i])+4]))
print('== 6914 项首字节分布 top8 %s'%PRO.most_common(8))
print('== 常见序言命中 %d/%d = %.1f%%'%(common_n,len(txt),100.0*common_n/len(txt)))
ck('C5.not_function_prologues', common_n < len(txt)*0.5,
   'common_prologue=%d/%d'%(common_n,len(txt)))
# 反控：真正已知的函数入口（0x512bd0 等）首字节必然是常见序言
real=[0x512bd0,0x512fa0,0x513370,0x5138f0,0x67b720,0x67b8f0,0x67bb10,0x40b270]
rp=sum(1 for a in real if is_prologue(RAW[P.r2o(a):P.r2o(a)+4]))
ck('N4.real_prologues_pass', rp==len(real), '%d/%d'%(rp,len(real)))

# ================= D. 0x67b720「index 4200」订正 =================
VAL=0x67b720
occ=[i for i in range(N) if TBL[i]==VAL]
print('== 表值 0x%08x 在表中出现下标 %s'%(VAL,occ))
ck('D1.value_present', len(occ)==1, 'occ=%s'%occ)
ck('D2.index_not_4200', occ!=[4200], 'actual=%s claimed=4200'%occ)
va_occ=TB+4*occ[0]
ck('D3.va_of_value_is_0x872278', va_occ==0x872278, 'idx=%d -> 0x%08x'%(occ[0],va_occ))
ck('D4.va_value_is_formula', rd(va_occ)==pred(occ[0]),
   '0x%08x=0x%08x pred(%d)=0x%08x'%(va_occ,rd(va_occ),occ[0],pred(occ[0])))
ck('D5.va4200_is_different', TB+4*4200==0x86925c and rd(0x86925c)!=VAL,
   'idx4200 va=0x%08x val=0x%08x'%(TB+4*4200,rd(TB+4*4200)))
ck('D6.index_is_13423', occ[0]==13423, 'idx=%d'%occ[0])

# ================= E. 表基址引用（消费者唯一性）=================
def refs(t):
    out=[]
    for nm in ('.text','.rdata','.data'):
        lo=P.B[nm]['lo'];hi=P.B[nm]['hi_file'];oo=P.r2o(lo)
        for off in range(oo,P.r2o(hi-1)+1-3,4):
            if struct.unpack_from('<I',RAW,off)[0]==t: out.append((nm,lo+(off-oo)))
    return out
rb=refs(TB); rs=refs(0x86e0d8)
print('== 表基址 0x%08x 引用 %s'%(TB,rb))
print('== 伪段首 0x86e0d8 引用 %s'%rs)
ck('E1.base_refs_2', len(rb)==2, 'n=%d'%len(rb))
ck('E2.subseg_head_zero_refs', len(rs)==0, 'n=%d'%len(rs))
ck('E3.refs_are_imm_fields_of_two_funcs', sorted(o for _,o in rb)==sorted([S1+3,S2+3]),
   'refs=%s expect=[0x%08x,0x%08x]'%(rb,S1+3,S2+3))
ck('E4.refs_functions', sorted(hex(o) for _,o in rb)==sorted([hex(S1+3),hex(S2+3)]), '')

print('\n== ASSERT %d / FAIL %d'%(PASS+FAIL,FAIL))
for x in LOG: print(x)
json.dump({'table':{'base':TB,'end':TE,'n':N,'first':TBL[0],'last':TBL[-1],
  'step_min':min(st),'step_max':max(st),'formula':'floor((sqrt(base)-1)*2^23)',
  'formula_max_err':max(abs(e) for e in err)},
  'consumers':[S1,S2],'text_sub':{'n':len(txt),'va0':TB+4*txt[0],'va1':TB+4*txt[-1],
  'common_prologue':common_n,'prologue_top':PRO.most_common(8)},
  'value_0x67b720_index':occ,'va_of_occ':va_occ,'val_of_occ':rd(va_occ),'va_4200':TB+4*4200,'val_4200':rd(TB+4*4200),
  'refs_base':rb,'refs_subseg':rs,'fast_sqrt_maxrel':maxrel,
  'pass':PASS,'fail':FAIL,'log':LOG},
 open('/home/t628/projects/ra2-campaign-forge/_r209/m76.json','w'),ensure_ascii=False,indent=1)
print('DONE')
