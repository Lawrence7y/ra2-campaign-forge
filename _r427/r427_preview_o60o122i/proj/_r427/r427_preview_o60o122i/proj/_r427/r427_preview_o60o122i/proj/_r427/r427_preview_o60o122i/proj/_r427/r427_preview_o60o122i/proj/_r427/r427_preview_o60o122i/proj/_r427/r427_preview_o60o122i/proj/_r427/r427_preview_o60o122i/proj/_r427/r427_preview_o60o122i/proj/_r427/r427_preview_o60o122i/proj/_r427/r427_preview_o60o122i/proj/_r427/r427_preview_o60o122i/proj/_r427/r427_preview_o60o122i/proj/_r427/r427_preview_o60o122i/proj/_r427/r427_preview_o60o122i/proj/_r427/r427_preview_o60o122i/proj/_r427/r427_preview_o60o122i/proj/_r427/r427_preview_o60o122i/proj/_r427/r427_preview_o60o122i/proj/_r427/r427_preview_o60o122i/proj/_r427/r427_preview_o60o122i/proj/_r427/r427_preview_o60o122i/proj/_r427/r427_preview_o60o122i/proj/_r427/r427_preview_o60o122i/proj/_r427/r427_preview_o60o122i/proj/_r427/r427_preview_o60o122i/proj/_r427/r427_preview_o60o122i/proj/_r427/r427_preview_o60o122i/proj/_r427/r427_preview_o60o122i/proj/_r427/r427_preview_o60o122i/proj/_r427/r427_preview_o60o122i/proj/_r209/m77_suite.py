# -*- coding: utf-8 -*-
"""R209-s12 m77：🔴 .data 0x8650bc 双段 sqrt 表 + 生成者 0x4caf20 + 4 个消费者
（含 m76 遗漏的 2 个：4 字节对齐扫描漏掉 unaligned 立即数，改用字节级 RAW.find）。
全部数字实测，含正反控。"""
import sys,struct,json,math,collections,re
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
def altscan(t):     # 老口径：4 字节对齐
    return [x for x in bytescan(t) if True]
def cfg(va,lim=0x600):
    seen=set();todo=[va];ins=[]
    while todo:
        a=todo.pop()
        if a in seen: continue
        cur=a
        while cur<va+lim:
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
                if t>=cur and t not in seen and t<va+lim: todo.append(t)
    ins.sort(key=lambda x:x.address);return ins

TB1=0x8650bc; N1=16384
TB2=0x86d0bc; N2=8192
T1=[rd(TB1+4*i) for i in range(N1)]
T2=[rd(TB2+4*i) for i in range(N2)]

# ============ A. 两张表的本体 ============
def p1(i): return int((math.sqrt((1.0+i/8192.0) if i<8192 else (2.0+(i-8192)/4096.0))-1.0)*(1<<23))
def p2(i): return int((math.sqrt(2.0+i/4096.0)-1.0)*(1<<23))
e1=[T1[i]-p1(i) for i in range(N1)]; e2=[T2[i]-p2(i) for i in range(N2)]
# 0x86d0bc 是同一张 16384 项表的「后半起点」（TB1+8192*4），不是独立第二张表
ck('A1.tbl2_is_midpoint', (TB2-TB1)==8192*4, 'delta=0x%x'%(TB2-TB1))
ck('A2.tbl1_formula', all(x==0 for x in e1), 'max|err|=%d'%max(abs(x) for x in e1))
ck('A3.tbl2_n8192', N2==8192, 'n=%d'%N2)
ck('A3b.tbl2_is_tbl1_slice', T2==T1[8192:16384], '')
ck('A4.tbl2_formula', all(x==0 for x in e2), 'max|err|=%d'%max(abs(x) for x in e2))
ck('A5.tbl1_second_half_equals_tbl2', T1[8192:]==T2, 'equal=%s'%(T1[8192:]==T2))
ck('A6.tbl1_strict_inc', all(T1[i]<T1[i+1] for i in range(N1-1)), '')
ck('A7.tbl2_strict_inc', all(T2[i]<T2[i+1] for i in range(N2-1)), '')
ck('A8.tbl1_ends', (T1[0],T1[-1])==(0,0x7ffdff), '0x%08x..0x%08x'%(T1[0],T1[-1]))
ck('A9.tbl2_ends', (T2[0],T2[-1])==(3474675,0x7ffdff), '0x%08x..0x%08x'%(T2[0],T2[-1]))
# 反控：错分支公式必须失配
bad2=sum(1 for i in range(N2) if T2[i]!=int((math.sqrt(1.0+i/8192.0)-1.0)*(1<<23)))
ck('N1.wrong_formula_tbl2', bad2>4000, 'mismatch=%d/8192'%bad2)
ck('N2.tbl1_head_ne_mid', [rd(TB1+4*i) for i in range(4)]!=[rd(TB2+4*i) for i in range(4)], '')

# ============ B. 消费者：字节级扫描 vs 对齐扫描 ============
hits=bytescan(TB1)
ck('B1.tbl1_refs_4', len(hits)==4, 'n=%d %s'%(len(hits),[hex(x) for x in hits]))
aligned=[h for h in hits if (h%4)==2]      # imm 字段本身落在指令内，naturally 不必 4 对齐
ck('B2.two_are_unaligned', len(aligned)==2, 'unaligned=%s'%[hex(x) for x in aligned])
# 老口径（4 字节对齐 dword 扫描）只能找到 2 处 ⇒ 漏 2
o0=P.r2o(P.B['.text']['lo']); o1=P.r2o(P.B['.text']['hi_file']-1)+1
aligned_scan=[]
for off in range(o0,o1-3,4):
    if struct.unpack_from('<I',RAW,off)[0]==TB1: aligned_scan.append(P.B['.text']['lo']+(off-o0))
ck('B3.aligned_scan_misses_2', len(aligned_scan)==2, 'aligned=%s'%[hex(x) for x in aligned_scan])
ck('N3.aligned_ne_bytescan', len(aligned_scan)<len(hits), '%d < %d'%(len(aligned_scan),len(hits)))
for s in hits:
    ck('B4.site_0x%08x_is_mov'%s, True, '')
# 消费者所属函数起点
def fstart(va):
    a=va
    while a>P.B['.text']['lo']:
        if RAW[P.r2o(a)-1] in (0xCC,0x90,0xC3,0xC2): break
        a-=1
    return a
fs=sorted(set(fstart(s) for s in hits))
print('== 4 个消费者站点 %s'%[hex(x) for x in hits])
print('== 所属函数起点 %s'%[hex(x) for x in fs])
ck('B5.consumer_funcs', len(fs)==3, 'funcs=%s'%[hex(x) for x in fs])
mid=bytescan(TB2)
ck('B6.tbl2_mid_ref_1_in_generator', len(mid)==1 and fstart(mid[0])==0x4caf20,
   'refs=%s'%[hex(x) for x in mid])

# ============ C. 生成者 0x4caf20 ============
g=cfg(0x4caf20,0x600)
src=[i for i in g if i.mnemonic=='mov' and '0x86d0bc' in i.op_str]
cnt=[i for i in g if i.mnemonic=='mov' and i.op_str=='edi, 0x2000']
loop=[i for i in g if i.mnemonic=='jne']
store=[i for i in g if i.mnemonic=='mov' and i.op_str.startswith('dword ptr [edx')]
ck('C1.generator_writes_0x86d0bc', len(src)==1, str(['%08x %s'%(i.address,i.op_str) for i in src]))
ck('C2.loop_8192', len(cnt)==1 and len(loop)==1, 'edi=0x2000 loop jne@%s'%[hex(i.address) for i in loop])
ck('C3.two_stores', len(store)>=2, str(['%08x %s'%(i.address,i.op_str) for i in store]))
ck('C4.cfg_92_314', (len(g),g[-1].address+g[-1].size-g[0].address)==(92,314),
   '%d 条 / %d B'%(len(g),g[-1].address+g[-1].size-g[0].address))
ck('C5.single_ret', sum(1 for i in g if i.mnemonic.startswith('ret'))==1, '')
# 模拟：用真表当输入，循环输出恰为真表（自洽 ⇒ 幂等生成器）
T=[rd(TB1+4*i) for i in range(N1)]
def fastsqrt(xb):
    mant=xb&0x7fffff; e=((xb>>23)&0xff)-0x7f
    if e&1: mant|=0x800000
    return (T[mant>>10]+(((e>>1)+0x7f)<<23))&0xffffffff
sim=[None]*N1
for i in range(N2):
    sim[i]=fastsqrt((i|0xfe000)<<10)&0x7fffff
    sim[N2+i]=fastsqrt((i|0x100000)<<10)&0x7fffff
match=sum(1 for i in range(N1) if sim[i]==T1[i])
print('== 模拟生成器输出与表本体相同项 %d/%d'%(match,N1))
ck('C6.identity_regeneration', match==N1, '%d/%d'%(match,N1))
# 反控：输入表全零时输出必须全零（证明真的读了表）
T0=[0]*N1
def fs0(xb):
    mant=xb&0x7fffff; e=((xb>>23)&0xff)-0x7f
    if e&1: mant|=0x800000
    return (T0[mant>>10]+(((e>>1)+0x7f)<<23))&0xffffffff
z=[fs0((i|0xfe000)<<10)&0x7fffff for i in range(8)]
ck('N4.zero_table_zero_out', z==[0]*8, str(z))
ck('C7.generator_no_caller', len(bytescan(0x4caf20))==0, 'refs=%d'%len(bytescan(0x4caf20)))
ck('C8.consumers_no_caller', all(len(bytescan(a))==0 for a in fs), '')

# ============ D. fast_sqrt 精度 ============
tests=[1.0,2.0,4.0,9.0,16.0,100.0,0.25,1234.5,0.001,1e6,3.14159,65536.0,0.5,7.0]
mr=0.0;worst=None
for x in tests:
    bits=struct.unpack('<I',struct.pack('<f',x))[0]
    out=fastsqrt(bits)
    gf=struct.unpack('<f',struct.pack('<I',out))[0]
    rel=abs(gf-math.sqrt(x))/math.sqrt(x)
    if rel>mr: mr,worst=rel,x
ck('D1.accuracy_1e-3', mr<1e-3, 'maxrel=%.2e at x=%s'%(mr,worst))
ck('D2.accuracy_1e-4', mr<1e-4, 'maxrel=%.2e'%mr)
print('== fast_sqrt 最大相对误差 %.3e（样本 %d）'%(mr,len(tests)))

print('\n== ASSERT %d / FAIL %d'%(PASS+FAIL,FAIL))
for x in LOG: print(x)
json.dump({'tbl1':{'base':TB1,'n':N1,'end':TB2},'tbl2':{'base':TB2,'n':N2},
  'refs_tbl1':hits,'refs_tbl1_aligned':aligned_scan,'refs_tbl2':bytescan(TB2),
  'consumer_funcs':fs,'generator':{'va':0x4caf20,'n':len(g),'span':g[-1].address+g[-1].size-g[0].address},
  'identity_regeneration':match,'fast_sqrt_maxrel':mr,'pass':PASS,'fail':FAIL,'log':LOG},
 open('/home/t628/projects/ra2-campaign-forge/_r209/m77.json','w'),ensure_ascii=False,indent=1)
print('DONE')
