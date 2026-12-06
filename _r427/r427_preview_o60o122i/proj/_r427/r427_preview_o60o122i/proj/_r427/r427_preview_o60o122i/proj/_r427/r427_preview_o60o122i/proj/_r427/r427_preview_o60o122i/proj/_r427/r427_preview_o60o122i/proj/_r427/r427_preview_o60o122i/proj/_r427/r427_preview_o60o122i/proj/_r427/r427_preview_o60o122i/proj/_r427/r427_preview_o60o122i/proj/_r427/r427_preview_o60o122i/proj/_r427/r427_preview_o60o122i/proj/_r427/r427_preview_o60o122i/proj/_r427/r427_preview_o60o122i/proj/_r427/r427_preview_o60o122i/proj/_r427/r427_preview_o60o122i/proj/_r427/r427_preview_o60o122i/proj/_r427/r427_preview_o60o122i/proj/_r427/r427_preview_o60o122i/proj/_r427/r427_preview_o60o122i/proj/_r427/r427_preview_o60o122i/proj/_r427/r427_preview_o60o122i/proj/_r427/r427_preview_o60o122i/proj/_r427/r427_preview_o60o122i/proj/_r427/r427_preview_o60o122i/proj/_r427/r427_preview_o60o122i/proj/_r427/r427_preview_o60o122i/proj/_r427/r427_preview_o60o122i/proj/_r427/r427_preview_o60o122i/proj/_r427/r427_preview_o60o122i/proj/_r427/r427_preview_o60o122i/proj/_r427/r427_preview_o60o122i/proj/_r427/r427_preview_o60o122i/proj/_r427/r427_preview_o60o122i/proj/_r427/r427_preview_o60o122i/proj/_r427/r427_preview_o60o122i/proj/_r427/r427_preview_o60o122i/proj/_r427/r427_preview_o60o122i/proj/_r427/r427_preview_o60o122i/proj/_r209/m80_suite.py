# -*- coding: utf-8 -*-
"""R209-s12 m80：跨家族审计 #650 结论的主会话独立复算（§2.12 规则 D）。
   复算项：① 0x8650bc 消费者真实站点数 4 vs 2；② 0x812004 段「7 处 imm32 引用」是否为字节巧合；
   ③ 0x7cbdba..0x7cbdd3 注册器是否真实引用该段；④ 序言率/随机基线；⑤ 0x67b720 下标。"""
import sys,struct,json,random,re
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
def aligndw(t):
    TL,TH=P.B['.text']['lo'],P.B['.text']['hi_file']
    o0=P.r2o(TL); o1=P.r2o(TH-1)+1
    return [TL+(off-o0) for off in range(o0,o1-3,4) if struct.unpack_from('<I',RAW,off)[0]==t]

# ===== ① 0x8650bc 消费者站点：字节 4 处 vs 对齐 2 处 =====
SQ=0x8650bc
b4=bs(SQ); a2=aligndw(SQ)
print('== 0x8650bc 字节级 %d 处 %s'%(len(b4),[hex(x) for x in b4]))
print('== 0x8650bc 对齐 dword %d 处 %s'%(len(a2),[hex(x) for x in a2]))
ck('A1.bytescan_4', len(b4)==4, '')
ck('A2.aligned_2', len(a2)==2, '')
ck('A3.audit_B4_correct', len(b4)==4 and len(a2)==2, '审计判「2 处」为假、实 4 处：成立')

# ===== ② 0x812004 段：操作数级扫描是否有真引用 =====
T2=0x812004; E2=0x815da0
TL,TH=P.B['.text']['lo'],P.B['.text']['hi_file']
o0=P.r2o(TL); o1=P.r2o(TH-1)+1
pat=re.compile(r'0x([0-9a-f]+)')
hits=[];n=0;off=o0;CH=0x10000
while off<o1:
    end=min(off+CH,o1); va=TL+(off-o0)
    for a,sz,mn,ops in md.disasm_lite(RAW[off:end],va):
        n+=1
        for m in pat.finditer(ops):
            v=int(m.group(1),16)
            if T2<=v<=E2: hits.append((a,mn,ops))
    off=end
print('== 全 .text 线性反汇编 %d 条，操作数落 [0x812004,0x815da0] 的指令 %d 条'%(n,len(hits)))
ck('B1.no_operand_refs', len(hits)==0, 'n=%d'%len(hits))
# 我先前 7 处的成色：对齐 dword 扫描
dw7=[(x,rd(x)) for x in aligndw(0x812484)]+[(x,rd(x)) for x in aligndw(0x813c83)]
print('== 先前 7 处来自对齐 dword 扫描（非操作数）：示例 %s'%[(hex(a),hex(v)) for a,v in dw7])
ck('B2.prior_7_were_dwscan', len(bs(0x812484))>=1, '0x812484 字节命中 %s'%[hex(x) for x in bs(0x812484)])
# 决定性：这些地址不是任何指令的操作数
ck('B3.audit_D3_correct', len(hits)==0, '审计判「7 处 imm32 引用为字节巧合」：成立')

# ===== ③ 注册器 0x7cbdba..0x7cbdd3 =====
r0=bs(0x812000); r1=bs(0x815da4); r2=bs(0x815da8); r3=bs(0x815dbc)
print('== 0x812000 %s ; 0x815da4 %s ; 0x815da8 %s ; 0x815dbc %s'%(
  [hex(x) for x in r0],[hex(x) for x in r1],[hex(x) for x in r2],[hex(x) for x in r3]))
ck('C1.base_pushed', len(r0)==1, '%s'%[hex(x) for x in r0])
ck('C2.end4_pushed', len(r1)==1, '%s'%[hex(x) for x in r1])
ck('C3.regions', r0 and r1 and 0x7cbd00<=r0[0]<0x7cbe00 and 0x7cbd00<=r1[0]<0x7cbe00,
   '两者同在 0x7cbdxx 一个函数内')
# 三条 push 的区间：[0x812000,0x815da4) [0x815da8,0x815dbc) 以及 0x815da4+0x815da8?
ck('C4.audit_new_evidence_valid', len(r0)==1 and len(r1)==1, '审计给出的正面证据成立')
# 反控：段内首项 0x812004 本身被引用 0 次（说明 pr 区间用基址不取首项）
ck('N1.item0_not_refd', len(bs(T2))==0, '%s'%[hex(x) for x in bs(T2)])

# ===== ④ 序言率与随机基线 =====
def is_pro(b): return b[0] in (0x55,0x53,0x56,0x57,0x51,0x8b) or b[:2] in (b'\x8b\xff',b'\x83\xec',b'\x81\xec')
def pad_sig(a):
    o=P.r2o(a); prev=RAW[o-1]
    return prev==0xCC or (prev==0x90 and RAW[o-2]==0x90)
V2=[rd(T2+4*i) for i in range(3944)]
pro=sum(1 for a in V2 if is_pro(RAW[P.r2o(a):P.r2o(a)+4]))
sig=sum(1 for a in V2 if pad_sig(a))
siglo=sum(1 for a in V2 if RAW[P.r2o(a)-1] in (0xCC,0x90))
random.seed(1234)
base=random.sample(range(TL+8,TH,4),3944)
bpro=sum(1 for a in base if is_pro(RAW[P.r2o(a):P.r2o(a)+4]))
bsig=sum(1 for a in base if pad_sig(a))
print('== seg2 序言 %d/3944=%.2f%% ; 随机基线 %d/3944=%.2f%%'%(pro,100*pro/3944,bpro,100*bpro/3944))
print('== seg2 严填充签名 %d/3944=%.2f%% ; 随机基线 %d/3944=%.2f%%'%(sig,100*sig/3944,bsig,100*bsig/3944))
ck('D1.sig_rate_matches_audit', abs(sig-3642)<=2, 'sig=%d（审计 3642）'%sig)
ck('D2.filler_rate_3920', abs(siglo-3920)<=2, 'prev∈{CC,90} = %d（审计 3920）'%siglo)
ck('D3.sig_above_baseline', sig>bsig*10, '%d vs %d'%(sig,bsig))

# ===== ⑤ 0x67b720 下标 =====
TBL=[rd(SQ+4*i) for i in range(16384)]
occ=[i for i in range(16384) if TBL[i]==0x67b720]
ck('E1.idx_13423', occ==[13423], 'occ=%s'%occ)
ck('E2.va_of_idx13423', SQ+4*occ[0]==0x872278, '0x%08x'%(SQ+4*occ[0]))
ck('E3.idx4200_other', rd(SQ+4*4200)==0x1d6de9, '0x86925c=0x%08x'%rd(SQ+4*4200))

print('\n== ASSERT %d / FAIL %d'%(PASS+FAIL,FAIL))
for x in LOG: print(x)
json.dump({'sq_bytescan':b4,'sq_aligned':a2,'seg2_operand_hits':len(hits),
  'reg_base':r0,'reg_end4':r1,'seg2_prologue':pro,'seg2_sig':sig,'seg2_siglo':siglo,
  'baseline_pro':bpro,'baseline_sig':bsig,'idx_0x67b720':occ,
  'pass':PASS,'fail':FAIL,'log':LOG},
 open('/home/t628/projects/ra2-campaign-forge/_r209/m80.json','w'),ensure_ascii=False,indent=1)
print('DONE')
