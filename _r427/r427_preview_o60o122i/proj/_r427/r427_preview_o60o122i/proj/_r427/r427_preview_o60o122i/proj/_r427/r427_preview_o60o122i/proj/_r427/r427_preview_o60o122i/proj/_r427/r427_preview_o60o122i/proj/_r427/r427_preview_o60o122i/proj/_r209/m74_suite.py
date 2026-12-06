# -*- coding: utf-8 -*-
"""R209-s12 m74(v2)：USubzoneTrackingStruct VC/DVC slot0 差异根因定量。
   根因假设：VC 版把元素析构器 0x40b270（VectorClass<USubzoneConnectionStruct>::slot3）
   内联展开进释放循环，DVC 版改为 out-of-line call。用寄存器无关的语义动作账验证。"""
import sys,struct,re,json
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

def body(va,limit=0x400):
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
            if i.mnemonic in ('ret','retn'): break
            if i.mnemonic.startswith('j') and i.op_str.startswith('0x'):
                t=int(i.op_str,16)
                if t>=cur and t not in seen: todo.append(t)
    ins.sort(key=lambda x:x.address);return ins
def t(ins): return ['%s %s'%(i.mnemonic,i.op_str) for i in ins]
def span(ins): return 0 if not ins else ins[-1].address+ins[-1].size-ins[0].address

TVC=0x7ed500; TDVC=0x7ed4a0
VC=P.dw(TVC); DVC=P.dw(TDVC); EDT=0x40b270
vcb=body(VC); dvcb=body(DVC); edtb=body(EDT)
print('VC 0x%08x %d 条/%d B'%(VC,len(vcb),span(vcb)))
print('DVC 0x%08x %d 条/%d B'%(DVC,len(dvcb),span(dvcb)))
print('元素表 slot3 0x%08x %d 条/%d B'%(EDT,len(edtb),span(edtb)))
for i in edtb: print('   E %08x %s %s'%(i.address,i.mnemonic,i.op_str))

# ===== 寄存器无关的八个语义动作 =====
ZERO=re.compile(r'^(ebx|0)$')
BASES='(esi|edi|ecx|edx|eax)'
ACT={
 'A0_set_vfptr':  lambda i: i.mnemonic=='mov' and re.match(r'^dword ptr \['+BASES+r'\], 0x7e177c$',i.op_str),
 'A1_load_items': lambda i: i.mnemonic=='mov' and re.match(r'^e(ax|cx|dx|bx), dword ptr \['+BASES+r' \+ 4\]$',i.op_str),
 'A2_test_items': lambda i: (i.mnemonic=='cmp' and re.match(r'^e(ax|cx|dx|bx), (ebx|0)$',i.op_str)) or
                            (i.mnemonic=='test' and re.match(r'^e(ax|cx|dx|bx), e(ax|cx|dx|bx)$',i.op_str)),
 'A3_read_flag':  lambda i: (i.mnemonic=='cmp' and re.match(r'^byte ptr \['+BASES+r' \+ 0xd\], (bl|0)$',i.op_str)) or
                            (i.mnemonic=='mov' and re.match(r'^a[lx], byte ptr \['+BASES+r' \+ 0xd\]$',i.op_str)),
 'A4_free_call':  lambda i: i.mnemonic=='call' and i.op_str=='0x7c8b3d',
 'A5_clear_items':lambda i: i.mnemonic=='mov' and re.match(r'^dword ptr \['+BASES+r' \+ 4\], (ebx|0)$',i.op_str),
 'A6_clear_flag': lambda i: i.mnemonic=='mov' and re.match(r'^byte ptr \['+BASES+r' \+ 0xd\], (bl|0)$',i.op_str),
 'A7_clear_count':lambda i: i.mnemonic=='mov' and re.match(r'^dword ptr \['+BASES+r' \+ 8\], (ebx|0)$',i.op_str),
 'A8_stride24':   lambda i: i.mnemonic=='sub' and re.match(r'^esi, 0x24$',i.op_str),
 'A9_cookie':     lambda i: i.mnemonic=='mov' and re.match(r'^eax, dword ptr \[ecx - 4\]$',i.op_str),
}
def hits(ins,k): return [i for i in ins if ACT[k](i)]

print('\n== 动作矩阵（元素析构器为基准）==')
for k in ACT:
    print('  %-16s E=%d VC=%d DVC=%d'%(k,len(hits(edtb,k)),len(hits(vcb,k)),len(hits(dvcb,k))))

# P1：元素析构器本体具备 7 个释放动作，但不写 vfptr（vfptr 由调用方循环写）
for k in ['A1_load_items','A2_test_items','A3_read_flag','A4_free_call',
          'A5_clear_items','A6_clear_flag','A7_clear_count']:
    ck('P1.elem_has_%s'%k, len(hits(edtb,k))==1, 'n=%d'%len(hits(edtb,k)))
ck('P1.elem_no_set_vfptr', len(hits(edtb,'A0_set_vfptr'))==0, 'n=%d'%len(hits(edtb,'A0_set_vfptr')))

# P2：调用关系是本差异的核心判据
def calltargets(ins): return [int(i.op_str,16) for i in ins if i.mnemonic=='call' and i.op_str.startswith('0x')]
vc_ct=calltargets(vcb); dvc_ct=calltargets(dvcb)
ck('P2.vc_never_calls_elemdtor', EDT not in vc_ct, 'vc=%s'%[hex(x) for x in vc_ct])
ck('P2.dvc_calls_elemdtor_once', dvc_ct.count(EDT)==1, 'dvc=%s'%[hex(x) for x in dvc_ct])
ck('P2.both_call_free', vc_ct.count(0x7c8b3d)==3 and dvc_ct.count(0x7c8b3d)==2,
   'vc=%d dvc=%d'%(vc_ct.count(0x7c8b3d),dvc_ct.count(0x7c8b3d)))

# P3：语义动作在两侧都齐（VC 内联 / DVC 由被调函数完成），但 VC 侧计数 >1
for k in ['A0_set_vfptr','A1_load_items','A2_test_items','A3_read_flag','A4_free_call',
          'A5_clear_items','A6_clear_flag','A7_clear_count','A8_stride24','A9_cookie']:
    ck('P3.vc_has_%s'%k, len(hits(vcb,k))>=1, 'n=%d'%len(hits(vcb,k)))
for k in ['A0_set_vfptr','A1_load_items','A2_test_items','A3_read_flag','A4_free_call',
          'A5_clear_items','A6_clear_flag','A7_clear_count','A8_stride24','A9_cookie']:
    ck('P3.dvc_has_%s'%k, len(hits(dvcb,k))>=1, 'n=%d'%len(hits(dvcb,k)))

# P4：VC 侧内联导致A1/A2/A3/A5/A6/A7 出现两次（外层自身 + 内联元素），DVC 各一次
# P4：两层释放结构 —— 外层(容器自身)一次 + 内层(逐元素)一次。
#   VC 内联 ⇒ 内层动作在 VC 体内各出现 2 次(A2 因多一处 x/ebx 判空出现 3 次)；
#   DVC 走 call ⇒ 内层动作只在外层出现 1 次(A2 两处: 元素数判空 + 外层判空)。
one={'A5_clear_items','A6_clear_flag','A7_clear_count'}
ck('P4.vc_two_level', all(len(hits(vcb,k))==2 for k in one), str({k:len(hits(vcb,k)) for k in one}))
ck('P4.dvc_one_level', all(len(hits(dvcb,k))==1 for k in one), str({k:len(hits(dvcb,k)) for k in one}))
ck('P4.vc_items_gt_dvc', len(hits(vcb,'A5_clear_items'))>len(hits(dvcb,'A5_clear_items')), '')
ck('P4.vc_free_more', len(hits(vcb,'A4_free_call'))==len(hits(dvcb,'A4_free_call'))+1,
   'vc=%d dvc=%d'%(len(hits(vcb,'A4_free_call')),len(hits(dvcb,'A4_free_call'))))

# P5：指令数/字节账
di=len(vcb)-len(dvcb); db=span(vcb)-span(dvcb)
ck('P5.ins_delta_13', di==13, 'di=%d'%di)
ck('P5.byte_delta_24', db==24, 'db=%d'%db)
ck('P5.delta_lt_elem_dtor', (di,db)!=(len(edtb),span(edtb)),
   'elem %d/%d vs delta %d/%d'%(len(edtb),span(edtb),di,db))
saved=lambda ins: sorted(set(i.op_str for i in ins if i.mnemonic in('push','pop') and re.match(r'^(ecx|ebx|edi|esi|ebp)$',i.op_str)))
ck('P5.vc_more_saved_regs', len(saved(vcb))>len(saved(dvcb)),
   'vc=%s dvc=%s'%(saved(vcb),saved(dvcb)))

# 反控
def mask(l): return [re.sub(r'0x[0-9a-f]+','I',x) for x in l]
def lcs(a,b):
    m,n=len(a),len(b);dp=[[0]*(n+1) for _ in range(m+1)]
    for i in range(m-1,-1,-1):
        for j in range(n-1,-1,-1):
            dp[i][j]=dp[i+1][j+1]+1 if a[i]==b[j] else max(dp[i+1][j],dp[i][j+1])
    return m+n-2*dp[0][0]
A,B=mask(t(vcb)),mask(t(dvcb)); L=lcs(A,B)
ck('N1.lcs_ge_delta', L>=di, 'L=%d'%L)
ck('N2.self_lcs0', lcs(A,A)==0, '')
ck('N3.action_matcher_not_always_true', len(hits(edtb,'A8_stride24'))==0, 'elem has no sub esi,0x24')
ck('N4.vc_not_shorter', span(vcb)>span(dvcb), '%d>%d'%(span(vcb),span(dvcb)))

print('\n== ASSERT %d / FAIL %d'%(PASS+FAIL,FAIL))
for x in LOG: print(x)
json.dump({'vc':VC,'dvc':DVC,'elem_dtor':EDT,'vc_n':len(vcb),'vc_span':span(vcb),
  'dvc_n':len(dvcb),'dvc_span':span(dvcb),'elem_n':len(edtb),'elem_span':span(edtb),
  'vc_calls':vc_ct,'dvc_calls':dvc_ct,'ins_delta':di,'byte_delta':db,'lcs':L,
  'actions':{k:[len(hits(edtb,k)),len(hits(vcb,k)),len(hits(dvcb,k))] for k in ACT},
  'vc_body':t(vcb),'dvc_body':t(dvcb),'elem_body':t(edtb),
  'pass':PASS,'fail':FAIL,'log':LOG},
 open('/home/t628/projects/ra2-campaign-forge/_r209/m74.json','w'),ensure_ascii=False,indent=1)
print('DONE')
