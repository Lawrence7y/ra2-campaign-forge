# -*- coding: utf-8 -*-
"""R209-s14 m125：
(1) 16 个消费者的 ftol 之外第二截断路径普查（fnstcw / fistp / fisttp / shr / sar / and 0x8000xxxx 之外）
(2) sin_b / cos_b 的 3 条调用边归属函数定界（0x538ae0 vs 0x53bca0 争议）
(3) sqrt_a 550 边的 owner 类分布 top + 具体槽位
"""
import sys,struct,json,bisect
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW; r2o=P.r2o; dw=P.dw
det=Cs(CS_ARCH_X86,CS_MODE_32); det.detail=True
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s %s'%(n,d))
def body(a,limit=2000,maxb=20000):
    out=[];cur=a
    for _ in range(limit):
        ins=next(det.disasm(RAW[r2o(cur):r2o(cur)+16],cur,count=1),None)
        if not ins: break
        out.append(ins)
        if ins.mnemonic.startswith('ret'): break
        if cur+ins.size-a>maxb: break
        cur+=ins.size
    return out
FTOL=0x7c5f00
CONS16={0x4cac40:'sqrt_a',0x4cb060:'sqrt_b',0x4cacb0:'sin_a',0x4cb150:'sin_b',
        0x4cad00:'cos_a',0x4cb1a0:'cos_b',0x4cad50:'tan_a',0x4cb320:'tan_b',
        0x4cad80:'asin_a',0x4cb260:'asin_b',0x4cadb0:'acos_a',0x4cb290:'acos_b',
        0x4caf20:'reb_sqrt',0x4cb0e0:'reb_sin',0x4cb200:'reb_asin',0x4cb2c0:'reb_tan'}
r1={}
for a,nm in sorted(CONS16.items()):
    b=body(a)
    mn=[i.mnemonic for i in b]
    nftol=sum(1 for i in b if i.mnemonic=='call' and i.operands and i.operands[0].type==2 and i.operands[0].imm==FTOL)
    inline_fpu_trunc=sum(mn.count(x) for x in ('fnstcw','fistp','fisttp','fistpl','fistpll'))
    r1[nm]={'addr':hex(a),'n_insn':len(b),'sz':sum(i.size for i in b),
            'call_ftol':nftol,'inline_trunc':inline_fpu_trunc,
            'fnstcw':mn.count('fnstcw'),'fistp':mn.count('fistp'),
            'and_imm':sum(1 for i in b if i.mnemonic=='and' and i.operands and i.operands[-1].type==2 and (i.operands[-1].imm & 0x80000000)),
            'xor_sign':sum(1 for i in b if i.mnemonic=='xor' and '0x80000000' in i.op_str)}
# 第二截断路径判据：除 call ftol 外，函数体内没有 fnstcw/fistp 内联截断
second=[nm for nm,v in r1.items() if v['call_ftol']>0 and v['inline_trunc']>0]
ck('F1 13 个 ftol 消费者均无内联 fnstcw/fistp 第二截断路径', second==[], str(second))
ck('F2 三个 sqrt/reb_sqrt 消费者走位运算（0 次 call ftol）',
   all(r1[n]['call_ftol']==0 for n in ('sqrt_a','sqrt_b','reb_sqrt')),
   str({n:r1[n]['call_ftol'] for n in ('sqrt_a','sqrt_b','reb_sqrt')}))
# 正面控制：ftol 本体确实含 fnstcw/fistp
fb=body(FTOL)
ck('F3 正控 ftol 本体含 fnstcw 与 fistp', any(i.mnemonic=='fnstcw' for i in fb) and any(i.mnemonic=='fistp' for i in fb),
   ' '.join(i.mnemonic for i in fb))

# ---- (2) sin_b/cos_b 的 6 条边归属定界 ----
SITES=[0x53bd65,0x53bf56,0x53c155,0x53bd5c,0x53bf4a,0x53c14c]
cand=[0x538ae0,0x53bca0,0x53c0a0,0x53bdd1]
cb={}
for a in cand:
    b=body(a,limit=4000,maxb=40000)
    cb[hex(a)]={'n_insn':len(b),'sz':sum(i.size for i in b),
                'first':('%s %s'%(b[0].mnemonic,b[0].op_str) if b else None),
                'last':('%s %s'%(b[-1].mnemonic,b[-1].op_str) if b else None),
                'covers':[hex(s) for s in SITES if b and b[0].address<=s<b[-1].address+b[-1].size],
                'has_ret':any(i.mnemonic.startswith('ret') for i in b)}
ck('G1 只有一个候选覆盖全部 6 个站点', sum(1 for v in cb.values() if len(v['covers'])==6)==1,
   str({k:len(v['covers']) for k,v in cb.items()}))
ck('G2 覆盖者体以 ret 结束（真函数边界）',
   all(v['has_ret'] for v in cb.values() if len(v['covers'])==6),
   str({k:(v['n_insn'],v['has_ret'],v['first']) for k,v in cb.items()}))

# ---- (3) sqrt_a owner 类 top ----
RD=P.B['.rdata']; RLO,RHI=RD['lo'],RD['hi_file']
cols=[];o=RLO
while o<RHI-24:
    td=dw(o+12);cd=dw(o+16)
    if td and cd and P.where(td) in ('.data','.rdata') and P.where(cd)=='.rdata':
        nm2=P.cstr(td+8,240)
        if nm2 and nm2[:3] in (b'.?A',b'.?V',b'.?U'): cols.append({'col':o,'name':nm2.decode('latin1')})
    o+=4
colby={c['col']:c['name'] for c in cols}
fn2slot={};o=RLO
while o<RHI-4:
    v=dw(o)
    if v in colby:
        vt=o+4;name=colby[v];p=vt;idx=0
        while p<RHI-4:
            f=dw(p)
            if f is None: break
            if 0x401000<=f<0x7e1000:
                fn2slot.setdefault(f,[]).append({'vt':hex(vt),'idx':idx,'name':name});p+=4;idx+=1
            elif f==0: p+=4;idx+=1
            else: break
    o+=4
T=P.B['.text'];tb=RAW[r2o(T['lo']):r2o(T['hi_file'])]
# 直接字节扫 E8/E9 得 call/jmp 边（与解码口径对照）
def edges_to(t):
    out=[]
    for op in (b'\xe8',b'\xe9'):
        i=tb.find(op)
        while i>=0:
            if i+5<=len(tb):
                site=T['lo']+i
                if site+5+struct.unpack_from('<i',tb,i+1)[0]==t: out.append(site)
            i=tb.find(op,i+1)
    return sorted(set(out))
# 用 m123 的 owner 结果
m123=json.load(open('/home/t628/projects/ra2-campaign-forge/_r209/m123.json'))
top=[]
for nm in ('sqrt_a','sin_a','cos_a','tan_a'):
    for e in m123['D'][nm]['top']:
        if e['cls']:
            top.append({'consumer':nm,'fn':e['f'],'n':e['n'],'cls':e['cls'],'slot':e['slot']})
vt_named=[(hex(v),n) for v,n in []]
ck('H1 sqrt_a owner 中有 >=8 个具名类槽', sum(1 for x in top if x['consumer']=='sqrt_a')>=8,
   str(sum(1 for x in top if x['consumer']=='sqrt_a')))

out={'ftol2':r1,'second_path':second,'bounds':cb,
     'top_named':top,'PASS':PASS,'FAIL':FAIL,'log':LOG}
json.dump(out,open('/home/t628/projects/ra2-campaign-forge/_r209/m125.json','w'),indent=1)
print('PASS=%d FAIL=%d'%(PASS,FAIL))
for l in LOG: print(l)
print('--- ftol 2nd path ---')
for k,v in r1.items(): print('%-10s %s insn=%d sz=%d call_ftol=%d inline=%d andhi=%d xor=%d'%(k,v['addr'],v['n_insn'],v['sz'],v['call_ftol'],v['inline_trunc'],v['and_imm'],v['xor_sign']))
print('--- bounds ---')
for k,v in cb.items(): print(k,v['n_insn'],v['sz'],v['covers'],v['first'],'|',v['last'])
print('--- top named ---')
for x in top[:20]: print(x)
