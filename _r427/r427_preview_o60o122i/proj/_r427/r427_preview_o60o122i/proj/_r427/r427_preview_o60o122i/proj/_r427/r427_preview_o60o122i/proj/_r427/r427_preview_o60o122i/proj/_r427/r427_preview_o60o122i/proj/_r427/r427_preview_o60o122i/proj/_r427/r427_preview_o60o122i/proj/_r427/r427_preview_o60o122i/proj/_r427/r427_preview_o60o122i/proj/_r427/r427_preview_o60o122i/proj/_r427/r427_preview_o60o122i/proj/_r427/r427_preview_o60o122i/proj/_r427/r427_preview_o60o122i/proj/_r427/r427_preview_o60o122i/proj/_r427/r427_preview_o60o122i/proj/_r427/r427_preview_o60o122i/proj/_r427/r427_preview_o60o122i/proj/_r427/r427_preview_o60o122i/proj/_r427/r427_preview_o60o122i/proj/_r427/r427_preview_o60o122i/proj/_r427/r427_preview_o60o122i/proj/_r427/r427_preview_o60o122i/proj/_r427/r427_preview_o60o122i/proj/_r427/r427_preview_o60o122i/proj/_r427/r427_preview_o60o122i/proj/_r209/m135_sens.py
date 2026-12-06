# -*- coding: utf-8 -*-
"""R209-s14 m135：函数边界定义敏感性分析（自错 E15）
m131/m134 的函数起点集 FN = 填充后首指令 ∪ 全部 call+jmp 目标 ∪ vtable 槽。
问题：jmp（尤其 tail-jump 到共享尾声）的目标会落在函数体中部，制造假函数边界，
      使「owner」被切碎、class 归属统计偏高。
本脚本对比三种定义下 12 消费者的分桶与 owner 数：
  D1 = 填充后首指令 ∪ call 目标 ∪ vtable 槽        （排除纯 jmp 目标）
  D2 = 填充后首指令 ∪ call+jmp 目标 ∪ vtable 槽     （= m131/m134 用的）
  D3 = 只用 vtable 槽 ∪ 填充后首指令                （最保守，无 call 目标）
并给出 D1 下每个边界的「前置字节」证据：前一条指令必须以 ret/ret n 结束，
或前方 >=1 字节全 CC/90 填充，否则视为可疑边界。
"""
import sys,struct,json,re,bisect
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
RAW=P.RAW; r2o=P.r2o; dw=P.dw
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s %s'%(n,d))
T=P.B['.text']; TLO,THI=T['lo'],T['hi_file']
ADDR=[];INSN={}
for ln in open('/tmp/od_s14.txt',errors='ignore').read().splitlines():
    parts=ln.split('\t')
    if len(parts)<2: continue
    h=parts[0].strip()
    if not h.endswith(':'): continue
    try:a=int(h[:-1],16)
    except ValueError: continue
    body=parts[2].strip() if len(parts)>2 else ''
    if not body: continue
    f=body.split(None,1); INSN[a]=(f[0],f[1] if len(f)>1 else ''); ADDR.append(a)
ADDR.sort(); IDX={a:i for i,a in enumerate(ADDR)}
def iend(a):
    i=IDX[a]; return ADDR[i+1] if i+1<len(ADDR) else THI
def isz(a): return iend(a)-a
calls=[];jumps=[]
for a,(mn,ops) in INSN.items():
    if mn in ('call','jmp'):
        o2=ops[2:] if ops.startswith('0x') else ops
        m=re.match(r'^([0-9a-f]+)',o2)
        if m: (calls if mn=='call' else jumps).append((a,int(m.group(1),16)))
callers={}
for s,t in calls+jumps: callers.setdefault(t,[]).append(s)
RD=P.B['.rdata']; RLO,RHI=RD['lo'],RD['hi_file']
cols=[];o=RLO
while o<RHI-24:
    td=dw(o+12);cd=dw(o+16)
    if td and cd and P.where(td) in ('.data','.rdata') and P.where(cd)=='.rdata':
        n2=P.cstr(td+8,240)
        if n2 and n2[:3] in (b'.?A',b'.?V',b'.?U'): cols.append({'col':o,'name':n2.decode('latin1')})
    o+=4
colby={c['col']:c['name'] for c in cols}
fn2slot={}
o=RLO
while o<RHI-4:
    v=dw(o)
    if v in colby:
        vt=o+4;nm3=colby[v];p=vt;idx=0
        while p<RHI-4:
            f=dw(p)
            if f is None: break
            if TLO<=f<THI: fn2slot.setdefault(f,[]).append({'vt':hex(vt),'idx':idx,'name':nm3});p+=4;idx+=1
            elif f==0: p+=4;idx+=1
            else: break
    o+=4
# 填充后首指令（严格：前一条指令以 ret 结尾，或其间的字节全为 CC/90）
# 修正 2（自错 E15/E16）：ret 后可跟任意指令（早返回），不能当前缀证据。
# 严格填充首指令 = 前面紧邻 >=2 条 int3/nop，且这批填充之前是一条 ret（MSVC 函数对齐填充）。
pad=set()
i=1
while i<len(ADDR):
    if INSN[ADDR[i]][0] not in ('int3','nop') and INSN[ADDR[i-1]][0] in ('int3','nop'):
        j=i-1
        while j>0 and INSN[ADDR[j]][0] in ('int3','nop'): j-=1
        nfill=i-1-j
        if nfill>=2 and j>=0 and INSN[ADDR[j]][0].startswith('ret'): pad.add(ADDR[i])
    i+=1
ck('A1 填充后首指令数 >= 8,000', len(pad)>=8000, 'n=%d'%len(pad))
D1=sorted(pad|set(t for _,t in calls)|set(fn2slot))
D2=sorted(pad|set(t for _,t in calls)|set(t for _,t in jumps)|set(fn2slot))
D3=sorted(pad|set(fn2slot))
ck('A2 D1 < D2（排除 jmp 目标后边界变少）', len(D1)<len(D2), 'D1=%d D2=%d D3=%d'%(len(D1),len(D2),len(D3)))
def mk(FN):
    def owner(s):
        i=bisect.bisect_right(FN,s)-1
        return FN[i] if i>=0 else None
    return owner
TGT={0x4cac40:'sqrt_a',0x4cb060:'sqrt_b',0x4cacb0:'sin_a',0x4cb150:'sin_b',
     0x4cad00:'cos_a',0x4cb1a0:'cos_b',0x4cad50:'tan_a',0x4cb320:'tan_b',
     0x4cad80:'asin_a',0x4cb260:'asin_b',0x4cadb0:'acos_a',0x4cb290:'acos_b'}
res={}
for tag,FN in (('D1',D1),('D2',D2),('D3',D3)):
    ow=mk(FN); rows={}
    for t,nm in TGT.items():
        nb=b0=bn=0; own=set()
        for s in callers.get(t,[]):
            f=ow(s)
            if f is None: continue
            own.add(f)
            if f not in fn2slot: nb+=1; continue
            sl=fn2slot[f][0]
            if sl['idx']==0: b0+=1
            else: bn+=1
        rows[nm]={'edges':len(callers.get(t,[])),'owners':len(own),'nonvirt':nb,'slot0':b0,'slotN':bn}
    res[tag]=rows
tot={tag:{k:sum(r[k] for r in v.values()) for k in ('edges','owners','nonvirt','slot0','slotN')} for tag,v in res.items()}
ck('B1 三定义下 edges 恒为 1155', all(tot[t]['edges']==1155 for t in tot), str({t:tot[t]['edges'] for t in tot}))
ck('B2 三定义下三桶合计均 == edges',
   all(tot[t]['nonvirt']+tot[t]['slot0']+tot[t]['slotN']==tot[t]['edges'] for t in tot),
   str({t:(tot[t]['nonvirt'],tot[t]['slot0'],tot[t]['slotN']) for t in tot}))
ck('B3 D1 的 owner 数 <= D2 的 owner 数（D2 边界更碎）',
   all(res['D1'][n]['owners']<=res['D2'][n]['owners'] for n in TGT.values()),
   str({n:(res['D1'][n]['owners'],res['D2'][n]['owners']) for n in ('sqrt_a','tan_a','sin_a','cos_a')}))
# D1 边界质量：统计 D1 中「前置不是 ret 也不是填充」的边界数（可疑）
susp=set()
for a in D1:
    i=IDX.get(a)
    if i is None: susp.add(a); continue
    if i==0: continue
    p=ADDR[i-1]
    if iend(p)==a: susp.add(a)       # 与前一条指令紧邻 => 无 ret/无填充
ck('C1 D1 中可疑边界（紧邻上一指令、无 ret/无填充）占比 < 30%',
   len(susp)<0.3*len(D1), 'susp=%d / %d = %.2f%%'%(len(susp),len(D1),100.0*len(susp)/len(D1)))
out={'fn_sizes':{'D1':len(D1),'D2':len(D2),'D3':len(D3),'pad':len(pad)},
     'suspicious':len(susp),'res':res,'tot':tot,'PASS':PASS,'FAIL':FAIL,'log':LOG}
json.dump(out,open('/home/t628/projects/ra2-campaign-forge/_r209/m135.json','w'),indent=1)
print('PASS=%d FAIL=%d'%(PASS,FAIL))
for l in LOG: print(l)
print('边界集大小',out['fn_sizes'],'可疑',len(susp))
for t in ('D1','D2','D3'):
    print(t,'合计',tot[t])
    for n in ('sqrt_a','sin_a','cos_a','tan_a','asin_a','acos_a','sin_b','cos_b'):
        r=res[t][n]; print('   %-7s edges=%d owners=%d nonvirt=%d slot0=%d slotN=%d'%(n,r['edges'],r['owners'],r['nonvirt'],r['slot0'],r['slotN']))
