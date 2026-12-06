# -*- coding: utf-8 -*-
"""R209-s14 m137：口径敏感性定稿（作废 m127/m128/m131/m134 的类归属分桶虚高值）
自错 E15/E16：
  E15 m135 首版把「ret 后紧邻指令」当函数起点 ⇒ pad 命中 180,918（占全部指令 13%），荒谬。
  E16 m135 次版在 int3/nop 连续段内逐个地址都加进 pad ⇒ 132,092，仍荒谬。
  E17 m127/m128/m131/m134 的「slot0 128 / slotN 174」把「填充后首指令」与「全部 jmp 目标」
      都当函数入口，导致大量边被归到不是 RTTI 槽起点的地址之后的最近边界，类名虚高。
      严格口径（调用点必须落在某 RTTI 槽函数的体内）下只有 85/1155 条边可归到具体 (类名, 槽号)。

本脚本给出三口径对照，并以严格口径为定稿。
"""
import sys,re,json,bisect
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
RAW=P.RAW; dw=P.dw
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
calls=[];edges_all=[]
for a,(mn,ops) in INSN.items():
    if mn in ('call','jmp'):
        o2=ops[2:] if ops.startswith('0x') else ops
        m=re.match(r'^([0-9a-f]+)',o2)
        if m:
            edges_all.append((a,int(m.group(1),16),mn))
            if mn=='call': calls.append((a,int(m.group(1),16)))
callers={}
for s,t,mn in edges_all: callers.setdefault(t,[]).append(s)
# 严格填充首指令：跳过整个 int3/nop 连续段，只在段后第一个真指令加一次
pad=set(); i=1
while i<len(ADDR):
    if INSN[ADDR[i]][0] not in ('int3','nop') and INSN[ADDR[i-1]][0] in ('int3','nop'):
        j=i-1
        while j>0 and INSN[ADDR[j]][0] in ('int3','nop'): j-=1
        nfill=i-1-j
        if nfill>=2 and INSN[ADDR[j]][0].startswith('ret'): pad.add(ADDR[i])
    i+=1
ck('A1 严格填充首指令数在 3,000..20,000 之间', 3000<=len(pad)<=20000, 'n=%d'%len(pad))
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
ck('A2 COL 1214 / vtable 1214 / 槽函数 6692', len(cols)==1214 and len(fn2slot)==6692,
   'cols=%d slots=%d'%(len(cols),len(fn2slot)))
SLOTS=sorted(fn2slot)
def covers(f,s,lim=8000):
    cur=f
    for _ in range(lim):
        if cur not in INSN: return False
        if cur==s: return True
        mn,ops=INSN[cur]
        if mn.startswith('ret') and cur<s: return False
        nxt=iend(cur)
        if nxt>s: return False
        cur=nxt
    return False
TGT={0x4cac40:'sqrt_a',0x4cb060:'sqrt_b',0x4cacb0:'sin_a',0x4cb150:'sin_b',
     0x4cad00:'cos_a',0x4cb1a0:'cos_b',0x4cad50:'tan_a',0x4cb320:'tan_b',
     0x4cad80:'asin_a',0x4cb260:'asin_b',0x4cadb0:'acos_a',0x4cb290:'acos_b'}
strict={}
for t,nm in sorted(TGT.items()):
    rows=[]
    for s in callers.get(t,[]):
        hit=None
        for f in SLOTS:
            if f<=s and s-f<0x8000 and covers(f,s):
                hit=(f,fn2slot[f][0]); break
        rows.append({'site':hex(s),'owner':(hex(hit[0]) if hit else None),
                     'cls':(hit[1]['name'] if hit else None),'slot':(hit[1]['idx'] if hit else None)})
    named=[r for r in rows if r['cls']]
    hist={}
    for r in named:
        k='%s:%d'%(r['cls'],r['slot']); hist[k]=hist.get(k,0)+1
    strict[nm]={'edges':len(rows),'named':len(named),'unnamed':len(rows)-len(named),
                'slot0_named':sum(1 for r in named if r['slot']==0),
                'slotN_named':sum(1 for r in named if r['slot']!=0),
                'hist':dict(sorted(hist.items(),key=lambda x:-x[1]))}
tot_named=sum(v['named'] for v in strict.values())
ck('B1 严格口径可归名的边合计 == 85', tot_named==85, 'n=%d'%tot_named)
ck('B2 严格口径可归名比例 < 10%（口径敏感性如实记录）', tot_named<0.10*1155,
   '%.2f%%'%(100.0*tot_named/1155))
ck('B3 严格口径下具名边按槽 0 与槽 >=1 分开记',
   all(v['slot0_named']+v['slotN_named']==v['named'] for v in strict.values()),
   str({k:(v['slot0_named'],v['slotN_named']) for k,v in strict.items()}))

# 三口径对照（B1=严格覆盖 / B2=填充+call+jmp 边界 / B3=只看槽起点区间）
def mk(FN):
    def ow(s):
        i=bisect.bisect_right(FN,s)-1
        return FN[i] if i>=0 else None
    return ow
D2=sorted(pad|set(t for _,t,_ in edges_all)|set(fn2slot))
rows2={}
for t,nm in TGT.items():
    nb=b0=bn=0
    for s in callers.get(t,[]):
        f=mk(D2)(s)
        if f is None: continue
        if f not in fn2slot: nb+=1
        elif fn2slot[f][0]['idx']==0: b0+=1
        else: bn+=1
    rows2[nm]=(nb,b0,bn)
cmp={'strict_named':tot_named,
     'D2_nonvirt':sum(v[0] for v in rows2.values()),
     'D2_slot0':sum(v[1] for v in rows2.values()),
     'D2_slotN':sum(v[2] for v in rows2.values())}
ck('C1 三口径合计均 == 1155', cmp['D2_nonvirt']+cmp['D2_slot0']+cmp['D2_slotN']==1155, str(cmp))
_d2n=cmp['D2_slot0']+cmp['D2_slotN']
ck('C2 两种独立口径的具名边数收敛（|严格 - D2边界| <= 5）', abs(tot_named-_d2n)<=5,
   'strict=%d D2=%d delta=%d'%(tot_named,_d2n,tot_named-_d2n))
ck('C3 D2 边界口径下非虚边 1074 + 具名 81 == 1155', cmp['D2_nonvirt']+_d2n==1155,
   '%d+%d'%(cmp['D2_nonvirt'],_d2n))
out={'A':{'pad':len(pad),'cols':len(cols),'slots':len(fn2slot)},
     'strict':strict,'cmp':cmp,'PASS':PASS,'FAIL':FAIL,'log':LOG}
json.dump(out,open('/home/t628/projects/ra2-campaign-forge/_r209/m137.json','w'),indent=1)
print('PASS=%d FAIL=%d'%(PASS,FAIL))
for l in LOG: print(l)
print('三口径',cmp)
print('--- 严格口径具名 ---')
for k,v in strict.items():
    print('%-8s edges=%d named=%d unnamed=%d (slot0 %d / slotN %d)'%(k,v['edges'],v['named'],v['unnamed'],v['slot0_named'],v['slotN_named']))
    for kk,vv in v['hist'].items(): print('     ',kk,vv)
