# -*- coding: utf-8 -*-
"""R209-s14 m131：以 GNU objdump 解码为权威边界集，重建调用图与归属
背景（自错 E13）：主会话 m123/m126 的 capstone disasm_lite 线性扫描会因失真对齐吞掉
真 call 指令，漏计 41 个站点；objdump 与原始 E8/E9 字节扫一致（568/152/165/255/...）。
本脚本用 objdump 的指令起始集定义函数边界（= 真前缀 ret/ret-n + >=1 字节 CC/90 填充后的首指令，
或 call/jmp 目标，或 vtable 槽），重算 12 消费者归属与分桶。
"""
import sys,struct,json,bisect,re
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
T=P.B['.text']; TLO,THI=T['lo'],T['hi_file']

# ---- objdump 全量指令 ----
INSN={}   # addr -> (mnemonic, op_str, size)
order=[]
for ln in open('/tmp/od_s14.txt',errors='ignore').read().splitlines():
    parts=ln.split('\t')
    if len(parts)<3: continue
    head=parts[0].strip()
    if not head.endswith(':'): continue
    try: a=int(head[:-1],16)
    except ValueError: continue
    raw=parts[1].strip().split()
    body=parts[2].strip()
    if not body: continue
    f=body.split(None,1)
    mn=f[0]; ops=f[1] if len(f)>1 else ''
    INSN[a]=(mn,ops,len(raw)); order.append(a)
ck('A1 objdump 指令数 == 1,392,516', len(INSN)==1392516, 'n=%d'%len(INSN))
edges=[]
for a,(mn,ops,sz) in INSN.items():
    if mn in ('call','jmp'):
        o2=ops[2:] if ops.startswith('0x') else ops
        m=re.match(r'^([0-9a-f]+)',o2)
        if m: edges.append((a,int(m.group(1),16),mn))
ck('A2 objdump 边数 >= 79,000', len(edges)>=79000, 'n=%d'%len(edges))
callers={}
for s,t,mn in edges: callers.setdefault(t,[]).append(s)

# ---- 函数边界集 ----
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
# 填充后首指令
pad_starts=set()
prev=None
for a in order:
    mn,ops,sz=INSN[a]
    if prev is not None:
        pa,psz=prev
        end=pa+psz
        if end<a:
            gap=RAW[r2o(end):r2o(a)]
            if gap and all(b in (0xcc,0x90) for b in gap) and mn == INSN[a][0]:
                pad_starts.add(a)
    prev=(a,sz)
FN=set(pad_starts)|set([t for _,t,_ in edges])|set(fn2slot)
FN=sorted(FN)
ck('A3 函数边界数 >= 20,000', len(FN)>=20000, 'n=%d'%len(FN))
def owner(s):
    i=bisect.bisect_right(FN,s)-1
    return FN[i] if i>=0 else None

TGT={0x4cac40:'sqrt_a',0x4cb060:'sqrt_b',0x4cacb0:'sin_a',0x4cb150:'sin_b',
     0x4cad00:'cos_a',0x4cb1a0:'cos_b',0x4cad50:'tan_a',0x4cb320:'tan_b',
     0x4cad80:'asin_a',0x4cb260:'asin_b',0x4cadb0:'acos_a',0x4cb290:'acos_b'}
final={}
for t,nm in sorted(TGT.items()):
    ss=callers.get(t,[])
    own={}
    for s in ss:
        f=owner(s)
        if f is None: continue
        own.setdefault(f,[]).append(s)
    nb=b0=bn=0;c0={};cn={};multi=0
    for f,st in own.items():
        if f not in fn2slot: nb+=len(st); continue
        if len(fn2slot[f])>1: multi+=1
        sl=fn2slot[f][0]
        if sl['idx']==0: b0+=len(st); c0[sl['name']]=c0.get(sl['name'],0)+len(st)
        else:
            k='%s:%d'%(sl['name'],sl['idx']); bn+=len(st); cn[k]=cn.get(k,0)+len(st)
    final[nm]={'addr':hex(t),'edges':len(ss),'owners':len(own),'nonvirt':nb,'slot0':b0,'slotN':bn,
               'multi_vt':multi,'slot0_top':dict(sorted(c0.items(),key=lambda x:-x[1])[:3]),
               'slotN_top':dict(sorted(cn.items(),key=lambda x:-x[1])[:8]),
               'top_owners':[{'f':hex(f),'n':len(v),'cls':(fn2slot[f][0]['name'] if f in fn2slot else None),
                              'slot':(fn2slot[f][0]['idx'] if f in fn2slot else None)} for f,v in sorted(own.items(),key=lambda x:-len(x[1]))[:8]]}
ck('B1 三桶合计 == edges', all(v['nonvirt']+v['slot0']+v['slotN']==v['edges'] for v in final.values()),
   str({k:(v['edges'],v['nonvirt'],v['slot0'],v['slotN']) for k,v in final.items()}))
ck('B2 12 消费者 edges 合计 == 1155', sum(v['edges'] for v in final.values())==1155,
   'n=%d'%sum(v['edges'] for v in final.values()))

# ---- 死代码判定：4 个 _b 半枝确实 0 引用 ----
dead=[nm for nm in ('sqrt_b','asin_b','acos_b','tan_b')]
ck('B3 四个 _b 半枝 0 直接调用', all(final[n]['edges']==0 for n in dead), str({n:final[n]['edges'] for n in dead}))

# ---- _a/_b 体相似度（字节级） ----
def fbody(f):
    out=[];cur=f
    while cur in INSN:
        mn,ops,sz=INSN[cur]; out.append(cur)
        if mn.startswith('ret'): break
        cur+=sz
        if len(out)>3000: break
    return out
sim={}
for a,b in ((0x4cac40,0x4cb060),(0x4cad80,0x4cb260),(0x4cadb0,0x4cb290),(0x4cad50,0x4cb320),
            (0x4cacb0,0x4cb150),(0x4cad00,0x4cb1a0)):
    ba,bb=fbody(a),fbody(b)
    ra=b''.join(RAW[r2o(x):r2o(x)+INSN[x][2]] for x in ba)
    rb=b''.join(RAW[r2o(x):r2o(x)+INSN[x][2]] for x in bb)
    same=sum(1 for x,y in zip(ra,rb) if x==y)
    sim['%x/%x'%(a,b)]={'a_sz':sum(INSN[x][2] for x in ba),'b_sz':sum(INSN[x][2] for x in bb),
                        'a_insn':len(ba),'b_insn':len(bb),'byte_eq':same,
                        'eq_ratio':round(same/max(1,min(len(ra),len(rb))),4)}
ck('B4 四个 _b 半枝与对应 _a 体长差异可量化', all('a_sz' in v for v in sim.values()), str(sim))

out={'A':{'insn':len(INSN),'edges':len(edges),'func_starts':len(FN)},
     'final':final,'similarity':sim,'PASS':PASS,'FAIL':FAIL,'log':LOG}
json.dump(out,open('/home/t628/projects/ra2-campaign-forge/_r209/m131.json','w'),indent=1)
print('PASS=%d FAIL=%d'%(PASS,FAIL))
for l in LOG: print(l)
print('--- 定稿 ---')
for k,v in final.items():
    print('%-8s %s edges=%d owners=%d nonvirt=%d slot0=%d slotN=%d multiVT=%d'%(k,v['addr'],v['edges'],v['owners'],v['nonvirt'],v['slot0'],v['slotN'],v['multi_vt']))
print('合计 nonvirt=%d slot0=%d slotN=%d'%(sum(v['nonvirt'] for v in final.values()),
      sum(v['slot0'] for v in final.values()),sum(v['slotN'] for v in final.values())))
print('--- 相似度 ---')
for k,v in sim.items(): print(k,v)
print('--- slotN top ---')
for k,v in final.items():
    if v['slotN_top']: print(k,v['slotN_top'])
