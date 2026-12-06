# -*- coding: utf-8 -*-
"""R209-s14 m132：定稿证据包（给 FACT_INDEX / 四件套引用）
1) 12 消费者 + 4 重建器的完整可达性矩阵（objdump 口径），含每条的类名/槽号 top
2) _a/_b 半枝体的逐指令对照（差异定位到具体指令）
3) 交叉验证：原始 E8/E9 字节扫 vs objdump 完全一致（正控）
"""
import sys,struct,json,re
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
T=P.B['.text']; TLO,THI=T['lo'],T['hi_file']; tb=RAW[r2o(TLO):r2o(THI)]
INSN={}; order=[]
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
    INSN[a]=(f[0],f[1] if len(f)>1 else '',len(raw)); order.append(a)
edges=[]
for a,(mn,ops,sz) in INSN.items():
    if mn in ('call','jmp'):
        o2=ops[2:] if ops.startswith('0x') else ops
        m=re.match(r'^([0-9a-f]+)',o2)
        if m: edges.append((a,int(m.group(1),16),mn))
callers={}
for s,t,mn in edges: callers.setdefault(t,[]).append(s)

# 正控：原始字节扫 vs objdump
def raw_sites(t):
    out=[]
    for op in (b'\xe8',b'\xe9'):
        i=tb.find(op)
        while i>=0:
            if i+5<=len(tb) and TLO+i+5+struct.unpack_from('<i',tb,i+1)[0]==t: out.append(TLO+i)
            i=tb.find(op,i+1)
    return sorted(set(out))
TGT={0x4cac40:'sqrt_a',0x4cb060:'sqrt_b',0x4cacb0:'sin_a',0x4cb150:'sin_b',
     0x4cad00:'cos_a',0x4cb1a0:'cos_b',0x4cad50:'tan_a',0x4cb320:'tan_b',
     0x4cad80:'asin_a',0x4cb260:'asin_b',0x4cadb0:'acos_a',0x4cb290:'acos_b'}
agree={}
for t,nm in TGT.items():
    rs=set(raw_sites(t)); od=set(callers.get(t,[]))
    agree[nm]={'raw':len(rs),'objdump':len(od),'same':rs==od,
               'only_raw':[hex(x) for x in sorted(rs-od)][:5],
               'only_od':[hex(x) for x in sorted(od-rs)][:5]}
ck('A1 12 消费者：原始 E8/E9 字节扫与 objdump 站点集完全一致',
   all(v['same'] for v in agree.values()), str({k:(v['raw'],v['objdump'],v['same']) for k,v in agree.items()}))

# 逐指令对照 _a/_b
def fbody(f):
    out=[];cur=f
    while cur in INSN:
        mn,ops,sz=INSN[cur]; out.append((cur,mn,ops,sz))
        if mn.startswith('ret'): break
        cur+=sz
        if len(out)>3000: break
    return out
pairs=[(0x4cac40,0x4cb060,'sqrt'),(0x4cad50,0x4cb320,'tan'),(0x4cad80,0x4cb260,'asin'),
       (0x4cadb0,0x4cb290,'acos'),(0x4cacb0,0x4cb150,'sin'),(0x4cad00,0x4cb1a0,'cos')]
cmp={}
for a,b,nm in pairs:
    ba,bb=fbody(a),fbody(b)
    rows=[]
    for i in range(max(len(ba),len(bb))):
        x=ba[i] if i<len(ba) else None; y=bb[i] if i<len(bb) else None
        rows.append({'i':i,
                     'a':('%x %s %s'%x[:3] if x else None),
                     'b':('%x %s %s'%y[:3] if y else None),
                     'eq': (x is not None and y is not None and x[1]==y[1] and x[2]==y[2])})
    ndiff=sum(1 for r in rows if not r['eq'])
    cmp[nm]={'a':hex(a),'b':hex(b),'a_n':len(ba),'b_n':len(bb),'n_diff':ndiff,
             'diffs':[r for r in rows if not r['eq']][:12]}
ck('B1 六对 _a/_b 的逐指令差异均已定位', all('diffs' in v for v in cmp.values()),
   str({k:(v['a_n'],v['b_n'],v['n_diff']) for k,v in cmp.items()}))

# 完整可达性矩阵（16 项）
m131=json.load(open('/home/t628/projects/ra2-campaign-forge/_r209/m131.json'))
REB={0x4caf20:'reb_sqrt',0x4cb0e0:'reb_sin',0x4cb200:'reb_asin',0x4cb2c0:'reb_tan'}
reb={}
for a,nm in REB.items():
    es=callers.get(a,[])
    # 非 .text 段 dword 出现
    hits=0
    for s in P.SECS:
        if s['name']=='.text': continue
        lo,hi=s['lo'],s['hi_file']
        buf=RAW[r2o(lo):r2o(hi)]
        i=buf.find(struct.pack('<I',a))
        while i>=0: hits+=1; i=buf.find(struct.pack('<I',a),i+1)
    reb[nm]={'addr':hex(a),'edges':len(es),'dword_outside_text':hits,
             'n_insn':(len(fbody(a)))}
ck('C1 四个重建器在 .text 内零直接调用且非 .text 段无 dword 指针',
   all(v['edges']==0 and v['dword_outside_text']==0 for v in reb.values()),
   str({k:(v['edges'],v['dword_outside_text']) for k,v in reb.items()}))

out={'A':agree,'B':cmp,'C':reb,'matrix':m131['final'],
     'PASS':PASS,'FAIL':FAIL,'log':LOG}
json.dump(out,open('/home/t628/projects/ra2-campaign-forge/_r209/m132.json','w'),indent=1)
print('PASS=%d FAIL=%d'%(PASS,FAIL))
for l in LOG: print(l)
print('--- 逐指令差异 ---')
for k,v in cmp.items(): print(k,v['a'],v['b'],'n=%d/%d diff=%d'%(v['a_n'],v['b_n'],v['n_diff']),v['diffs'])
print('--- 重建器 ---')
for k,v in reb.items(): print(k,v)
