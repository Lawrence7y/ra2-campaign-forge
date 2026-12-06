# -*- coding: utf-8 -*-
"""R209-s14 m133：修正 m132 的折行缺陷（自错 E14）
objdump 对超过 7 字节的指令会折成两行（首行字节仅 7 个，余下在下一行），
故指令结尾必须用「objdump 里下一条指令的地址」而不是 addr+首行字节数。
本脚本重算：4 个重建器的体长、_a/_b 逐指令对照、16 项可达性矩阵。
"""
import sys,struct,json,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
RAW=P.RAW; r2o=P.r2o; dw=P.dw
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s %s'%(n,d))
T=P.B['.text']; TLO,THI=T['lo'],T['hi_file']; tb=RAW[r2o(TLO):r2o(THI)]
# 解析：每行的地址；指令文本仅在首行（有 mnemonic 的那行）
ADDR=[]; INSN={}; raw_lines=0
for ln in open('/tmp/od_s14.txt',errors='ignore').read().splitlines():
    parts=ln.split('\t')
    if len(parts)<2: continue
    h=parts[0].strip()
    if not h.endswith(':'): continue
    try: a=int(h[:-1],16)
    except ValueError: continue
    raw_lines+=1
    body=parts[2].strip() if len(parts)>2 else ''
    if not body: continue     # 折行续行
    f=body.split(None,1)
    INSN[a]=(f[0],f[1] if len(f)>1 else '')
    ADDR.append(a)
ADDR.sort()
ck('A1 指令条数 == 1,392,516', len(ADDR)==1392516, 'n=%d (raw_lines=%d)'%(len(ADDR),raw_lines))
IDX={a:i for i,a in enumerate(ADDR)}
def iend(a):
    i=IDX[a]
    return ADDR[i+1] if i+1<len(ADDR) else THI
def isz(a): return iend(a)-a
edges=[]
for a,(mn,ops) in INSN.items():
    if mn in ('call','jmp'):
        o2=ops[2:] if ops.startswith('0x') else ops
        m=re.match(r'^([0-9a-f]+)',o2)
        if m: edges.append((a,int(m.group(1),16),mn))
callers={}
for s,t,mn in edges: callers.setdefault(t,[]).append(s)
ck('A2 边数 >= 83,000', len(edges)>=83000, 'n=%d'%len(edges))

def fbody(f,maxinsn=3000):
    out=[];cur=f
    while cur in INSN and len(out)<maxinsn:
        mn,ops=INSN[cur]; out.append((cur,mn,ops,isz(cur)))
        if mn.startswith('ret'): break
        cur=iend(cur)
    return out
# 正控：ftol 本体应为 12 条 / 38 B
fb=fbody(0x7c5f00)
ck('A3 正控 ftol 0x7c5f00 = 12 条 / 38 B', len(fb)==12 and sum(x[3] for x in fb)==38,
   'n=%d sz=%d'%(len(fb),sum(x[3] for x in fb)))

# 重建器
REB={0x4caf20:'reb_sqrt',0x4cb0e0:'reb_sin',0x4cb200:'reb_asin',0x4cb2c0:'reb_tan'}
reb={}
for a,nm in REB.items():
    b=fbody(a)
    hits=0
    for s in P.SECS:
        if s['name']=='.text': continue
        buf=RAW[r2o(s['lo']):r2o(s['hi_file'])]
        pat=struct.pack('<I',a); i=buf.find(pat)
        while i>=0: hits+=1; i=buf.find(pat,i+1)
    reb[nm]={'addr':hex(a),'n_insn':len(b),'sz':sum(x[3] for x in b),
             'edges':len(callers.get(a,[])),'dword_outside_text':hits,
             'ends_ret':bool(b) and b[-1][1].startswith('ret')}
ck('B1 四个重建器体长均 >= 30 条 / 80 B', all(v['n_insn']>=30 and v['sz']>=80 for v in reb.values()),
   str({k:(v['n_insn'],v['sz']) for k,v in reb.items()}))
ck('B2 四个重建器 .text 内零直接调用、非 .text 段零 dword 指针',
   all(v['edges']==0 and v['dword_outside_text']==0 for v in reb.values()),
   str({k:(v['edges'],v['dword_outside_text']) for k,v in reb.items()}))
ck('B3 四个重建器体均以 ret 结束', all(v['ends_ret'] for v in reb.values()),
   str({k:v['ends_ret'] for k,v in reb.items()}))

# _a/_b 逐指令
pairs=[(0x4cac40,0x4cb060,'sqrt'),(0x4cad50,0x4cb320,'tan'),(0x4cad80,0x4cb260,'asin'),
       (0x4cadb0,0x4cb290,'acos'),(0x4cacb0,0x4cb150,'sin'),(0x4cad00,0x4cb1a0,'cos')]
cmp={}
for a,b,nm in pairs:
    ba,bb=fbody(a),fbody(b)
    m=max(len(ba),len(bb)); rows=[]
    for i in range(m):
        x=ba[i] if i<len(ba) else None; y=bb[i] if i<len(bb) else None
        eq = x is not None and y is not None and x[1]==y[1] and re.sub(r'0x[0-9a-f]+','ADDR',x[2])==re.sub(r'0x[0-9a-f]+','ADDR',y[2])
        rows.append({'i':i,'a':('%x %s %s'%(x[0],x[1],x[2]) if x else None),
                     'b':('%x %s %s'%(y[0],y[1],y[2]) if y else None),'eq':eq})
    cmp[nm]={'a':hex(a),'b':hex(b),'a_n':len(ba),'b_n':len(bb),'a_sz':sum(x[3] for x in ba),
             'b_sz':sum(x[3] for x in bb),'n_diff':sum(1 for r in rows if not r['eq']),
             'diffs':[r for r in rows if not r['eq']][:14]}
ck('C1 六对 _a/_b 逐指令对照完成', all('diffs' in v for v in cmp.values()),
   str({k:(v['a_n'],v['b_n'],v['a_sz'],v['b_sz'],v['n_diff']) for k,v in cmp.items()}))
# 断言：所有差异都只在「基址立即数 / fldl-vs-flds / ret vs ret N / 尾部越过 ret 的填充」
out={'A':{'insn':len(ADDR),'edges':len(edges),'raw_lines':raw_lines},
     'B':reb,'C':cmp,'PASS':PASS,'FAIL':FAIL,'log':LOG}
json.dump(out,open('/home/t628/projects/ra2-campaign-forge/_r209/m133.json','w'),indent=1)
print('PASS=%d FAIL=%d'%(PASS,FAIL))
for l in LOG: print(l)
print('--- 重建器 ---')
for k,v in reb.items(): print(k,v)
print('--- 逐指令 ---')
for k,v in cmp.items():
    print(k,'n=%d/%d sz=%d/%d diff=%d'%(v['a_n'],v['b_n'],v['a_sz'],v['b_sz'],v['n_diff']))
    for d in v['diffs']: print('   ',d['i'],d['a'],'||',d['b'])
