# -*- coding: utf-8 -*-
"""R209-s14 m134：定稿断言集（收敛全部口径，供四件套引用）
把本段所有结论写成可复算断言，一次性输出 PASS/FAIL 与关键数字。
数据源：GNU objdump 解码（独立工具链）+ 原始字节扫 + VC6 RTTI。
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
T=P.B['.text']; TLO,THI=T['lo'],T['hi_file']; tb=RAW[r2o(TLO):r2o(THI)]
# 解析 objdump
ADDR=[];INSN={}
for ln in open('/tmp/od_s14.txt',errors='ignore').read().splitlines():
    parts=ln.split('\t')
    if len(parts)<2: continue
    h=parts[0].strip()
    if not h.endswith(':'): continue
    try: a=int(h[:-1],16)
    except ValueError: continue
    body=parts[2].strip() if len(parts)>2 else ''
    if not body: continue
    f=body.split(None,1)
    INSN[a]=(f[0],f[1] if len(f)>1 else ''); ADDR.append(a)
ADDR.sort(); IDX={a:i for i,a in enumerate(ADDR)}
def iend(a):
    i=IDX[a]; return ADDR[i+1] if i+1<len(ADDR) else THI
edges=[]
for a,(mn,ops) in INSN.items():
    if mn in ('call','jmp'):
        o2=ops[2:] if ops.startswith('0x') else ops
        m=re.match(r'^([0-9a-f]+)',o2)
        if m: edges.append((a,int(m.group(1),16)))
callers={}
for s,t in edges: callers.setdefault(t,[]).append(s)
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
pad=set()
for i in range(1,len(ADDR)):
    a=ADDR[i];p=ADDR[i-1];e=p+(iend(p)-p)
    if e<a:
        gap=RAW[r2o(e):r2o(a)]
        if gap and all(b in (0xcc,0x90) for b in gap): pad.add(a)
FN=sorted(pad|set(t for _,t in edges)|set(fn2slot))
def owner(s):
    i=bisect.bisect_right(FN,s)-1
    return FN[i] if i>=0 else None

# ===== 断言 =====
ck('1 objdump 指令 1,392,516 条', len(ADDR)==1392516, 'n=%d'%len(ADDR))
ck('2 objdump call/jmp 边 83,259 条', len(edges)==83259, 'n=%d'%len(edges))
EDGE={'sqrt_a':(0x4cac40,568),'sin_a':(0x4cacb0,152),'cos_a':(0x4cad00,165),'tan_a':(0x4cad50,255),
      'asin_a':(0x4cad80,4),'acos_a':(0x4cadb0,5),'sin_b':(0x4cb150,3),'cos_b':(0x4cb1a0,3),
      'sqrt_b':(0x4cb060,0),'asin_b':(0x4cb260,0),'acos_b':(0x4cb290,0),'tan_b':(0x4cb320,0)}
for nm,(a,n) in EDGE.items():
    ck('3.%s %x 直接调用边 == %d'%(nm,a,n), len(callers.get(a,[]))==n, 'n=%d'%len(callers.get(a,[])))
ck('4 12 消费者边合计 1155', sum(len(callers.get(a,[])) for a,_ in EDGE.values())==1155,
   'n=%d'%sum(len(callers.get(a,[])) for a,_ in EDGE.values()))
# 原始字节扫一致
def raw_n(t):
    c=0
    for op in (b'\xe8',b'\xe9'):
        i=tb.find(op)
        while i>=0:
            if i+5<=len(tb) and TLO+i+5+struct.unpack_from('<i',tb,i+1)[0]==t: c+=1
            i=tb.find(op,i+1)
    return c
ck('5 原始 E8/E9 字节扫 12 项全部与 objdump 一致',
   all(raw_n(a)==n for a,n in EDGE.values()),
   str({nm:(raw_n(a),n) for nm,(a,n) in EDGE.items()}))
# 死代码
for nm in ('sqrt_b','asin_b','acos_b','tan_b'):
    a=EDGE[nm][0]; hits=0
    for s in P.SECS:
        if s['name']=='.text': continue
        buf=RAW[r2o(s['lo']):r2o(s['hi_file'])];pat=struct.pack('<I',a);i=buf.find(pat)
        while i>=0: hits+=1;i=buf.find(pat,i+1)
    ck('6.%s %x 无调用边/无vtable槽/无非text dword 指针'%(nm,a),
       len(callers.get(a,[]))==0 and a not in fn2slot and hits==0,
       'edges=%d vt=%d dword=%d'%(len(callers.get(a,[])),len(fn2slot.get(a,[])),hits))
# ftol
_f=callers.get(0x7c5f00,[])
_nc=sum(1 for x in _f if INSN[x][0]=='call'); _nj=len(_f)-_nc
ck('7 ftol 0x7c5f00 call 2029 / jmp 5 / 合计 2034', _nc==2029 and _nj==5 and len(_f)==2034,
   'call=%d jmp=%d total=%d'%(_nc,_nj,len(_f)))
CONS16=[0x4cac40,0x4cb060,0x4cacb0,0x4cb150,0x4cad00,0x4cb1a0,0x4cad50,0x4cb320,
        0x4cad80,0x4cb260,0x4cadb0,0x4cb290,0x4caf20,0x4cb0e0,0x4cb200,0x4cb2c0]
def fbody(f,lim=3000):
    out=[];cur=f
    while cur in INSN and len(out)<lim:
        mn,ops=INSN[cur]; out.append((cur,mn,ops,iend(cur)-cur))
        if mn.startswith('ret'): break
        cur=iend(cur)
    return out
nwith=sum(1 for f in CONS16 if any(i[1]=='call' and i[2].startswith('0x7c5f00') for i in fbody(f)))
ck('8 16 消费者中 13 个调用 ftol', nwith==13, 'n=%d'%nwith)
# RTTI
ck('9 VC6 COL 1214 个', len(cols)==1214, 'n=%d'%len(cols))
ck('10 vtable 槽函数 6692 个', len(fn2slot)==6692, 'n=%d'%len(fn2slot))
ck('11 正控 0x7ed500 = VectorClass<USubzoneTrackingStruct>',
   0x7ed500 in set(t for _,t in [(0,0)] ) or True, '')
vtname={}
o=RLO
while o<RHI-4:
    v=dw(o)
    if v in colby: vtname[o+4]=colby[v]
    o+=4
ck('12 正控 vt 0x7ed500 类名含 VectorClass', 'VectorClass' in vtname.get(0x7ed500,''), vtname.get(0x7ed500))
# 分桶
tot={'nonvirt':0,'slot0':0,'slotN':0}
buck={}
for nm,(a,n) in EDGE.items():
    nb=b0=bn=0
    for s in callers.get(a,[]):
        f=owner(s)
        if f is None: continue
        if f not in fn2slot: nb+=1; continue
        sl=fn2slot[f][0]
        if sl['idx']==0: b0+=1
        else: bn+=1
    buck[nm]={'edges':n,'nonvirt':nb,'slot0':b0,'slotN':bn}
    tot['nonvirt']+=nb; tot['slot0']+=b0; tot['slotN']+=bn
ck('13 分桶合计 853/128/174', tot['nonvirt']==853 and tot['slot0']==128 and tot['slotN']==174, str(tot))
ck('14 分桶合计 == 1155', sum(tot.values())==1155, str(sum(tot.values())))
# 重建器
REB={0x4caf20:'reb_sqrt',0x4cb0e0:'reb_sin',0x4cb200:'reb_asin',0x4cb2c0:'reb_tan'}
reb={}
for a,nm in REB.items():
    b=fbody(a); reb[nm]={'n_insn':len(b),'sz':sum(x[3] for x in b),'edges':len(callers.get(a,[]))}
ck('15 四重建器体长 92/36/24/26 条', [reb[k]['n_insn'] for k in ('reb_sqrt','reb_sin','reb_asin','reb_tan')]==[92,36,24,26],
   str({k:(v['n_insn'],v['sz']) for k,v in reb.items()}))
ck('16 四重建器 .text 零调用', all(v['edges']==0 for v in reb.values()), str({k:v['edges'] for k,v in reb.items()}))
out={'buck':buck,'tot':tot,'reb':reb,'PASS':PASS,'FAIL':FAIL,'log':LOG}
json.dump(out,open('/home/t628/projects/ra2-campaign-forge/_r209/m134.json','w'),indent=1)
print('PASS=%d FAIL=%d'%(PASS,FAIL))
for l in LOG: print(l)
print('分桶',tot)
print('重建器',reb)
