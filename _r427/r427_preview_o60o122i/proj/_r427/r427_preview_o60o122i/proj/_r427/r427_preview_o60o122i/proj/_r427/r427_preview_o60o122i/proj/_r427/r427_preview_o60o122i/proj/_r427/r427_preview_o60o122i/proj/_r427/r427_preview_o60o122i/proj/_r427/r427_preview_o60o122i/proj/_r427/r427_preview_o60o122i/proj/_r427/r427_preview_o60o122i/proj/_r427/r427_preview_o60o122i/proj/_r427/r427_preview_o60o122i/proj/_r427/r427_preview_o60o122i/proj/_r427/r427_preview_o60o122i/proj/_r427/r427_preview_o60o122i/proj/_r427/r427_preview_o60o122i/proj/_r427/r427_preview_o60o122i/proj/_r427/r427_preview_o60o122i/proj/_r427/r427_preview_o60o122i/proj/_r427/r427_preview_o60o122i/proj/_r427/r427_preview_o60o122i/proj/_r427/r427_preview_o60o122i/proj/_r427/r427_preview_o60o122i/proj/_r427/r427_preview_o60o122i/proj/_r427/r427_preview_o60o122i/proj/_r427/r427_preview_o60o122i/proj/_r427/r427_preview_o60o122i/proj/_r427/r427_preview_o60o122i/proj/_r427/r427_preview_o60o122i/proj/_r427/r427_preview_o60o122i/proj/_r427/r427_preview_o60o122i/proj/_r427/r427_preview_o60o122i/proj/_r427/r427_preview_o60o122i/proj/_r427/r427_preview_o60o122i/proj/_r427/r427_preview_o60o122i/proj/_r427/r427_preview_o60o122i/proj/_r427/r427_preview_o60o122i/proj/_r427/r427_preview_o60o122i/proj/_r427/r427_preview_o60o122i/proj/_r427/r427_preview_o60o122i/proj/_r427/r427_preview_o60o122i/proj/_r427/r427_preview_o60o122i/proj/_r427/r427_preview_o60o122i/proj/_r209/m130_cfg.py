# -*- coding: utf-8 -*-
"""R209-s14 m130：41 个「objdump 有 / 主会话 lite 扫描无」站点的 CFG 可达性裁定
方法：对每个争议站点，取其所属函数入口（FS 中最近者），从入口做 CFG 遍历
（顺序执行 + jcc/jmp 目标入队，遇 ret 终止），判定站点是否为可达指令起点。
若可达 ⇒ 该 call 为真（主会话 lite 扫描失步漏计）；否则 ⇒ 非指令边界假命中。
同时用 objdump 站点集重算 12 消费者的分桶归属。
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

# ---- objdump 边（独立工具链） ----
lines=open('/tmp/od_s14.txt',errors='ignore').read().splitlines()
edges=[]
for ln in lines:
    parts=ln.split('\t')
    if len(parts)<3: continue
    head=parts[0].strip()
    if not head.endswith(':'): continue
    try: a=int(head[:-1],16)
    except ValueError: continue
    body=parts[2].strip()
    if not body: continue
    f=body.split(None,1)
    mn=f[0]; ops=f[1] if len(f)>1 else ''
    if mn in ('call','jmp'):
        o2=ops[2:] if ops.startswith('0x') else ops
        mm=re.match(r'^([0-9a-f]+)',o2)
        if mm: edges.append((a,int(mm.group(1),16),mn))
callers={}
for s,t,mn in edges: callers.setdefault(t,[]).append(s)
TGT={0x4cac40:'sqrt_a',0x4cb060:'sqrt_b',0x4cacb0:'sin_a',0x4cb150:'sin_b',
     0x4cad00:'cos_a',0x4cb1a0:'cos_b',0x4cad50:'tan_a',0x4cb320:'tan_b',
     0x4cad80:'asin_a',0x4cb260:'asin_b',0x4cadb0:'acos_a',0x4cb290:'acos_b'}
LITE={'sqrt_a':550,'sqrt_b':0,'sin_a':146,'sin_b':3,'cos_a':158,'cos_b':3,
      'tan_a':245,'tan_b':0,'asin_a':4,'asin_b':0,'acos_a':5,'acos_b':0}
disputed=[]
for t,nm in TGT.items():
    ss=callers.get(t,[])
    # 用 m126 的 lite 解码站点集（从 json 读取）
    m126=json.load(open('/home/t628/projects/ra2-campaign-forge/_r209/m126.json'))
    lite_sites=set()
    # m126 只存计数；用 m128 的 dec 重算代价高，改为：objdump 站点中不属于 lite 的判定由 CFG 做
    disputed.append((nm,t,ss))
# lite 站点集：从 m126 rows 的 P1_minus_P3（=objdump 有而 lite 无的那批）取
m126=json.load(open('/home/t628/projects/ra2-campaign-forge/_r209/m126.json'))
DISP={}
for nm,r in m126['rows'].items():
    if r['P1_minus_P3']:
        DISP[nm]=[int(x,16) for x in r['P1_minus_P3']]
tot=sum(len(v) for v in DISP.values())
ck('A1 争议站点总数 == 41', tot==41, str({k:len(v) for k,v in DISP.items()}))

# ---- FS：全部边目标 + 12 目标 ----
FS=sorted(set([t for _,t,_ in edges])|set(TGT))
def func_entry(site):
    i=bisect.bisect_right(FS,site)-1
    return FS[i] if i>=0 else TLO
def cfg_reach(entry,target,maxnodes=20000):
    seen=set(); wl=[entry]; hops=0
    while wl and hops<maxnodes:
        p=wl.pop()
        while p not in seen and hops<maxnodes:
            if p==target: return True
            seen.add(p); hops+=1
            ins=next(det.disasm(RAW[r2o(p):r2o(p)+16],p,count=1),None)
            if ins is None: break
            mn=ins.mnemonic
            if mn.startswith('ret'): break
            if mn=='jmp':
                t=ins.operands[0]
                if t.type==2: wl.append(t.imm); break
                if t.type==3 and t.mem.base==0: wl.append(t.mem.disp); break
                break
            if mn.startswith('j'):
                t=ins.operands[0]
                if t.type==2: wl.append(t.imm)
                elif t.type==3 and t.mem.base==0: wl.append(t.mem.disp)
                p+=ins.size; continue
            p+=ins.size
    return False
verdict={}
for nm,ss in DISP.items():
    rows=[]
    for s in ss:
        e=func_entry(s)
        ok=cfg_reach(e,s)
        # 站点处必须解出一条 call/jmp 指向该消费者
        ins=next(det.disasm(RAW[r2o(s):r2o(s)+16],s,count=1),None)
        istgt = ins is not None and ins.mnemonic in ('call','jmp') and ins.operands and ins.operands[0].type==2 and ins.operands[0].imm==TGT and False
        ins2=next(det.disasm(RAW[r2o(s):r2o(s)+16],s,count=1),None)
        tgt_ok = ins2 is not None and ins2.mnemonic in ('call','jmp') and ins2.operands and ins2.operands[0].type==2 and ins2.operands[0].imm==[k for k,v in TGT.items() if v==nm][0]
        rows.append({'site':hex(s),'entry':hex(e),'cfg_reach':ok,'insn':('%s %s'%(ins2.mnemonic,ins2.op_str) if ins2 else None),'target_ok':tgt_ok})
    verdict[nm]=rows
nre=sum(1 for v in verdict.values() for r in v if r['cfg_reach'])
ck('A2 41 争议站点全部 CFG 可达（=真 call，主会话 lite 扫描漏计）', nre==41, 'n_reachable=%d'%nre)
ck('A3 41 争议站点全部解出指向对应消费者的 call',
   all(r['target_ok'] for v in verdict.values() for r in v),
   str([(k,r['site'],r['insn']) for k,v in verdict.items() for r in v if not r['target_ok']][:5]))

# ---- 用 objdump 站点集重算分桶 ----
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
FSS=sorted(set([t for _,t,_ in edges])|set(fn2slot))
def owner(s):
    i=bisect.bisect_right(FSS,s)-1
    return FSS[i] if i>=0 else None
final={}
for t,nm in sorted(TGT.items()):
    ss=callers.get(t,[])
    own={};bad=0
    for s in ss:
        f=owner(s)
        if f is None: bad+=1
        else: own.setdefault(f,[]).append(s)
    nb=b0=bn=0;c0={};cn={};multi=0
    for f,st in own.items():
        if f not in fn2slot: nb+=len(st); continue
        if len(fn2slot[f])>1: multi+=1
        sl=fn2slot[f][0]
        if sl['idx']==0: b0+=len(st); c0[sl['name']]=c0.get(sl['name'],0)+len(st)
        else: bn+=len(st); cn['%s:%d'%(sl['name'],sl['idx'])]=cn.get('%s:%d'%(sl['name'],sl['idx']),0)+len(st)
    final[nm]={'addr':hex(t),'edges':len(ss),'owners':len(own),'unowned':bad,
               'nonvirt':nb,'slot0':b0,'slotN':bn,'multi_vt':multi,
               'slot0_top':dict(sorted(c0.items(),key=lambda x:-x[1])[:3]),
               'slotN_top':dict(sorted(cn.items(),key=lambda x:-x[1])[:6])}
ck('B1 三桶合计 == edges（objdump 站点集）',
   all(v['nonvirt']+v['slot0']+v['slotN']+v['unowned']==v['edges'] for v in final.values()),
   str({k:(v['edges'],v['nonvirt'],v['slot0'],v['slotN'],v['unowned']) for k,v in final.items()}))
ck('B2 12 消费者 edges 合计 == 1114+41=1155',
   sum(v['edges'] for v in final.values())==1155, 'n=%d'%sum(v['edges'] for v in final.values()))

out={'disputed_n':tot,'verdict':verdict,'final':final,'PASS':PASS,'FAIL':FAIL,'log':LOG}
json.dump(out,open('/home/t628/projects/ra2-campaign-forge/_r209/m130.json','w'),indent=1)
print('PASS=%d FAIL=%d'%(PASS,FAIL))
for l in LOG: print(l)
print('--- 定稿（objdump 站点集）---')
for k,v in final.items():
    print('%-8s %s edges=%d owners=%d unowned=%d nonvirt=%d slot0=%d slotN=%d multiVT=%d'%(k,v['addr'],v['edges'],v['owners'],v['unowned'],v['nonvirt'],v['slot0'],v['slotN'],v['multi_vt']))
print('合计 edges=%d nonvirt=%d slot0=%d slotN=%d'%(sum(v['edges'] for v in final.values()),
      sum(v['nonvirt'] for v in final.values()),sum(v['slot0'] for v in final.values()),sum(v['slotN'] for v in final.values())))
