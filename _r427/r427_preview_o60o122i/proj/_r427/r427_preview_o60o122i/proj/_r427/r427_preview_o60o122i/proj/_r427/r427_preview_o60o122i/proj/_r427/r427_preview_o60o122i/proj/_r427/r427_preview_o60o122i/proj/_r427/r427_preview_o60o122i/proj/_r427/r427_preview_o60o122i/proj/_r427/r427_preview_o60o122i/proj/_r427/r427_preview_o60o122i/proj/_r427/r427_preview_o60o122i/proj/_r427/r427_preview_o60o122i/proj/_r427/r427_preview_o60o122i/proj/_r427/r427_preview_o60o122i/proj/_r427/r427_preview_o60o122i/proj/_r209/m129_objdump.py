# -*- coding: utf-8 -*-
"""R209-s14 m129：用 GNU objdump（独立工具链）交叉验证主会话解码口径
- 若 objdump 不可用则跳过并记 SKIP
- 校验：12 消费者直接 call 数、ftol 0x7c5f00 调用点数、16 消费者中调用 ftol 的函数数
"""
import subprocess,re,json,sys,os
ROOT='/home/t628/projects/ra2-campaign-forge'
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s %s'%(n,d))
OD='/tmp/od_s14.txt'
if not os.path.exists(OD):
    r=subprocess.run(['i686-w64-mingw32-objdump','-d',ROOT+'/ra2bench/gamemd.exe'],
                     capture_output=True)
    open(OD,'wb').write(r.stdout)
txt=open(OD,errors='ignore').read()
lines=txt.splitlines()
ck('A1 objdump 输出行数 > 1,300,000', len(lines)>1300000, 'n=%d'%len(lines))
# 解析 "  4cac40:\t...\tcall   4cacf1 <...>"
edges=[]; nins=0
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
    nins+=1
    if mn in ('call','jmp'):
        o2=ops[2:] if ops.startswith('0x') else ops
        mm=re.match(r'^([0-9a-f]+)',o2)
        if mm: edges.append((a,int(mm.group(1),16),mn))
ck('A2 objdump 指令数 > 1,300,000', nins>1300000, 'n=%d'%nins)
callers={}
for s,t,mn in edges: callers.setdefault(t,[]).append((s,mn))
TGT={0x4cac40:'sqrt_a',0x4cb060:'sqrt_b',0x4cacb0:'sin_a',0x4cb150:'sin_b',
     0x4cad00:'cos_a',0x4cb1a0:'cos_b',0x4cad50:'tan_a',0x4cb320:'tan_b',
     0x4cad80:'asin_a',0x4cb260:'asin_b',0x4cadb0:'acos_a',0x4cb290:'acos_b'}
MINE={'sqrt_a':550,'sqrt_b':0,'sin_a':146,'sin_b':3,'cos_a':158,'cos_b':3,
      'tan_a':245,'tan_b':0,'asin_a':4,'asin_b':0,'acos_a':5,'acos_b':0}
res={}
for t,nm in sorted(TGT.items()):
    es=callers.get(t,[])
    nc=sum(1 for s,mn in es if mn=='call'); nj=len(es)-nc
    res[nm]={'addr':hex(t),'call':nc,'jmp':nj,'total':len(es),'mine':MINE[nm],
             'delta':nc-MINE[nm]}
ck('B1 12 消费者 call 数与主会话解码完全一致',
   all(res[nm]['call']==MINE[nm] for nm in MINE), str({k:(v['call'],v['mine']) for k,v in res.items()}))
FTOL=0x7c5f00
fs=callers.get(FTOL,[])
ck('B2 objdump 亦得 ftol 调用点 2029', sum(1 for s,mn in fs if mn=='call')==2029,
   'n_call=%d n_jmp=%d'%(sum(1 for s,mn in fs if mn=='call'),sum(1 for s,mn in fs if mn=='jmp')))
# 16 消费者中调用 ftol 的函数数（用 objdump 的符号边界，用「最近 <=site 的入口」近似）
ENTS=sorted([0x4cac40,0x4cb060,0x4cacb0,0x4cb150,0x4cad00,0x4cb1a0,0x4cad50,0x4cb320,
             0x4cad80,0x4cb260,0x4cadb0,0x4cb290,0x4caf20,0x4cb0e0,0x4cb200,0x4cb2c0])
which={}
for s,mn in fs:
    cand=[e for e in ENTS if e<=s]
    if not cand: continue
    e=max(cand)
    if s-e<0x400: which[e]=which.get(e,0)+1
ck('B3 16 消费者中调用 ftol 的函数数 == 13', len(which)==13,
   str({hex(k):v for k,v in sorted(which.items())}))
out={'A':{'lines':len(lines),'insn':nins,'edges':len(edges)},'B':res,
     'ftol':{'call':sum(1 for s,mn in fs if mn=='call'),'jmp':sum(1 for s,mn in fs if mn=='jmp'),
             'consumers_with_ftol':len(which),'which':{hex(k):v for k,v in which.items()}},
     'PASS':PASS,'FAIL':FAIL,'log':LOG}
json.dump(out,open(ROOT+'/_r209/m129.json','w'),indent=1)
print('PASS=%d FAIL=%d'%(PASS,FAIL))
for l in LOG: print(l)
print(json.dumps(out['B'],ensure_ascii=False))
print(json.dumps(out['ftol'],ensure_ascii=False))
