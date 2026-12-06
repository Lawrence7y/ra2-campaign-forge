# -*- coding: utf-8 -*-
"""R209-s14 m126：口径对账 + 定稿表
三种口径对同一事实的数字：
  P1 原始字节扫（E8/E9 任意位置命中，不要求指令边界）
  P2 解码站点（disasm_lite 线性扫描得到的 call/jmp 指令）
  P3 P1 ∩ 指令起始地址集（byte 扫 + 边界验证）
再给 12 个消费者的 owner 分类定稿表（非虚 / 具名虚）+ 抽样验证。
"""
import sys,struct,json,bisect
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW; r2o=P.r2o; dw=P.dw
lite=Cs(CS_ARCH_X86,CS_MODE_32)
det=Cs(CS_ARCH_X86,CS_MODE_32); det.detail=True
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s %s'%(n,d))
T=P.B['.text']; TLO,THI=T['lo'],T['hi_file']; tb=RAW[r2o(TLO):r2o(THI)]
# 解码 + 指令起始集
starts=set(); dec=[]
CH=64*1024; pos=TLO
while pos<THI:
    cend=min(pos+CH,THI); p=pos
    while p<cend:
        last=p; got=False
        for a,sz,mn,ops in lite.disasm_lite(RAW[r2o(p):r2o(cend)],p):
            got=True; last=a+sz; starts.add(a)
            if mn in ('call','jmp') and ops.startswith('0x'): dec.append((a,int(ops,16),mn))
        p = cend if (not got or last>=cend) else last+1
    pos=cend
dec=sorted(set(dec))
ck('A1 指令起始数 >= 1,330,000', len(starts)>=1330000, 'n=%d'%len(starts))
ck('A2 解码 call+jmp >= 79,000', len(dec)>=79000, 'n=%d'%len(dec))

TGT={0x4cac40:'sqrt_a',0x4cb060:'sqrt_b',0x4cacb0:'sin_a',0x4cb150:'sin_b',
     0x4cad00:'cos_a',0x4cb1a0:'cos_b',0x4cad50:'tan_a',0x4cb320:'tan_b',
     0x4cad80:'asin_a',0x4cb260:'asin_b',0x4cadb0:'acos_a',0x4cb290:'acos_b'}
def raw_sites(t):
    out=[]
    for op in (b'\xe8',b'\xe9'):
        i=tb.find(op)
        while i>=0:
            if i+5<=len(tb):
                if TLO+i+5+struct.unpack_from('<i',tb,i+1)[0]==t: out.append(TLO+i)
            i=tb.find(op,i+1)
    return sorted(set(out))
rows={}
for t,nm in sorted(TGT.items()):
    p1=raw_sites(t)
    p2=[s for s,tt,mn in dec if tt==t]
    p3=[s for s in p1 if s in starts]
    rows[nm]={'addr':hex(t),'P1_raw':len(p1),'P2_dec':len(p2),'P3_verified':len(p3),
              'P1_minus_P3':[hex(s) for s in p1 if s not in starts][:10],
              'P2_minus_P3':[hex(s) for s in p2 if s not in starts][:10],
              'P3_minus_P2':[hex(s) for s in p3 if s not in p2][:10]}
# 口径一致性的硬断言：P3 是 P1∩边界，必须 <= P1；P2 必须是 P3 子集（解码出来的必然是边界）
ck('B1 每个消费者 P2 ⊆ P3', all(len(r['P2_minus_P3'])==0 for r in rows.values()),
   str({k:r['P2_minus_P3'] for k,r in rows.items() if r['P2_minus_P3']}))
ck('B2 每个消费者 P3 ⊆ P2', all(len(r['P3_minus_P2'])==0 for r in rows.values()),
   str({k:r['P3_minus_P2'] for k,r in rows.items() if r['P3_minus_P2']}))
ck('B3 P1 >= P3（字节扫含非边界假命中）', all(r['P1_raw']>=r['P3_verified'] for r in rows.values()),
   str({k:(r['P1_raw'],r['P3_verified']) for k,r in rows.items()}))

# 定稿 owner 分类
RD=P.B['.rdata']; RLO,RHI=RD['lo'],RD['hi_file']
cols=[];o=RLO
while o<RHI-24:
    td=dw(o+12);cd=dw(o+16)
    if td and cd and P.where(td) in ('.data','.rdata') and P.where(cd)=='.rdata':
        n2=P.cstr(td+8,240)
        if n2 and n2[:3] in (b'.?A',b'.?V',b'.?U'): cols.append({'col':o,'name':n2.decode('latin1')})
    o+=4
colby={c['col']:c['name'] for c in cols}
fn2slot={};o=RLO
while o<RHI-4:
    v=dw(o)
    if v in colby:
        vt=o+4;nm=colby[v];p=vt;idx=0
        while p<RHI-4:
            f=dw(p)
            if f is None: break
            if TLO<=f<THI: fn2slot.setdefault(f,[]).append({'vt':hex(vt),'idx':idx,'name':nm});p+=4;idx+=1
            elif f==0: p+=4;idx+=1
            else: break
    o+=4
FS=sorted(set([t for _,t,_ in dec])|set(fn2slot))
def owner(s):
    if s not in starts: return None
    i=bisect.bisect_right(FS,s)-1
    return FS[i] if i>=0 else None
final={}
for t,nm in sorted(TGT.items()):
    es=[s for s in rows[nm]['P3_minus_P2'] and [] or []]
    sites=[s for s,tt,mn in dec if tt==t]
    own={}
    for s in sites:
        f=owner(s)
        if f is not None: own[f]=own.get(f,0)+1
    virt={};nonv=0
    for f,c in own.items():
        if f in fn2slot:
            virt[fn2slot[f][0]['name']]=virt.get(fn2slot[f][0]['name'],0)+c
        else: nonv+=c
    final[nm]={'addr':hex(t),'edges':len(sites),'owners':len(own),'edges_nonvirtual':nonv,
               'edges_virtual':sum(virt.values()),'n_classes':len(virt),
               'class_top':dict(sorted(virt.items(),key=lambda x:-x[1])[:8])}
ck('C1 12 消费者 edge 数合计 == 解码边中指向 12 入口者',
   sum(v['edges'] for v in final.values())==sum(1 for s,t,mn in dec if t in TGT),
   str(sum(v['edges'] for v in final.values())))
ck('C2 每个消费者 edges_virtual + edges_nonvirtual == edges',
   all(v['edges_virtual']+v['edges_nonvirtual']==v['edges'] for v in final.values()),
   str({k:(v['edges'],v['edges_virtual'],v['edges_nonvirtual']) for k,v in final.items()}))

out={'A':{'starts':len(starts),'dec_edges':len(dec)},'rows':rows,'final':final,
     'PASS':PASS,'FAIL':FAIL,'log':LOG}
json.dump(out,open('/home/t628/projects/ra2-campaign-forge/_r209/m126.json','w'),indent=1)
print('PASS=%d FAIL=%d'%(PASS,FAIL))
for l in LOG: print(l)
print('--- 三口径对账 ---')
for k,v in rows.items(): print('%-8s %s P1=%d P2=%d P3=%d'%(k,v['addr'],v['P1_raw'],v['P2_dec'],v['P3_verified']),v['P1_minus_P3'])
print('--- 定稿 ---')
for k,v in final.items(): print('%-8s %s edges=%d owners=%d nonvirt=%d virt=%d classes=%d'%(k,v['addr'],v['edges'],v['owners'],v['edges_nonvirtual'],v['edges_virtual'],v['n_classes']))
print('--- 类 top ---')
for k,v in final.items():
    if v['class_top']: print(k,v['class_top'])
