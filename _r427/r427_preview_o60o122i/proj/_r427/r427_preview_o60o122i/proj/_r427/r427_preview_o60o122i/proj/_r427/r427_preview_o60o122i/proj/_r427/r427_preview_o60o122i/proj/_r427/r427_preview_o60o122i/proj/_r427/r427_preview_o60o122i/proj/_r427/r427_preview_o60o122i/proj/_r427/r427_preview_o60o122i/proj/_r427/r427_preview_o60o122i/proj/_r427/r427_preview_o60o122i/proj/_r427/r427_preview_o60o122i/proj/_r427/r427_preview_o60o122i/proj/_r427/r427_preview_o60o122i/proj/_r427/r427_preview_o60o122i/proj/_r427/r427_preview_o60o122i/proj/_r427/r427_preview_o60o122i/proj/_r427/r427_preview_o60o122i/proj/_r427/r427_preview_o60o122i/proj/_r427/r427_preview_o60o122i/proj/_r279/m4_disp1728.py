# -*- coding: utf-8 -*-
"""R279 m4 (v2): 定点判别 —— 位移 1728 是否被当作「取基类子对象 vptr 再按其槽表调用」。
m3 已实测：mdisp 集合里 {4,8,12,24,36,40,44} 同时是普通字段位移，绝对占比无分辨力
（非零读侧 37.07%），故本轮只打只可能由 RTTI 产生的大位移 1728 / 21784。
判据 (a) 该位移的 load->call 对里，调用位移 /4 是否落在目标视图槽数内；
    (b) 调用位移是否等于该视图槽表里出现的位移集合；
    (c) 同频次但不在 mdisp 集合的桶做同样统计（空对照）。
v2 修改：单次全段扫描同时收集全部 mov-load 与间接 call 事件，配对按需查询（避免 v1 的
控制组分桶重扫 + seq 只含大位移导致控制组永远空）。"""
import sys,struct,collections,random,re
sys.path.insert(0,'_r279')
from common import B,sec_of,dw,raw_span
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
OUT=[]
def p(*a):
    s=' '.join(str(x) for x in a); print(s,flush=True); OUT.append(s)
name_re=re.compile(rb'^\.\?A[VU][A-Za-z0-9_@?$<>,\-]*\x00')
TIVFT=0x7f9594
def tdname(td):
    nm,o=sec_of(td)
    if o is None or o+0xd0>len(B): return None
    if struct.unpack_from('<I',B,o)[0]!=TIVFT or not name_re.match(B[o+8:o+8+200]): return None
    return B[o+8:B.find(b'\0',o+8)].decode('ascii')
def core(n):
    n=n[4:] if n[:4] in ('.?AV','.?AU') else n
    return n[:-2] if n.endswith('@@') else n
COLS={};VTS={}
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for c in range(base,base+span-0x1c,4):
        if dw(c)!=0: continue
        td=dw(c+0xc)
        if td is None: continue
        n=tdname(td)
        if n: COLS[c]=dict(name=core(n),off=dw(c+4),td=td)
    for va in range(base,base+span-4,4):
        v0=dw(va)
        if v0 is None or sec_of(v0)[0]!='.text': continue
        q=dw(va-4)
        if q in COLS: VTS[va]=q
fam=collections.defaultdict(list)
for vt,c in VTS.items(): fam[c].append(vt)
def nslots(vt,limit=4000):
    n=0
    while n<limit:
        v=dw(vt+4*n)
        if v is None or sec_of(v)[0]!='.text': break
        n+=1
    return n
for md_ in (1728,21784):
    for c,v in COLS.items():
        if v['off']==md_:
            p('S0 mdisp',md_,'COL',hex(c),'name',v['name'],
              'family vtables',[ (hex(x),nslots(x)) for x in sorted(fam.get(c,[]))])
TARGET_VT=0x7e2250
SLOTS=nslots(TARGET_VT)
SLOTFN=[dw(TARGET_VT+4*k) for k in range(SLOTS)]
p('S1 target vtable',hex(TARGET_VT),'slots',SLOTS,'distinct targets',len(set(SLOTFN)),
  'all in .text',all(x and sec_of(x)[0]=='.text' for x in SLOTFN))

TEXT_BASE,TEXT_VS,RAW=0x401000,0x3df38d,0x1000
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True; md.skipdata=True
CH=64*1024
ev=[]        # ('L',addr,free,base,disp) / ('C',addr,base,disp,mnem)
loads=collections.Counter(); tot=0
for pos in range(0,TEXT_VS,CH):
    n=min(CH,TEXT_VS-pos)
    for ins in md.disasm(B[RAW+pos:RAW+pos+n],TEXT_BASE+pos):
        tot+=1
        if ins.mnemonic.startswith('.'): continue
        try: ops=ins.operands
        except Exception: continue
        if not ops: continue
        if ins.mnemonic=='mov' and len(ops)==2 and ops[0].type==1 and ops[1].type==3:
            m=ops[1].mem
            if m.index==0 and m.base!=0:
                loads[m.disp]+=1
                ev.append((ins.address,'L',ins.reg_name(ops[0].reg),ins.reg_name(m.base),m.disp))
        elif ins.mnemonic in ('call','jmp') and ops[0].type==3:
            m=ops[0].mem
            if m.index==0 and m.base!=0:
                ev.append((ins.address,'C',None,ins.reg_name(m.base),m.disp))
ev.sort(key=lambda x:x[0])
p('S2 insns',tot,'load sites',sum(loads.values()),'indirect-call sites',
  sum(1 for x in ev if x[1]=='C'),'distinct load-disp buckets',len(loads))
p('S2 disp1728 load sites',loads.get(1728,0),'disp21784 load sites',loads.get(21784,0))
rank=sorted(loads.items(),key=lambda x:-x[1])
rk=[i for i,(k,v) in enumerate(rank) if k==1728]
p('S2 disp1728 rank',rk,'/',len(rank),' buckets with >= that many sites:',
  sum(1 for k,v in loads.items() if v>=loads.get(1728,0)))
MDSET={4,8,12,24,36,40,44,1728,21784}
# pair index: for target bucket d, walk events
WINDOW=5
def pairs_for(d):
    out=[]
    for i,(a,k,r,b,dd) in enumerate(ev):
        if k!='L' or dd!=d: continue
        for j in range(i+1,min(i+1+WINDOW,len(ev))):
            a2,k2,r2,b2,d2=ev[j]
            if k2=='L' and r2==r: break
            if k2=='C' and b2==r:
                out.append((a,d,a2,d2)); break
    return out
P=pairs_for(1728)
p('S3 disp1728 load->call pairs',len(P))
kv=collections.Counter(x[3] for x in P)
p('S3 call-displacement buckets at those pairs',sorted(kv.items()))
outslot=[x for x in P if x[3]<0 or x[3]%4 or not (0<=x[3]//4<SLOTS)]
p('S4 (a) pairs with call disp 4-unaligned/out of slot range [0,%d):'%SLOTS,len(outslot))
p('S4 (a) slot indices used',sorted(collections.Counter(x[3]//4 for x in P).items()))
# (b) independent byte decode of disp32 at each pair site + slot-target membership
SLOTSET=set(SLOTFN)
agree=0; disps=collections.Counter(); samples=[]
def decode_call_disp(a):
    nm,o=sec_of(a)
    raw=B[o:o+7]
    if raw[0]!=0xff: return None
    modrm=raw[1]; mod=modrm>>6; rm=modrm&7
    if mod==2 and rm!=4: return struct.unpack_from('<i',B,o+2)[0]
    if mod==2 and rm==4: return struct.unpack_from('<i',B,o+3)[0]
    if mod==0 and rm!=4 and rm!=5: return 0
    return None
for a,d,a2,d2 in P:
    v=decode_call_disp(a2)
    disps[v]+=1
    if v==d2: agree+=1
    if len(samples)<12:
        o2=sec_of(a2)[1]
        samples.append('   load@0x%x disp=%d %s | call@0x%x byte-decoded disp=%s %s'%(
            a,d,B[sec_of(a)[1]:sec_of(a)[1]+5].hex(' '),a2,v,B[o2:o2+6].hex(' ')))
p('S5 independent byte decode at pair sites: agree with capstone %d/%d'%(agree,len(P)),
  'buckets',sorted((k,v) for k,v in disps.items()))
for s in samples: p(s)
# (c) controls
ctrl=[k for k,v in rank if k not in MDSET and v>=loads.get(1728,0) and k>=0][:5]
ctrl+= [k for k,v in rank if k not in MDSET and 100<=v<loads.get(1728,0)][:3]
for c in ctrl:
    CP=pairs_for(c)
    if not CP: p('S6 ctrl disp',c,'load sites',loads[c],'pairs 0'); continue
    b2=collections.Counter(x[3] for x in CP)
    inrange=sum(v for k,v in b2.items() if 0<=k//4<SLOTS and k%4==0)
    p('S6 ctrl disp',c,'load sites',loads[c],'pairs',len(CP),'distinct call disps',len(b2),
      'in [0,%d) & 4-aligned share %.1f%%'%(SLOTS,100.0*inrange/len(CP)),
      'top5',[(hex(k),v) for k,v in b2.most_common(5)])
# (d) does 1728 also appear as an immediate (lea/add) i.e. pointer adjust?
imm=0
for pos in range(0,TEXT_VS,CH):
    n=min(CH,TEXT_VS-pos)
    for ins in md.disasm(B[RAW+pos:RAW+pos+n],TEXT_BASE+pos):
        if ins.mnemonic.startswith('.'): continue
        if ins.mnemonic not in ('lea','add','sub','mov','cmp'): continue
        if '1728' in ins.op_str or '0x6c0' in ins.op_str: imm+=1
p('S7 sites where disp 1728 (0x6c0) appears in lea/add/sub/mov/cmp op_str:',imm)
open('_r279/m4.txt','w').write('\n'.join(OUT)+'\n')
