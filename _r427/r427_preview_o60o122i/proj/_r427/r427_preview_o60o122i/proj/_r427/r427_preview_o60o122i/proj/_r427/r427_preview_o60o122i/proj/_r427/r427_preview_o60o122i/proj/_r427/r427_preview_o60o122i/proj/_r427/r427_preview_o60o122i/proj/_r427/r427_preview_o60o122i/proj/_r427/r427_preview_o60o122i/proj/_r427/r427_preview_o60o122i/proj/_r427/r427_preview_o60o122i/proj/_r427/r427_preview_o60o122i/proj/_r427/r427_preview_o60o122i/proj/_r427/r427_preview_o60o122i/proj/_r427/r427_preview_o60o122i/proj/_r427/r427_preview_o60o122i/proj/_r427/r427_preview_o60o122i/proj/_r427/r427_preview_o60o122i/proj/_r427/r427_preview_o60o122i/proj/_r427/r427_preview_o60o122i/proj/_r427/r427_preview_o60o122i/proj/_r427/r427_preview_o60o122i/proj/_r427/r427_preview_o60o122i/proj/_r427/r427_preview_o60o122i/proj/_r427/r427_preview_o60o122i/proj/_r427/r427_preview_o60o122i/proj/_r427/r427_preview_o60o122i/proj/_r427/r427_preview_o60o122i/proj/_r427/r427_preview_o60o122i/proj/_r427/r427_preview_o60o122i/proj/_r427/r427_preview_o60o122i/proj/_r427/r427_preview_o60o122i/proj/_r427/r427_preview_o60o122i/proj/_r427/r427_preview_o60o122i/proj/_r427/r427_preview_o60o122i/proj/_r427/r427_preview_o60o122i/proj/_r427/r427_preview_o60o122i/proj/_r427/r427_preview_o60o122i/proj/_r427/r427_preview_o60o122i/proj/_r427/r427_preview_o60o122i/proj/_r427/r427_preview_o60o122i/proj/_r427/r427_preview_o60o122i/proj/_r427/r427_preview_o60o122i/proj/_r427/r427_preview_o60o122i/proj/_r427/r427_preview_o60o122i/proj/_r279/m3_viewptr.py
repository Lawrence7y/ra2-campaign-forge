# -*- coding: utf-8 -*-
"""R279 m3: 读侧的 mdisp —— 「mov rX,[obj+disp] 取次视图 vptr，随后 call [rX+off]」。
问题：R276 只在**写侧**证了 mdisp（构造器把次视图 vptr store 到 [obj+mdisp]）。
若同一批 mdisp 在**读侧**也出现（取 [obj+mdisp] 后经该寄存器做间接调用），
则 mdisp 得到与写侧相互独立的第二条证据线；若读侧根本不用这些位移，
则 mdisp 的读路径是别处（例如已调整指针直接传递），本轮须如实记为缺证据。
判别观察：读侧位移分布里 mdisp 集合的占比，必须与「同数量随机桶」的零分布比，
且必须是频次匹配后的比较；只看绝对占比会把高频小位移误当 enrichment。"""
import sys,struct,collections,random,re
sys.path.insert(0,'_r279')
from common import B,sec_of,dw,raw_span
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
OUT=[]
def p(*a):
    s=' '.join(str(x) for x in a); print(s); OUT.append(s)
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
COLS={}
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for c in range(base,base+span-0x1c,4):
        if dw(c)!=0: continue
        td=dw(c+0xc)
        if td is None: continue
        n=tdname(td)
        if n: COLS[c]=dict(name=core(n),off=dw(c+4),td=td)
MD=collections.Counter(c['off'] for c in COLS.values())
MDSET=set(MD)
p('R0 COLs',len(COLS),'mdisp buckets',sorted(MD.items()))

TEXT_BASE,TEXT_VS,RAW=0x401000,0x3df38d,0x1000
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True; md.skipdata=True
CH=64*1024
# pass 1: linear decode into per-chunk instruction lists (released after use)
loads=[]     # (addr, base, disp, dst)
calls=[]     # (addr, base, disp)  reg-form indirect calls
tot=synth=0
for pos in range(0,TEXT_VS,CH):
    n=min(CH,TEXT_VS-pos)
    for ins in md.disasm(B[RAW+pos:RAW+pos+n],TEXT_BASE+pos):
        tot+=1
        if ins.mnemonic.startswith('.'): synth+=1; continue
        try: ops=ins.operands
        except Exception: continue
        if not ops: continue
        if ins.mnemonic=='mov' and len(ops)==2 and ops[0].type==1 and ops[1].type==3:
            m=ops[1].mem
            if m.index==0 and m.base!=0:
                loads.append((ins.address,ins.reg_name(m.base),m.disp,ins.reg_name(ops[0].reg)))
        elif ins.mnemonic in ('call','jmp') and ops[0].type==3:
            m=ops[0].mem
            if m.base!=0 and m.index==0:
                calls.append((ins.address,ins.reg_name(m.base),m.disp))
p('R1 insns',tot,'synthetic',synth,'mov r,[base+disp] loads',len(loads),'indirect calls [reg+disp]',len(calls))
ldall=collections.Counter(d for _,_,d,_ in loads)
p('R1 load disp buckets',len(ldall),'top20',[(hex(k),v) for k,v in ldall.most_common(20)])
neg=sum(v for k,v in ldall.items() if k<0); p('R1 negative-disp loads',neg)
zero=ldall.get(0,0); p('R1 zero-disp loads',zero)
nz=sum(ldall.values())-zero
hitnz=sum(v for k,v in ldall.items() if k!=0 and k in MDSET)
p('R2 nonzero loads',nz,'in mdisp set',hitnz,'=%.2f%%'%(100.0*hitnz/nz))
p('R2 per-mdisp: mdisp, COLs, nonzero-load sites')
for k in sorted(MDSET):
    if k==0: continue
    p('   ',k,MD[k],ldall.get(k,0))

# pair pattern: load then indirect call through the loaded register
by_reg=collections.defaultdict(list)
for a,b,d,r in loads: by_reg[r].append((a,b,d))
seq=sorted([(a,'L',r,d) for a,b,d,r in loads]+[(a,'C',b,d) for a,b,d in calls])
pairs=[]
WINDOW=5
for i,(a,k,r,d) in enumerate(seq):
    if k!='L': continue
    for j in range(i+1,min(i+1+WINDOW,len(seq))):
        a2,k2,r2,d2=seq[j]
        if k2!='L': continue
        if r2==r:                     # register overwritten before use
            break
        if False: pass
    # call check within window on same reg
    for j in range(i+1,min(i+1+WINDOW,len(seq))):
        a2,k2,r2,d2=seq[j]
        if k2=='C' and r2==r and d2>=0:
            pairs.append((r,d,d2,a,a2)); break
p('R3 load->indirect-call pairs (same reg, <=%d instr apart)'%WINDOW,len(pairs))
pd=collections.Counter(d for r,d,d2,a1,a2 in pairs)
p('R3 pair load-disp buckets',len(pd),'top20',[(hex(k),v) for k,v in pd.most_common(20)])
pnz=sum(v for k,v in pd.items() if k!=0)
phit=sum(v for k,v in pd.items() if k!=0 and k in MDSET)
p('R4 pair nonzero',pnz,'in mdisp',phit,'=%.2f%%'%(100.0*phit/pnz if pnz else 0))
p('R4 per-mdisp pair counts')
for k in sorted(MDSET):
    if k: p('   ',k,MD[k],pd.get(k,0))
# null control: same-size random bucket set drawn from observed nonzero load buckets,
# matched on bucket count, repeated 200x
random.seed(279)
buck=[k for k in ldall if k!=0]
mdsz=len(MDSET-{0})
zs=[]
for _ in range(200):
    s=random.sample(buck,min(mdsz,len(buck)))
    zs.append(sum(ldall[k] for k in s))
zs.sort()
p('R5 null: random %d nonzero-load-bucket set -> sites min/med/max'%mdsz, zs[0],zs[len(zs)//2],zs[-1],' observed',hitnz)
# frequency-matched control: pick buckets with the SAME frequencies as mdisp buckets
mdfreq=sorted(v for k,v in ldall.items() if k!=0 and k in MDSET)
best=[]
for _ in range(2000):
    s=random.sample(buck,min(mdsz,len(buck)))
    f=sorted(ldall[k] for k in s)
    if len(f)==len(mdfreq):
        best.append((sum(abs(a-b) for a,b in zip(f,mdfreq)),sum(f)))
best.sort()
p('R6 frequency-matched null (2000 draws, best match dist):',best[0] if best else None,'median sum',best[len(best)//2][1] if best else None,'observed sum',hitnz)
# explicit: does ANY load use the big view offsets 1728 / 21784 ?
for v in (1728,21784):
    p('R7 load disp',v,'sites',ldall.get(v,0),'pair sites',pd.get(v,0))
# sample byte sequences for mdisp pair hits (nonzero mdisp only)
p('R8 sample sites for nonzero mdisp pairs:')
cnt=0
for r,d,d2,a1,a2 in pairs:
    if d in MDSET and d!=0:
        o1=sec_of(a1)[1]; o2=sec_of(a2)[1]
        p('   disp=%d reg=%s load@0x%x %s   call@0x%x call_disp=%d %s'%(
            d,r,a1,B[o1:o1+6].hex(' '),a2,d2,B[o2:o2+6].hex(' ')))
        cnt+=1
        if cnt>=12: break
open('_r279/m3.txt','w').write('\n'.join(OUT)+'\n')
