import sys,re,collections
sys.path.insert(0,'_r293')
from lib293 import Corpus,Strings,fbody,fbody_tbl,window
c=Corpus(); S=Strings()
P=[];F=[]
def chk(n,cond,extra=''):
    (P if cond else F).append(n); print(('PASS ' if cond else 'FAIL ')+n+('  '+extra if extra else ''))
def imm(tok):
    tok=tok.strip()
    try:
        return int(tok,16) if tok.startswith('0x') else int(tok,10)
    except: return None
cat1=[];cat2=[];catreg=[]
for i,(a,bs,mn,op) in enumerate(c.ins):
    if mn!='cmp': continue
    if not op.startswith('dword ptr [0xa8b238],'): continue
    rhs=op.split(',',1)[1].strip()
    v=imm(rhs)
    if v is not None: cat1.append((a,v))
    else: catreg.append((a,rhs))
    if rhs.startswith('eax'):
        pass
# cat2: mov eax/edx/ecx,[mem] then cmp reg,imm within 3
for i,(a,bs,mn,op) in enumerate(c.ins):
    if mn!='cmp': continue
    m=re.match(r'^(eax|edx|ecx|ebx|esi|edi), (\S+)$',op)
    if not m: continue
    reg=m.group(1); v=imm(m.group(2))
    if v is None: continue
    for k in (1,2,3,4):
        if i-k<0: break
        pa,pbs,pmn,pop=c.ins[i-k]
        if pmn=='mov' and pop=='%s, dword ptr [0xa8b238]'%reg:
            cat2.append((a,v)); break
print("cat1 cmp [mem],imm=%d | cat2 mov reg,[mem];cmp reg,imm=%d | cat1 register-form=%d"%(
      len(cat1),len(cat2),len(catreg)))
g=collections.defaultdict(list)
for a,v in cat1+cat2: g[v].append(a)
for v in sorted(g):
    print("IMM %d : %d sites"%(v,len(g[v])))
    for a in sorted(g[v])[:5]:
        s,e=c.host(a)
        b=fbody_tbl(c,s,S)
        lits=[t for _,_,t in S.literals(0,0,[(x,mn2,op2) for x,bs2,mn2,op2 in b])]
        print("    %x host %x..%x lits=%s"%(a,s,e,lits[:5]))
chk("immediate compare IMM set == {0,1,2,3,4,5}", set(g)=={0,1,2,3,4,5}, str(sorted(g)))
chk("IMM 4 is the most frequent", max(g,key=lambda k:len(g[k]))==4, "counts="+str({k:len(v) for k,v in sorted(g.items())}))
chk("total imm sites == %d"%len(cat1+cat2), len(cat1+cat2)==130, "cat1+cat2=%d"%(len(cat1)+len(cat2)))
print("register-form targets:",sorted(set(r for _,r in catreg)))
print("RESULT %d PASS / %d FAIL"%(len(P),len(F)))
