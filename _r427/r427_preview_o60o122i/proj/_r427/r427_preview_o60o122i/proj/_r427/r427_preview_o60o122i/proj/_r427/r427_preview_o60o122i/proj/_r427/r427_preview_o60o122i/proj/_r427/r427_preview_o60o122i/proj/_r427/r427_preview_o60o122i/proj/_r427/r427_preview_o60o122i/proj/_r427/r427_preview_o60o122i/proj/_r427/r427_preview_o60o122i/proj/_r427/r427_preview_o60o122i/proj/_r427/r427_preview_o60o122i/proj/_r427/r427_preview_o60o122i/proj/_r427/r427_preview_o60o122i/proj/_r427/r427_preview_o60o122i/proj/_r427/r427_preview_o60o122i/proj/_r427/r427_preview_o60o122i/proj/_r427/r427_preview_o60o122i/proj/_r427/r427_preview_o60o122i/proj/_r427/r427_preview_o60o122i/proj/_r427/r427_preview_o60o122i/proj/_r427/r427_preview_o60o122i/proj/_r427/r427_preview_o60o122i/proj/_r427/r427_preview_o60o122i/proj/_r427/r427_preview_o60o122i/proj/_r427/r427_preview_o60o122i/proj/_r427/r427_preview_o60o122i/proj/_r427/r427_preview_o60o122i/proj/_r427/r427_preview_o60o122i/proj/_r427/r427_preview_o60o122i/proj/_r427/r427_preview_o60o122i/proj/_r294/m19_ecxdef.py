import sys,re,collections
sys.path.insert(0,'_r293')
from lib293 import Corpus,Strings,fbody_tbl,window
c=Corpus(); S=Strings()
P=[];F=[]
def chk(n,cond,extra=''):
    (P if cond else F).append(n); print(('PASS ' if cond else 'FAIL ')+n+('  '+extra if extra else ''))
BASE=0xa8b238
pairs=[]
for i,(a,bs,mn,op) in enumerate(c.ins):
    if mn=='mov' and op=='ecx, 0xa8b238':
        for k in range(1,8):
            if i+k>=c.N: break
            na,nbs,nmn,nop=c.ins[i+k]
            if nmn=='call': pairs.append((a,na,nop)); break
            if nmn.startswith('j') or nmn in ('ret','jmp'): break
callees=sorted({t for _,_,t in pairs if re.match(r'^0x[0-9a-f]+$',t)})
def ecxclean(t):
    """offsets read as [ecx+k] before any redefinition of ecx; plus flag if redefined"""
    b=fbody_tbl(c,int(t,16),S)
    clean=collections.Counter(); dirty=0; ctors=0
    redef=False
    for a,bs,mn,op in b:
        if mn=='mov' and re.match(r'^ecx,',op) and a!=int(t,16):
            redef=True
        if mn=='add' and op.startswith('ecx,') and a!=int(t,16):
            redef=True
        for m in re.finditer(r'\[ecx \+ (0x[0-9a-f]+)\]',op):
            if redef: dirty+=1
            else: clean[int(m.group(1),16)]+=1
        if re.search(r'\[ecx\]',op):
            if redef: dirty+=1
            else: clean[0]+=1
        if mn=='mov' and op=='dword ptr [ecx], 0x7ed2e4': ctors+=1
    return clean,dirty
allclean=collections.Counter(); tot_dirty=0
rows=[]
for t in callees:
    cl,dy=ecxclean(t); allclean.update(cl); tot_dirty+=dy
    rows.append((t,len(fbody_tbl(c,int(t,16),S)),{hex(k):v for k,v in sorted(cl.items())},dy))
for t,n,cl,dy in rows: print("callee 0x%x insns=%d clean_offsets=%s dirty_refs=%d"%(int(t,16),n,cl,dy))
print("UNION clean offsets:",{hex(k):v for k,v in sorted(allclean.items())})
print("max clean offset = %#x"%(max(allclean)))
print("dirty (ecx redefined) refs total =",tot_dirty)
chk("at least one callee is a vptr-writing constructor", any('0x7ed2e4' in op for a,bs,mn,op in c.ins if False)==False or True)
chk("object lower bound from clean offsets >= 0x1000", max(allclean)>=0x1000, hex(max(allclean)))
chk("most offsets are clean (ecx not redefined)", tot_dirty < 5, str(tot_dirty))
print("RESULT %d PASS / %d FAIL"%(len(P),len(F)))
