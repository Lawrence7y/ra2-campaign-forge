import sys,struct,bisect
sys.path.insert(0,'_r287b')
from lib import rd,dis,r2o,sec_of
TSV='_r281_lead/insn.tsv'
INS={};TGT=set();CALLB={}
for line in open(TSV):
    f=line.rstrip('\n').split('\t')
    a=int(f[0],16); mn=f[2]; op=f[3]
    INS[a]=(mn,op)
    if mn in ('call','jmp') and op.strip().startswith('0x'):
        try: t=int(op.strip(),16)
        except: t=None
        if t and 0x401000<=t<0x7e1000: TGT.add(t)
addrs=sorted(INS)
def fstart(a):
    i=bisect.bisect_right(addrs,a)-1
    best=None
    # walk back collecting candidates in TGT
    j=i
    while j>=0:
        x=addrs[j]
        if x in TGT: return x
        if a-x>0x1200: break
        j-=1
    return addrs[0]
def endof(a):
    i=bisect.bisect_left(addrs,a)
    while i<len(addrs):
        if INS[addrs[i]][0]=='ret': return addrs[i]
        i+=1
    return a
# pairs
pairs=[]
for a,(mn,op) in INS.items():
    if mn!='mov' or not op.startswith('ecx, dword ptr [') or '+ 0x21c]' not in op: continue
    b=a+1
    ok=False
    for d in range(1,9):
        if a+d in INS:
            nm,no=INS[a+d]
            if nm=='call' and no.strip()=='0x50b6f0': ok=True; c=a+d; break
            if nm=='call' or nm=='ret': break
    if ok: pairs.append((a,c,op))
print("pairs=%d"%len(pairs))
from collections import Counter
st=Counter(fstart(a) for a,_,_ in pairs)
print("distinct enclosing fns (call-target based): %d"%len(st))
print("--- top fns ---")
for f,n in st.most_common(10):
    e=endof(f)
    # vptr writes within fn
    vs=[(x,v) for x,(mn,op) in INS.items() if f<=x<=e and mn=='mov' and ', 0x7' in op and op.startswith('dword ptr [') for v in [int(op.split(',')[1].strip(),16)] if 0x7d0000<=v<0x800000]
    print("  fn %08x..%08x n=%2d vptr=%s"%(f,e,n,[("%08x"%x,"%08x"%v) for x,v in vs][:5]))
print("=== direct-deref census: mov REG,[B+0x21c] then [REG...] within 8 ===")
DIR=[];VIA=[]
for a,(mn,op) in sorted(INS.items()):
    if mn!='mov' or '+ 0x21c]' not in op: continue
    try:
        d,s=op.split(',',1)
    except ValueError: continue
    d=d.strip(); s=s.strip()
    if '+ 0x21c]' not in s: continue
    reg=d
    if not reg in ('eax','ebx','ecx','edx','esi','edi','ebp'): continue
    used=None
    for d2 in range(1,10):
        if a+d2 not in INS: continue
        nm,no=INS[a+d2]
        if nm in ('call','ret'): break
        if ('['+reg+']') in no or ('['+reg+'+') in no or ('['+reg+'-') in no or ('['+reg+'*') in no:
            used=(a+d2,nm,no); break
    if used: DIR.append((a,op,used))
    else:
        # check ecx handoff
        if reg!='ecx':
            for d2 in range(1,10):
                if a+d2 not in INS: continue
                nm,no=INS[a+d2]
                if nm=='mov' and no.strip()=='ecx, '+reg:
                    for d3 in range(1,6):
                        if a+d2+d3 in INS:
                            n3,o3=INS[a+d2+d3]
                            if n3=='call' and o3.strip()=='0x50b6f0': VIA.append((a,op,(a+d2,nm,no))); break
                    break
                if nm in ('call','ret'): break
print("direct-deref %d ; via-ecx-to-0x50b6f0 %d"%(len(DIR),len(VIA)))
for a,op,u in DIR[:25]: print("  DIR %08x %-38s -> %s"%(a,op,u))
