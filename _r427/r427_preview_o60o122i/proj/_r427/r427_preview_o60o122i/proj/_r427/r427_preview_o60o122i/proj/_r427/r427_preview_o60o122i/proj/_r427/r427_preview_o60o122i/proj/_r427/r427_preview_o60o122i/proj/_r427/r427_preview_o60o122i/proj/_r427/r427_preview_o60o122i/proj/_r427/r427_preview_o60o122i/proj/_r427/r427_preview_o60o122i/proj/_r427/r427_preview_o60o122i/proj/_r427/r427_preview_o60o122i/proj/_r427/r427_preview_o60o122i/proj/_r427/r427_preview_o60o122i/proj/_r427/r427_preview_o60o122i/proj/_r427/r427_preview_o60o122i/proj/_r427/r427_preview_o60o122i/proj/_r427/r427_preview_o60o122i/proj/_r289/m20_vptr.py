import sys,struct,bisect
sys.path.insert(0,'_r287b')
from lib import rd,r2o,sec_of,dis
TSV='_r281_lead/insn.tsv'
RETS=[];CALL=set();R21C={};VPT=[];SING=[];SINGW=[]
target=0x50b6f0
for line in open(TSV):
    f=line.rstrip('\n').split('\t')
    a=int(f[0],16); mn=f[2]; op=f[3]
    if mn=='ret': RETS.append(a)
    elif mn=='call':
        if op.strip()=='0x50b6f0': CALL.add(a)
    if '+ 0x21c]' in op: R21C[a]=(mn,op)
    if mn=='mov' and ',' in op and op.startswith('dword ptr ['):
        d,s=op.split(',',1); s=s.strip()
        if s.startswith('0x7'):
            try: v=int(s,16)
            except: v=0
            if 0x7d0000<=v<0x800000: VPT.append((a,v))
    if '0xa83d4c' in op: SING.append((a,mn,op))
print("RETS %d CALL50b6f0 %d REF21C %d vptr-writes %d 0xa83d4c-refs %d"%(len(RETS),len(CALL),len(R21C),len(VPT),len(SING)))
# stores to 0xa83d4c
for a,mn,op in SING:
    if mn in ('mov','movzx','push','or','and') and op.startswith('dword ptr ['): SINGW.append((a,mn,op))
print("--- writes to 0xa83d4c ---")
for a,mn,op in SINGW: print("  %08x %-6s %-40s %s"%(a,mn,op," ".join("%02x"%b for b in rd(a,10))))
# pairs: ecx <- [X+0x21c] immediately followed by call 0x50b6f0
pairs=[]
for a,(mn,op) in R21C.items():
    if not (mn=='mov' and op.startswith('ecx, ')): continue
    for d in (1,2,3,4,5,6,7,8):
        if a+d in CALL: pairs.append((a,a+d,op)); break
print("=== pairs ecx<-[X+0x21c] then call 0x50b6f0 : %d ==="%len(pairs))
def fstart(a):
    i=bisect.bisect_left(RETS,a); return (RETS[i-1]+1) if i>0 else 0x401000
def fend(a):
    i=bisect.bisect_left(RETS,a); return (RETS[i]+1) if i<len(RETS) else a
print("--- per-pair base + enclosing fn vptr ---")
out=[]
for a,c,op in pairs:
    base=op[5:].split('+')[0].strip()
    st=fstart(a); en=fend(c)
    vs=[(x,v) for x,v in VPT if st<=x<=en]
    out.append((a,c,base,st,en,vs))
uniq={}
for a,c,base,st,en,vs in out:
    uniq.setdefault((base,tuple(sorted(set(v for _,v in vs))) ),[]).append(a)
for (base,vs),addrs in sorted(uniq.items(), key=lambda kv:-len(kv[1]))[:14]:
    print("base=%-5s n=%3d vptrs=%s  eg %08x"%(base,len(addrs),["%08x"%v for v in vs][:6],addrs[0]))
