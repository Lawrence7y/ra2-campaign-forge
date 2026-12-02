import pickle,pefile,struct,re,json,bisect
from collections import Counter
ins=pickle.load(open('/tmp/r264c_ins.pkl','rb'))
M=json.load(open('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/_r264/C_audit/main252.json'))
kinds={a:k for k in M for a in M[k]}; S=set(kinds)
vas=[v for v,b,t in ins]
def dump(va,n,label=''):
    k=bisect.bisect_left(vas,va); print("--- %s %08x ---"%(label,vas[k]))
    for j in range(n): print("%08x %s"%(ins[k+j][0],ins[k+j][2]))
print("=== find array base feeding 0x5452c3 loop (esi) ===")
k=bisect.bisect_left(vas,0x5452c3)
for j in range(k-40,k+1):
    t=ins[j][2].strip()
    if t.startswith(('mov    esi,','lea    esi,','mov    esi,ds')): print("  ",('%08x'%ins[j][0]),t)
print("=== 0x758b70 two loops ===")
dump(0x758bc0,26,'758bc0')
print("=== 0x56c4 body store target check ===")
k=bisect.bisect_left(vas,0x56c4c3)
st=None
for j in range(k-90,k):
    t=ins[j][2].strip()
    if t.startswith(('mov    DWORD PTR [esp+0x20],','mov    eax,','lea    eax,','mov    esi,')) and ('0xab' in t or 'esp+0x20' in t): st=j
print("  candidate init:",[('%08x'%ins[j][0],ins[j][2].strip()) for j in range(k-90,k) if 'esp+0x20],' in ins[j][2] or '0xabd' in ins[j][2]][:8])
print("=== any add/lea esi/edx with imm in slot range inside loop bodies? global scan for walk pointers ===")
hits=[]
for i,(v,b,t) in enumerate(ins):
    ts=t.strip()
    m=re.match(r'(lea|mov)\s+(e[a-z]{2}),(0x[0-9a-f]{6,8})$',ts)
    if m:
        a=int(m.group(2),16)
        if 0x812000<=a<=0xb7a000: hits.append(('%08x'%v,ts))
print("  pointers into .data as lea/mov imm:",len(hits),hits[:12])
