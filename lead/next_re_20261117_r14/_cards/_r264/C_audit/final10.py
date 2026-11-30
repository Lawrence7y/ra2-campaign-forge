import pickle,pefile,struct,re,json,bisect
from collections import Counter
ins=pickle.load(open('/tmp/r264c_ins.pkl','rb'))
M=json.load(open('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/_r264/C_audit/main252.json'))
kinds={a:k for k in M for a in M[k]}; S=set(kinds)
vas=[v for v,b,t in ins]
def dump(va,n,label=''):
    k=bisect.bisect_left(vas,va); print("--- %s %08x ---"%(label,vas[k]))
    for j in range(n): print("%08x %s"%(ins[k+j][0],ins[k+j][2]))
# find loop start for 0x5452d7 loop (backward search from jl target)
k=bisect.bisect_left(vas,0x5452dd)
print("jl target:",ins[k][2])
tgt=int(ins[k][2].strip().split()[-1],16)
dump(tgt,10,'5452xx loop head')
# 56c4d4 jl target
k=bisect.bisect_left(vas,0x56c4d4); tgt=int(ins[k][2].strip().split()[-1],16)
dump(tgt,14,'56c4xx loop head')
# ranges: does loop write span reach slot range?
print("=== 0x5452 loop writes DWORDs up to 0xaa1070; start esi source ===")
dump(0x545450,10,'545450 region (find esi init)')
print("=== 0x56c33e loop ===")
dump(0x56c33e,8,'56c33e')
print("=== slots near those bounds ===")
for b in (0xaa1070,0xabd458,0x8a03d8,0xb45ad0,0xabe368):
    near=sorted(S,key=lambda a:abs(a-b))[:3]
    print("  bound %08x nearest slots: %s"%(b,['%08x'%a for a in near]))
