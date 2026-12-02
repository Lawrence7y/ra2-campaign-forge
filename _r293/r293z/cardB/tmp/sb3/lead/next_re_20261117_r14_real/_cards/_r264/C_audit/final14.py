import pickle,pefile,struct,re,json,bisect
from collections import Counter
ins=pickle.load(open('/tmp/r264c_ins.pkl','rb'))
M=json.load(open('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/_r264/C_audit/main252.json'))
kinds={a:k for k in M for a in M[k]}; S=set(kinds)
vas=[v for v,b,t in ins]
def dump(va,n,label=''):
    k=bisect.bisect_left(vas,va); print("--- %s %08x ---"%(label,vas[k]))
    for j in range(n): print("%08x %s"%(ins[k+j][0],ins[k+j][2]))
print("=== 56c210 loop body stores ===")
k=bisect.bisect_left(vas,0x56c33e); 
stores=[]
for j in range(k,bisect.bisect_left(vas,0x56c4d4)):
    ts=ins[j][2].strip()
    if re.match(r'(mov|fstp|fst|movzx)\s+(DWORD|QWORD|WORD|BYTE) PTR \[',ts): stores.append(('%08x'%ins[j][0],ts))
print("  stores in body:",len(stores),stores[:8])
for j in range(k,bisect.bisect_left(vas,0x56c4d4)):
    ts=ins[j][2].strip()
    if '0xabd' in ts or '0xabe' in ts: print("   abs ref:",('%08x'%ins[j][0]),ts)
print("=== re-verify item3 with strict dest check (incl 'DWORD PTR ds:') ===")
def acc_of(ts):
    mn=ts.split(None,1)[0]; rest=ts.split(None,1)[1] if ' ' in ts else ''
    ops=[];d=0;cur=''
    for ch in rest:
        if ch=='[':d+=1
        elif ch==']':d-=1
        if ch==',' and d==0: ops.append(cur);cur=''
        else: cur+=ch
    if cur: ops.append(cur)
    ops=[o.strip() for o in ops]
    if mn.startswith('fst') or mn.startswith('fist'): return 'W'
    if mn.startswith('mov') or mn in ('movzx','movsx'):
        if not ops: return '?'
        dst=ops[0]
        return 'W' if (dst.startswith('ds:') or ' ds:0x' in dst) else 'R'
    return 'R'
wr=Counter(); rd=Counter(); unknown=Counter()
for i,(v,b,t) in enumerate(ins):
    ts=t.strip()
    if 'ds:0x' not in ts: continue
    a0=acc_of(ts)
    for m in re.finditer(r'ds:0x([0-9a-f]{5,8})',ts):
        a=int(m.group(1),16)
        if a not in S: continue
        if a0=='W': wr[a]+=1
        elif a0=='R': rd[a]+=1
        else: unknown[a]+=1
print("  write hist:",dict(Counter(wr[a] for a in S)))
print("  unknown-class refs:",sum(unknown.values()))
print("  total refs:",sum(wr.values())+sum(rd.values())+sum(unknown.values()))
print("=== any 'mov DWORD PTR ds:slot,imm' forms at all? ===")
forms=Counter()
for i,(v,b,t) in enumerate(ins):
    ts=t.strip()
    if 'ds:0x' not in ts: continue
    if any(int(m.group(1),16) in S for m in re.finditer(r'ds:0x([0-9a-f]{5,8})',ts)):
        forms[(ts.split(None,1)[0], acc_of(ts))]+=1
print(" ",dict(forms))
