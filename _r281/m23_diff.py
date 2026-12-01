import re,collections
def load(p):
    d={}
    with open(p) as f:
        for ln in f:
            a,b,m,o=ln.rstrip('\n').split('\t'); d[a]=(b,m,o)
    return d
A=load('_r281_lead/insn.tsv'); B=load('_r281/insn2.tsv')
print("old",len(A),"new",len(B))
onlyA=sorted(set(A)-set(B)); onlyB=sorted(set(B)-set(A))
diff=[a for a in sorted(set(A)&set(B)) if A[a]!=B[a]]
print("only_old",len(onlyA),"only_new",len(onlyB),"text_diff",len(diff))
def cluster(lst,step=6):
    out=[];cur=[]
    for a in lst:
        if cur and int(a,16)-int(cur[-1],16)<=0x20: cur.append(a)
        else:
            if cur: out.append(cur)
            cur=[a]
    if cur: out.append(cur)
    return out
c1=cluster(onlyA); c2=cluster(onlyB)
print("\n-- only_old clusters (present in old, absent in new) --")
for c in c1: print(f"  {c[0]}..{c[-1]} n={len(c)}")
print("\n-- only_new clusters --")
for c in c2: print(f"  {c[0]}..{c[-1]} n={len(c)}")
print("\n-- sample only_new rows near 0x530ffd --")
for a in onlyB:
    if a.startswith('530f') or a.startswith('5310'): print("  ",a,B[a])
print("\n== key counts recomputed on new corpus ==")
import re
def count(p,pat):
    d=load(p); return sum(1 for a,(b,m,o) in d.items() if re.search(pat,o))
for pat in [r'^0x5b3c20$',r'^0x530460$',r'^0x531680$',r'^0x5312a0$']:
    print(pat, "old",count('_r281_lead/insn.tsv',pat),"new",count('_r281/insn2.tsv',pat))
for g in ['0x884e38','0x884e2c','0x87e738','0x884dc0','0x884ddc','0x884e34']:
    p=r'(^|[\s,\[])'+g+r'($|[\s,\]])'
    print(g,"old",count('_r281_lead/insn.tsv',p),"new",count('_r281/insn2.tsv',p))
