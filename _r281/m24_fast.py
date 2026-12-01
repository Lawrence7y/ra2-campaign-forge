import re,collections,os
def load(p):
    d={}
    with open(p) as f:
        for ln in f:
            a,b,m,o=ln.rstrip('\n').split('\t'); d[a]=(b,m,o)
    return d
A=load('_r281_lead/insn.tsv'); B=load('_r281/insn2.tsv')
print("old",len(A),"new",len(B))
onlyA=sorted(set(A)-set(B)); onlyB=sorted(set(B)-set(A))
print("only_old",len(onlyA),"only_new",len(onlyB))
def clus(lst):
    out=[];cur=[]
    for a in lst:
        if cur and int(a,16)-int(cur[-1],16)<=0x40: cur.append(a)
        else:
            if cur: out.append(cur); 
            cur=[a]
    if cur: out.append(cur)
    return out
print("\n-- only_old clusters --")
for c in clus(onlyA):
    print(f"  {c[0]}..{c[-1]} n={len(c)}")
print("\n-- only_new clusters --")
for c in clus(onlyB):
    print(f"  {c[0]}..{c[-1]} n={len(c)}")
