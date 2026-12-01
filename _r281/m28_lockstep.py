# 流式锁步比对两版指令表（不解包成 dict，避免 1.4M 条目驻留）
import sys
def it(p):
    with open(p) as f:
        for ln in f:
            a,b,m,o=ln.rstrip('\n').split('\t'); yield (int(a,16),a,b,m,o)
A=it('_r281_lead/insn.tsv'); B=it('_r281/insn2.tsv')
a=next(A); b=next(B)
onlyA=[];onlyB=[];diff=[];n=0
while True:
    if a[0]<b[0]: onlyA.append(a); a=next(A,None); 
    elif a[0]>b[0]: onlyB.append(b); b=next(B,None)
    else:
        n+=1
        if a[2:]!=b[2:]: diff.append((a,b))
        a=next(A,None); b=next(B,None)
    if a is None or b is None: break
if a is not None: onlyA.append(a); onlyA.extend(A)
if b is not None: onlyB.append(b); onlyB.extend(B)
print("matched",n,"onlyA",len(onlyA),"onlyB",len(onlyB),"diff_same_addr",len(diff))
def clus(lst):
    out=[];cur=[]
    for r in lst:
        if cur and r[0]-cur[-1][0]<=0x60: cur.append(r)
        else:
            if cur: out.append(cur)
            cur=[r]
    if cur: out.append(cur)
    return out
print("\n-- onlyB clusters (新语料独有 = 旧表漏掉的指令) --")
for c in clus(onlyB):
    print(f"  {c[0][1]}..{c[-1][1]} n={len(c)} : "+" ; ".join(f"{r[2]} {r[3]}" for r in c[:4]))
print("\n-- onlyA clusters (旧表有、新表无 = 旧表误解出的假指令) --")
for c in clus(onlyA):
    print(f"  {c[0][1]}..{c[-1][1]} n={len(c)} : "+" ; ".join(f"{r[2]} {r[3]}" for r in c[:4]))
open('_r281/m28_lockstep.txt','w').write("ok\n")
