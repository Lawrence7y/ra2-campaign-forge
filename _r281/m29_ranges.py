RANGES=[(0x400000,0x401200),(0x406c00,0x406e20),(0x40d300,0x40d5a0),(0x479000,0x479800),
        (0x525600,0x525a00),(0x52c000,0x52d400),(0x52e000,0x52f200),(0x530000,0x531300),
        (0x531300,0x531900),(0x534a00,0x535400),(0x699c00,0x69a300),(0x6be400,0x6bea20),
        (0x531900,0x531d00),(0x5b1c00,0x5b1f00),(0x5b3c00,0x5b3c60)]
def inr(v): return any(lo<=v<=hi for lo,hi in RANGES)
def it(p):
    with open(p) as f:
        for ln in f:
            a,b,m,o=ln.rstrip('\n').split('\t'); yield (int(a,16),a,m,o)
A=it('_r281_lead/insn.tsv'); B=it('_r281/insn2.tsv')
a=next(A); b=next(B); n=0; onlyA=[];onlyB=[];diff=[]
while True:
    if a[0]<b[0]: 
        if inr(a[0]): onlyA.append(a)
        a=next(A,None)
    elif a[0]>b[0]:
        if inr(b[0]): onlyB.append(b)
        b=next(B,None)
    else:
        n+=1
        if a[2:]!=b[2:] and inr(a[0]): diff.append((a,b))
        a=next(A,None); b=next(B,None)
    if a is None or b is None: break
print("matched",n,"| in-range onlyA",len(onlyA),"onlyB",len(onlyB),"diff",len(diff))
for tag,L in (("ONLY_OLD",onlyA),("ONLY_NEW",onlyB)):
    print(f"\n== {tag} ==")
    for r in L[:40]: print("  ",r)
print("\n== DIFF ==")
for x,y in diff[:40]: print("  old",x," new",y)
